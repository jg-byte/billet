// SPDX-License-Identifier: Apache-2.0

//! Linux process confinement in a single binary.
//!
//! Layers applied in fixed order before `execve`:
//! namespaces/cgroup (optional) -> chroot -> creds -> hardening/MDWE -> Landlock -> seccomp.

#![warn(missing_docs)]

#[cfg(not(target_os = "linux"))]
compile_error!(
    "billet is Linux-only (Landlock, seccomp); build with a Linux --target \
     such as --target aarch64-unknown-linux-musl."
);

pub mod cgroup;
pub mod chroot;
pub mod cli;
pub mod creds;
pub mod envfile;
pub mod error;
pub mod explain;
pub mod import;
pub mod landlock;
mod mounts;
pub mod namespaces;
pub mod seccomp;
pub mod sockets;
pub mod spec;
mod sys;

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};

pub use error::{Error, Result};

/// The program to execute next.
#[derive(Debug, PartialEq, Eq)]
pub struct Command {
    /// Path or name of the program.
    pub program: OsString,
    /// Arguments, without the program's own name.
    pub args: Vec<OsString>,
}

impl Command {
    /// Split `CMD [ARGS...]`; `None` if empty (no program was supplied).
    #[must_use]
    pub fn from_argv(argv: Vec<OsString>) -> Option<Self> {
        let mut argv = argv.into_iter();
        let program = argv.next()?;
        Some(Self {
            program,
            args: argv.collect(),
        })
    }
}

/// One irreversible confinement layer applied to the calling process.
pub trait Restriction {
    /// Apply the layer. It stays in force for the rest of the process's life,
    /// including across execve.
    ///
    /// # Errors
    ///
    /// The layer-specific [`Error`] when the kernel refuses it or it is incomplete.
    fn apply(&self) -> Result<()>;
}

/// Apply `layers` in order, stopping at the first failure.
///
/// # Errors
///
/// The first layer's error; later layers are not applied.
pub fn apply_all(layers: &[&dyn Restriction]) -> Result<()> {
    layers.iter().try_for_each(|layer| layer.apply())
}

// Check identity before binding any socket or creating a supervisor.
// The daemon stage validates it again before applying the policy.
fn prepare_sockets(spec: &spec::CompiledSpec) -> Result<()> {
    let policy = spec.creds.as_ref();
    creds::require_identity(policy, spec.allow_root, creds::launched_as_root())?;
    sockets::open_for(&spec.sockets, policy.and_then(|c| c.uid))
}

/// Launch a daemon with every requested layer, supervising it when required.
/// Call during single-threaded startup, before opening other descriptors.
///
/// # Errors
///
/// Returns the first validation, initialization, or execution error.
pub fn run_spec(path: &Path, command: &Command, debug: bool) -> Result<u8> {
    let (compiled, bytes) = spec::load_snapshot(path, seccomp::NATIVE)?;
    prepare_sockets(&compiled)?;
    if compiled.needs_supervisor() {
        let preserved = compiled.preserved_fds();
        let config = compiled.namespaces.unwrap_or_default();
        return namespaces::run(
            compiled.cgroup.as_ref(),
            &config,
            &preserved,
            command,
            debug,
            Some(&bytes),
        );
    }
    match confine_compiled(&compiled, command)? {}
}

/// Load, validate, and apply every in-process confinement layer in `spec_path`, then exec `command`.
///
/// Use [`run_spec`] for specs with namespaces or a cgroup. This entry point
/// cannot return a supervised exit status and refuses such specs.
/// Must be called while the process is single-threaded prior to exec. Nothing
/// is restricted if the spec (including OCI seccomp compilation) fails validation.
///
/// # Errors
///
/// Returns if loading/validating `spec_path`, applying any layer, or `execve` fails.
pub fn confine_spec(spec_path: &Path, command: &Command) -> Result<Infallible> {
    let compiled = spec::load_and_compile(spec_path, seccomp::NATIVE)?;
    if compiled.needs_supervisor() {
        return Err(Error::Namespaces(
            "this spec requires run_spec for supervision".into(),
        ));
    }
    prepare_sockets(&compiled)?;
    confine_compiled(&compiled, command)
}

/// Apply an already-validated [`spec::CompiledSpec`] to the current process, then exec `command`.
///
/// Does not create namespaces or cgroups (those are handled before entering the
/// confined child process). Its sockets must already be at descriptors 3, 4, ...
/// (see [`sockets::open`]); they are checked again and passed with `LISTEN_*`.
///
/// A process holding UID 0 must have a spec that sets both `creds.uid` and
/// `creds.gid`, or `allowRoot` (see [`creds::require_identity`]).
///
/// # Errors
///
/// Returns if the spec leaves a root daemon's identity unset, or if applying
/// any layer or `execve` fails.
pub fn confine_compiled(compiled: &spec::CompiledSpec, command: &Command) -> Result<Infallible> {
    creds::require_identity(
        compiled.creds.as_ref(),
        compiled.allow_root,
        creds::launched_as_root(),
    )?;
    let landlock = compiled
        .landlock
        .as_ref()
        .map(spec::CompiledLandlock::as_policy);
    let process_cfg = sys::ProcessConfig {
        mdwe: compiled.mdwe,
        cwd: compiled.cwd.as_deref(),
        umask: compiled.umask,
        rlimits: compiled.rlimits,
    };
    let preserved = compiled.preserved_fds();
    // Read as root, before chroot hides the files and creds drop privileges.
    let mut env = envfile::load(&compiled.env_files)?;
    if !compiled.sockets.is_empty()
        && let Some(var) = sockets::LISTEN_VARS
            .into_iter()
            .find(|var| env.contains_key(*var))
    {
        return Err(Error::Sockets(format!(
            "an environment file sets {var}, which billet sets for sockets"
        )));
    }
    // The spec's own entries win over the files'.
    env.extend(compiled.env.iter().map(|(k, v)| (k.clone(), v.clone())));
    if !compiled.sockets.is_empty() {
        // This process becomes the daemon, so its PID is the daemon's.
        let listen = sockets::listen_env(&compiled.sockets, std::process::id());
        env.extend(listen.map(|(key, value)| (key.to_owned(), value)));
    }
    run_pipeline(
        || {
            sockets::check_inherited(&compiled.sockets)?;
            sys::cloexec_inherited(&preserved).map_err(Error::Hardening)?;
            // Before chroot hides /proc and creds drop CAP_SYS_RESOURCE.
            match compiled.oom_score_adj {
                Some(adj) => sys::set_oom_score_adj(adj).map_err(Error::Hardening),
                None => Ok(()),
            }
        },
        compiled.chroot.as_ref().map(|layer| move || layer.apply()),
        compiled.creds.as_ref().map(|layer| move || layer.apply()),
        || {
            sys::harden_process(&process_cfg)
                // Before seccomp, whose profile need not allow these calls.
                .and_then(|()| sys::reset_signals())
                .map_err(Error::Hardening)
        },
        landlock.as_ref().map(|layer| move || layer.apply()),
        compiled.seccomp.as_ref().map(|layer| move || layer.apply()),
        || exec_configured(command, &env, compiled.clear_env),
    )
}

// This is the ordering and failure policy. Keep the irreversible operations
// at the call site so we can check every configuration and failure point.
fn run_pipeline<E>(
    descriptors: impl FnOnce() -> Result<(), E>,
    chroot: Option<impl FnOnce() -> Result<(), E>>,
    creds: Option<impl FnOnce() -> Result<(), E>>,
    harden: impl FnOnce() -> Result<(), E>,
    landlock: Option<impl FnOnce() -> Result<(), E>>,
    seccomp: Option<impl FnOnce() -> Result<(), E>>,
    exec: impl FnOnce() -> E,
) -> Result<Infallible, E> {
    descriptors()?;
    if let Some(chroot) = chroot {
        chroot()?;
    }
    if let Some(creds) = creds {
        creds()?;
    }
    harden()?;
    if let Some(landlock) = landlock {
        landlock()?;
    }
    if let Some(seccomp) = seccomp {
        seccomp()?;
    }
    Err(exec())
}

/// Replace the process with `command`. Returns only if `execve` failed.
#[must_use]
pub fn exec(command: &Command) -> Error {
    exec_with_env(command, &BTreeMap::new())
}

/// Replace the process with `command`, setting validated `env` entries first.
/// Returns only if `execve` failed.
#[must_use]
pub fn exec_with_env(command: &Command, env: &BTreeMap<String, String>) -> Error {
    exec_configured(command, env, false)
}

fn exec_configured(command: &Command, env: &BTreeMap<String, String>, clear_env: bool) -> Error {
    let mut cmd = std::process::Command::new(&command.program);
    if clear_env {
        cmd.env_clear();
    }
    cmd.args(&command.args).envs(env);
    let source = cmd.exec();
    Error::Exec {
        program: PathBuf::from(&command.program),
        source,
    }
}

/// What a binary's `main` returns: an exit status, or an error reported on stderr
/// with its own exit status (see [`Error::exit_code`]).
#[must_use]
pub struct Report {
    program: &'static str,
    result: Result<u8>,
}

impl Report {
    /// The exit status `result` carries, or its error.
    pub fn status(program: &'static str, result: Result<u8>) -> Self {
        Self { program, result }
    }
}

impl std::process::Termination for Report {
    fn report(self) -> std::process::ExitCode {
        match self.result {
            Ok(code) => std::process::ExitCode::from(code),
            Err(e) => {
                eprintln!("{}: {e}", self.program);
                std::process::ExitCode::from(e.exit_code())
            }
        }
    }
}

#[cfg(test)]
mod fixture;
#[cfg(test)]
mod tests;
