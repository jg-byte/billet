// SPDX-License-Identifier: Apache-2.0

//! Command line for `billet`, declared with clap. Pure: parsing
//! touches no process state, and usage errors are clap's own (exit status 2).

use std::ffi::OsString;
use std::num::{NonZeroU16, NonZeroU32, NonZeroU64};
use std::path::PathBuf;

use clap::builder::{PathBufValueParser, TypedValueParser};
use clap::{Parser, Subcommand};

use crate::cgroup;
use crate::seccomp::Arch;

/// A service name for `--cgroup` (`[a-z0-9][a-z0-9-]*`, max 64 chars).
fn cgroup_name() -> impl TypedValueParser<Value = String> {
    clap::builder::StringValueParser::new().try_map(|name: String| {
        if cgroup::is_valid_name(&name) {
            Ok(name)
        } else {
            Err(format!(
                "cgroup name must match [a-z0-9][a-z0-9-]* (max 64 chars): {name:?}"
            ))
        }
    })
}

/// A path argument that must be absolute: a relative one would resolve against
/// whatever working directory the supervisor happened to use.
fn absolute_path() -> impl TypedValueParser<Value = PathBuf> {
    PathBufValueParser::new().try_map(|path: PathBuf| {
        if path.is_absolute() {
            Ok(path)
        } else {
            Err(format!("path must be absolute: {}", path.display()))
        }
    })
}

/// A non-stdio file descriptor number (`>= 3`, `<= i32::MAX`) for `--keep-fd`.
fn keep_fd() -> impl TypedValueParser<Value = u32> {
    clap::value_parser!(u32).try_map(|fd: u32| {
        let min = crate::sys::FIRST_NON_STDIO_FD.cast_unsigned();
        if fd < min {
            Err(format!(
                "keep-fd entry {fd} must be >= {min} (stdio is always preserved)"
            ))
        } else if i32::try_from(fd).is_err() {
            Err(format!("keep-fd entry {fd} exceeds i32::MAX"))
        } else {
            Ok(fd)
        }
    })
}

/// Validate and enforce a declarative JSON confinement spec, then exec the daemon.
#[derive(Debug, Parser)]
#[command(
    name = "billet",
    version,
    args_conflicts_with_subcommands = true,
    subcommand_negates_reqs = true
)]
pub struct ConfineArgs {
    /// The subcommand, if one was given.
    #[command(subcommand)]
    pub subcommand: Option<BilletSubcommand>,

    /// Internal stage: skip `namespaces`/`cgroup` in the spec (already inside PID 2).
    #[arg(long, hide = true, requires = "spec")]
    pub no_namespaces: bool,

    /// Explain on standard error why the daemon stopped, such as a seccomp kill
    /// (needs `namespaces` or `cgroup`, whose PID 1 sees it exit). Off by
    /// default: the message describes the confinement, which production logs
    /// should not reveal.
    #[arg(long, requires = "spec")]
    pub debug: bool,

    /// Declarative confinement spec (JSON).
    #[arg(
        long,
        value_name = "FILE",
        value_parser = absolute_path(),
        required_unless_present = "check_spec"
    )]
    pub spec: Option<PathBuf>,

    /// Validate and pre-compile FILE (a confinement spec) for `--arch`, print any
    /// permitted seccomp syscalls, and exit. For build-time validation.
    #[arg(
        long,
        value_name = "FILE",
        conflicts_with_all = ["spec", "command"]
    )]
    pub check_spec: Option<PathBuf>,

    /// The target architecture `--check-spec` checks for.
    #[arg(
        long,
        value_enum,
        requires = "check_spec",
        conflicts_with_all = ["spec", "command"]
    )]
    pub arch: Option<Arch>,

    /// The daemon and its arguments, after `--`.
    #[arg(
        last = true,
        required_unless_present = "check_spec",
        value_name = "CMD"
    )]
    pub command: Vec<OsString>,
}

/// Subcommands of `billet`.
#[derive(Debug, PartialEq, Eq, Subcommand)]
pub enum BilletSubcommand {
    /// Run CMD under a built-in PID 1 in fresh PID, IPC, mount and UTS namespaces,
    /// optionally inside a cgroup v2, relaying signals to it.
    Ns(NsArgs),
    /// Explain the seccomp kills and Landlock denials in kernel audit records,
    /// e.g. `dmesg | billet explain`, and which spec field would allow each.
    Explain(ExplainArgs),
    /// Convert a systemd service unit (and its socket unit) into a spec, printed
    /// on standard output.
    Import(ImportArgs),
}

/// `billet explain [FILE]`.
#[derive(Debug, PartialEq, Eq, Parser)]
#[command(name = "billet explain", version)]
pub struct ExplainArgs {
    /// Kernel or audit log to read; standard input when omitted.
    #[arg(value_name = "FILE")]
    pub input: Option<PathBuf>,
}

/// A comma-separated list of TCP ports, or `none`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ports(pub Vec<u16>);

fn ports() -> impl TypedValueParser<Value = Ports> {
    clap::builder::StringValueParser::new().try_map(|list: String| {
        if list == "none" {
            return Ok(Ports(Vec::new()));
        }
        list.split(',')
            .map(|port| {
                port.trim()
                    .parse::<u16>()
                    .ok()
                    .filter(|&port| port != 0)
                    .ok_or_else(|| format!("not a TCP port (1-65535): {port:?}"))
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Ports)
    })
}

/// `billet import [OPTIONS] UNIT`.
#[derive(Debug, PartialEq, Eq, Parser)]
#[command(name = "billet import", version)]
pub struct ImportArgs {
    /// The service unit, e.g. `/lib/systemd/system/unbound.service`.
    #[arg(value_name = "UNIT")]
    pub unit: PathBuf,

    /// Its socket unit. Defaults to `<name>.socket` beside UNIT, if there is one.
    #[arg(long, value_name = "UNIT")]
    pub socket: Option<PathBuf>,

    /// TCP ports the daemon binds itself (comma-separated, or `none`). Needed
    /// when Landlock restricts TCP and the unit does not list them.
    #[arg(long, value_name = "PORTS", value_parser = ports())]
    pub bind_tcp: Option<Ports>,

    /// TCP ports the daemon connects to (comma-separated, or `none`).
    #[arg(long, value_name = "PORTS", value_parser = ports())]
    pub connect_tcp: Option<Ports>,

    /// Leave out SETTING although billet cannot enforce it (repeatable). Without
    /// this, such a setting stops the conversion.
    #[arg(long = "ignore", value_name = "SETTING")]
    pub ignore: Vec<String>,
}

/// `billet ns [OPTIONS] -- CMD [ARGS...]`: run CMD under a built-in PID 1 in fresh PID, IPC, mount
/// and UTS namespaces, optionally inside a cgroup v2, relaying signals to it.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, PartialEq, Eq, Parser)]
#[command(name = "billet ns", version)]
pub struct NsArgs {
    /// Internal PID-1 stage. The PID is relative to the inherited procfs mount.
    #[arg(long, hide = true)]
    pub(crate) parent_in_procfs: Option<u32>,

    #[arg(long, hide = true, requires = "parent_in_procfs")]
    pub(crate) ready_fd: Option<i32>,

    /// Mount a private `proc` filesystem at `/proc` for the new PID namespace.
    #[arg(long = "mount-proc")]
    pub mount_proc: bool,

    /// Mount an empty private `tmpfs` at `/tmp` and `/var/tmp`.
    #[arg(long = "private-tmp")]
    pub private_tmp: bool,

    /// Use an empty private network namespace with loopback down.
    #[arg(long, conflicts_with_all = ["net_loopback", "net_path"])]
    pub net_none: bool,

    /// Use a private network namespace with loopback (`127.0.0.1` / `::1`) up.
    #[arg(long = "net-loopback", conflicts_with_all = ["net_none", "net_path"])]
    pub net_loopback: bool,

    /// Explain on standard error why CMD stopped, such as a seccomp kill.
    #[arg(long)]
    pub debug: bool,

    /// Confirm that CMD runs as root. billet run as root refuses to start
    /// without it, as `billet ns` keeps billet's own identity. Use a spec's
    /// `creds` to run CMD under another account.
    #[arg(long = "allow-root")]
    pub allow_root: bool,

    /// Join an existing network namespace at PATH (e.g. `/run/netns/<name>`).
    #[arg(
        long = "net-path",
        value_name = "PATH",
        value_parser = absolute_path(),
        conflicts_with_all = ["net_none", "net_loopback"]
    )]
    pub net_path: Option<PathBuf>,

    /// Place PID 1 and its descendants in `<cgroup-root>/<NAME>`.
    #[arg(long, value_name = "NAME", value_parser = cgroup_name())]
    pub cgroup: Option<String>,

    /// Cgroup v2 mount root (defaults to `/sys/fs/cgroup`).
    #[arg(
        long = "cgroup-root",
        value_name = "PATH",
        default_value = cgroup::DEFAULT_ROOT,
        value_parser = absolute_path(),
        requires = "cgroup"
    )]
    pub cgroup_root: PathBuf,

    /// Physical memory limit in bytes (`memory.max`; also sets `memory.swap.max = 0`).
    #[arg(long = "memory-max", value_name = "BYTES", requires = "cgroup")]
    pub memory_max: Option<NonZeroU64>,

    /// Maximum processes and threads in the service tree (`pids.max`).
    #[arg(long = "pids-max", value_name = "COUNT", requires = "cgroup")]
    pub pids_max: Option<NonZeroU32>,

    /// CPU bandwidth quota as a percentage of one core (`cpu.max`), e.g. 50 or 200.
    #[arg(
        long = "cpu-quota-percent",
        value_name = "PERCENT",
        requires = "cgroup"
    )]
    pub cpu_quota_percent: Option<NonZeroU32>,

    /// Memory use in bytes above which the group is throttled (`memory.high`).
    #[arg(long = "memory-high", value_name = "BYTES", requires = "cgroup")]
    pub memory_high: Option<NonZeroU64>,

    /// Have the OOM killer take the whole group at once (`memory.oom.group`).
    #[arg(long = "oom-group", requires = "cgroup")]
    pub oom_group: bool,

    /// CPU share against sibling groups (`cpu.weight`, 1..=10000; default 100).
    #[arg(
        long = "cpu-weight",
        value_name = "WEIGHT",
        value_parser = clap::value_parser!(u16).range(1..=i64::from(cgroup::CPU_WEIGHT_MAX)),
        requires = "cgroup"
    )]
    pub cpu_weight: Option<u16>,

    /// The only CPUs the service may use (`cpuset.cpus`, e.g. `0-1,3`); billet
    /// refuses to start unless the kernel grants all of them.
    #[arg(long = "cpus", value_name = "LIST", requires = "cgroup")]
    pub cpus: Option<cgroup::CpuList>,

    /// Preserve an inherited pipe or socket descriptor across `execve` (repeatable, `>= 3`).
    #[arg(long = "keep-fd", value_name = "FD", value_parser = keep_fd())]
    pub keep_fds: Vec<u32>,

    /// The daemon and its
    /// arguments, after `--`.
    #[arg(last = true, required = true, value_name = "CMD")]
    pub command: Vec<OsString>,
}

impl NsArgs {
    /// Extract the cgroup v2 configuration if `--cgroup` was requested.
    #[must_use]
    pub fn cgroup_config(&self) -> Option<cgroup::Config> {
        self.cgroup.as_ref().map(|name| cgroup::Config {
            root: self.cgroup_root.clone(),
            name: name.clone(),
            limits: cgroup::Limits {
                memory_max: self.memory_max,
                memory_high: self.memory_high,
                oom_group: self.oom_group,
                pids_max: self.pids_max,
                cpu_quota_percent: self.cpu_quota_percent,
                cpu_weight: self.cpu_weight.and_then(NonZeroU16::new),
                cpus: self.cpus.clone(),
            },
        })
    }

    /// Extract the requested network namespace mode.
    #[must_use]
    pub fn network(&self) -> crate::namespaces::Network {
        if self.net_none {
            crate::namespaces::Network::None
        } else if self.net_loopback {
            crate::namespaces::Network::Loopback
        } else if let Some(ref path) = self.net_path {
            crate::namespaces::Network::Path(path.clone())
        } else {
            crate::namespaces::Network::Host
        }
    }

    /// Start the namespace wrapper or finish arming its PID 1 before exec.
    ///
    /// # Errors
    ///
    /// Returns an [`crate::Error`] if creating namespaces or cgroups fails, or if
    /// spawning/executing the command fails.
    ///
    /// # Panics
    ///
    /// Never for arguments clap produced: `command` is required.
    pub fn run(self) -> crate::error::Result<u8> {
        let cgroup_cfg = self.cgroup_config();
        let config = crate::namespaces::Config {
            mount_proc: self.mount_proc,
            private_tmp: self.private_tmp,
            network: self.network(),
        };
        let command = Command::from_argv(self.command).expect("clap requires CMD");
        if let Some(parent) = self.parent_in_procfs {
            crate::namespaces::exec_init(parent, self.ready_fd, &config, &command, self.debug)
        } else {
            crate::creds::require_root_opt_in(self.allow_root, crate::creds::launched_as_root())?;
            let keep_fds = crate::spec::validate_keep_fds(&self.keep_fds).map_err(|e| {
                crate::Error::Hardening(std::io::Error::new(std::io::ErrorKind::InvalidInput, e))
            })?;
            crate::namespaces::run_with_network(
                cgroup_cfg.as_ref(),
                &config,
                &keep_fds,
                &command,
                self.debug,
            )
        }
    }
}

pub use crate::Command;

/// What the `billet` command line asks for.
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    /// Run a command under a spec.
    Run {
        /// The spec file.
        spec: PathBuf,
        /// The command to run.
        command: Command,
        /// Skip the spec's namespaces and cgroup, which an outer process has
        /// set up.
        no_namespaces: bool,
        /// Explain on standard error why the command stopped.
        debug: bool,
    },
    /// Validate a spec and list the system calls it permits.
    CheckSpec {
        /// The spec file.
        spec: PathBuf,
        /// Architecture to check for. `None` means this one.
        arch: Option<Arch>,
    },
    /// Run a command in its own namespaces, without a spec.
    Ns(NsArgs),
    /// Report what the kernel log says was refused.
    Explain(ExplainArgs),
    /// Convert a systemd unit into a spec.
    Import(ImportArgs),
}

impl ConfineArgs {
    /// Turn the parsed arguments into the action to perform.
    ///
    /// # Panics
    ///
    /// Never for arguments clap produced: `--spec` and `command` are required
    /// unless `--check-spec` or a subcommand is given.
    #[must_use]
    pub fn into_action(self) -> Action {
        match self.subcommand {
            Some(BilletSubcommand::Ns(ns)) => return Action::Ns(ns),
            Some(BilletSubcommand::Explain(args)) => return Action::Explain(args),
            Some(BilletSubcommand::Import(args)) => return Action::Import(args),
            None => {}
        }
        if let Some(spec) = self.check_spec {
            return Action::CheckSpec {
                spec,
                arch: self.arch,
            };
        }
        let spec = self.spec.expect("clap requires --spec");
        let command = Command::from_argv(self.command).expect("clap requires CMD");
        Action::Run {
            spec,
            command,
            no_namespaces: self.no_namespaces,
            debug: self.debug,
        }
    }
}

#[cfg(test)]
mod tests;
