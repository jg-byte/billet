// SPDX-License-Identifier: Apache-2.0

//! PID, IPC, mount, UTS (and optional net) namespace isolation with a built-in
//! PID 1 reaper and `signalfd` supervisor signal relay.

use std::ffi::OsStr;
use std::io::{Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;

use libc::{SIGCHLD, SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGUSR1, SIGUSR2};
use rustix::event::{PollFd, PollFlags, poll};
use rustix::fs::{MemfdFlags, SealFlags, fcntl_add_seals, fcntl_get_seals, memfd_create};
use rustix::io::Errno;
use rustix::process::{
    Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal, set_parent_process_death_signal,
};

use crate::Command;
use crate::cgroup;
use crate::error::{Error, Result};
use crate::mounts::{self, Filesystem};
use crate::sys;

/// Network namespace mode for an isolated service.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Network {
    /// Share the host network namespace.
    #[default]
    Host,
    /// Private empty network namespace with loopback down.
    None,
    /// Private network namespace with loopback (`127.0.0.1` / `::1`) up.
    Loopback,
    /// Join an existing network namespace at the given path (e.g. `/run/netns/<name>`).
    Path(PathBuf),
}

impl Network {
    /// Whether this creates a network namespace, rather than sharing or joining
    /// one.
    #[must_use]
    pub const fn creates_private(&self) -> bool {
        matches!(self, Self::None | Self::Loopback)
    }
}

/// Namespace options for an isolated service.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// Mount a private `proc` filesystem at `/proc` for the new PID namespace.
    pub mount_proc: bool,
    /// Mount an empty private `tmpfs` at `/tmp` and `/var/tmp`.
    pub private_tmp: bool,
    /// Network namespace mode (`Host`, `None`, `Loopback`, or `Path`).
    pub network: Network,
}

/// Signals relayed to the namespace's PID 1: the supervisor's stop and reload
/// requests. PID 1 has a separate kernel-enforced parent-death signal for hard stops.
const MANAGED: [libc::c_int; 7] = [SIGCHLD, SIGTERM, SIGINT, SIGHUP, SIGQUIT, SIGUSR1, SIGUSR2];

fn failed(what: &str, e: impl std::fmt::Display) -> Error {
    Error::Namespaces(format!("{what}: {e}"))
}

/// Wait for the next signal, or for `other` to become readable (`None`).
/// `other` comes first, so a busy signal stream cannot starve it.
fn next_event(signals: &sys::Signals, other: Option<BorrowedFd<'_>>) -> Result<Option<i32>> {
    let mut fds = [
        PollFd::new(signals, PollFlags::IN),
        PollFd::from_borrowed_fd(other.unwrap_or(signals.as_fd()), PollFlags::IN),
    ];
    let fds = &mut fds[..=usize::from(other.is_some())];
    loop {
        match poll(fds, None) {
            Err(Errno::INTR) => continue,
            Err(e) => return Err(failed("polling signals", e)),
            Ok(_) => {}
        }
        if fds.get(1).is_some_and(|fd| !fd.revents().is_empty()) {
            return Ok(None);
        }
        if let Some(raw) = signals.read().map_err(|e| failed("reading signal", e))? {
            return Ok(Some(raw));
        }
    }
}

/// A descriptor for the child `id`, taken before anything can reap it, so it
/// names that process even after its PID is reused.
fn child_pidfd(id: u32) -> Result<OwnedFd> {
    pidfd_open(child_pid(id)?, PidfdFlags::empty()).map_err(|e| failed("opening a pidfd", e))
}

fn relay(target: &OwnedFd, raw: i32) -> Result<()> {
    if raw != SIGCHLD
        && let Some(signal) = Signal::from_named_raw(raw)
    {
        match pidfd_send_signal(target, signal) {
            Ok(()) | Err(Errno::SRCH) => (),
            Err(e) => return Err(failed("relaying signal", e)),
        }
    }
    Ok(())
}

/// SIGCHLD can coalesce. Drain all waitable children on each wakeup. With
/// `debug`, the name of the main child, a seccomp kill is explained.
fn reap(main: Pid, debug: Option<&OsStr>) -> Result<Option<u8>> {
    loop {
        match sys::wait_child() {
            Ok(Some((pid, status))) if pid == main => {
                if let Some(program) = debug
                    && status.terminating_signal() == Some(libc::SIGSYS)
                {
                    report_seccomp_kill(program);
                }
                return Ok(Some(shell_status_raw(
                    status.exit_status(),
                    status.terminating_signal(),
                )));
            }
            Ok(Some(_)) | Err(Errno::INTR) => (),
            Ok(None) => return Ok(None),
            Err(e) => return Err(failed("reaping children", e)),
        }
    }
}

/// Say what the daemon's supervisor would otherwise see only as status 159,
/// and how to find the call: the kernel logs each seccomp kill with its number.
/// Only with `--debug`, as it describes the confinement.
fn report_seccomp_kill(program: &OsStr) {
    eprintln!(
        "billet: {} was killed by its seccomp filter (SIGSYS): it made a system call \
         the spec does not allow.\nbillet: to see which, run as root: dmesg | billet explain",
        Path::new(program).display()
    );
}

/// The daemon's name for messages. A spec's PID 1 runs billet itself again
/// (`/proc/self/exe ... -- DAEMON`), which then executes the daemon.
fn daemon_name(command: &Command) -> &OsStr {
    if command.program == "/proc/self/exe"
        && let Some(daemon) = command
            .args
            .iter()
            .skip_while(|arg| arg.as_os_str() != OsStr::new("--"))
            .nth(1)
    {
        return daemon;
    }
    &command.program
}

// The procfs mount belongs to the wrapper's PID namespace (or an ancestor).
// The wrapper and its child see the same numbering through this mount, even
// though getppid() inside the child's PID namespace would return zero.
fn procfs_pid(field: &str) -> Result<u32> {
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|e| failed("reading /proc/self/status", e))?;
    sys::status_field(&status, field).ok_or_else(|| {
        failed(
            "reading /proc/self/status",
            format!("missing or invalid {field}"),
        )
    })
}

/// PID 1 runs after the supervisor re-execs this binary.
pub(crate) fn exec_init(
    parent: u32,
    ready_fd: Option<i32>,
    config: &Config,
    command: &Command,
    debug: bool,
) -> Result<u8> {
    let network = &config.network;
    set_parent_process_death_signal(Some(Signal::KILL))
        .map_err(|e| failed("binding PID 1 to the supervisor", e))?;
    // If the parent died before prctl, that death will never generate a signal.
    // Check after arming (while the inherited procfs mount is still intact).
    // PID 1 keeps its UIDs and GIDs, so the death signal stays armed for its
    // whole lifetime. It gives up capabilities below, which does not clear it.
    if procfs_pid("PPid:")? != parent {
        return Err(Error::Namespaces(
            "supervisor exited before PID 1 was ready".into(),
        ));
    }
    if std::process::id() != 1 {
        return Err(Error::Namespaces("internal init must be PID 1".into()));
    }
    let mut ready = sys::readiness_writer(ready_fd.unwrap_or(-1))
        .map_err(|e| failed("opening readiness pipe", e))?;
    let signals = sys::Signals::new(&MANAGED).map_err(|e| failed("setting up signals", e))?;
    sys::unshare_init(network.creates_private()).map_err(|e| failed("creating namespaces", e))?;
    match network {
        Network::Host | Network::None => {}
        Network::Loopback => {
            sys::bring_loopback_up().map_err(|e| failed("bringing up loopback", e))?;
        }
        Network::Path(path) => {
            sys::join_netns(path).map_err(|e| failed("joining network namespace", e))?;
        }
    }
    private_mounts(config)?;
    let child =
        sys::spawn_service(std::process::Command::new(&command.program).args(&command.args))
            .map_err(|source| Error::Exec {
                program: command.program.clone().into(),
                source,
            })?;
    // wait(2) below owns reaping, including the main child's status.
    let main = child_pid(child.id())?;
    let main_fd = child_pidfd(child.id())?;
    // The daemon has its own copy of the setup capabilities. PID 1 now only
    // relays signals and reaps. On failure it exits, and the kernel kills the
    // rest of the namespace with it.
    crate::creds::reduce_init()?;
    ready
        .write_all(&[1])
        .map_err(|e| failed("notifying supervisor", e))?;
    drop(ready);
    // Sockets, kept descriptors and the spec snapshot are the daemon's now.
    sys::close_all_except(&[signals.as_fd().as_raw_fd(), main_fd.as_raw_fd()])
        .map_err(|e| failed("closing the daemon's descriptors", e))?;
    let report = debug.then_some(daemon_name(command));
    loop {
        if let Some(code) = reap(main, report)? {
            return Ok(code);
        }
        if let Some(signal) = next_event(&signals, None)? {
            relay(&main_fd, signal)?;
        }
    }
}

/// A mount hides a pathname, but an inherited cwd still refers to the old
/// directory. Leave it before spawning if it lies under a covered path.
fn private_mounts(config: &Config) -> Result<()> {
    if !config.mount_proc && !config.private_tmp {
        return Ok(());
    }
    if config.mount_proc {
        mount_private("/proc", Filesystem::Proc)?;
    }
    if config.private_tmp {
        mount_private("/tmp", Filesystem::Temporary)?;
        mount_private("/var/tmp", Filesystem::Temporary)?;
    }
    // Resolve the cwd in the new tree, and keep it only when it still
    // denotes the same object. Never chdir through an unchecked pathname.
    restore_visible_cwd().map_err(|e| failed("restoring working directory", e))
}

fn restore_visible_cwd() -> std::io::Result<()> {
    use rustix::fs::fstat;
    let old = mounts::pin(Path::new("."))?;
    let path = std::env::current_dir()?;
    match mounts::pin(&path) {
        Ok(visible) => {
            let before = fstat(old)?;
            let after = fstat(&visible)?;
            if (before.st_dev, before.st_ino) == (after.st_dev, after.st_ino) {
                rustix::process::fchdir(visible)?;
                return Ok(());
            }
        }
        Err(Errno::NOENT | Errno::NOTDIR) => {}
        Err(e) => return Err(e.into()),
    }
    rustix::process::chdir("/")?;
    Ok(())
}

/// Attach a fully configured filesystem to the checked directory descriptor.
/// An absent or non-directory /var/tmp (including a final symlink) is optional.
fn mount_private(dir: &str, fs: Filesystem) -> Result<()> {
    attach_private(dir, fs).map_err(|e| failed(&format!("mounting a private {dir}"), e))
}

fn attach_private(dir: &str, fs: Filesystem) -> rustix::io::Result<()> {
    use rustix::fs::{CWD, FileType, Mode, OFlags, ResolveFlags, fstat, openat2};
    let target = match openat2(
        CWD,
        dir,
        OFlags::PATH | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    ) {
        Err(Errno::NOENT) if dir == "/var/tmp" => return Ok(()),
        result => result?,
    };
    if FileType::from_raw_mode(fstat(&target)?.st_mode) != FileType::Directory {
        return if dir == "/var/tmp" {
            Ok(())
        } else {
            Err(Errno::NOTDIR)
        };
    }
    mounts::attach(fs.create()?, target)
}

fn child_pid(id: u32) -> Result<Pid> {
    i32::try_from(id)
        .ok()
        .and_then(Pid::from_raw)
        .ok_or_else(|| failed("child PID", id))
}

/// Run `command` under PID 1 in new PID, IPC, mount and UTS namespaces (and a
/// network namespace, as `config` asks), optionally inside a cgroup v2
/// directory, mount a private `/proc` and `/tmp` if requested, relay signals to
/// it, and return its exit status as a shell would report it.
///
/// # Errors
///
/// [`Error::Cgroup`] if the requested cgroup cannot be created or configured,
/// [`Error::Namespaces`] if the namespaces cannot be created (for example without
/// `CAP_SYS_ADMIN`, or on a kernel without `CONFIG_PID_NS`), and [`Error::Exec`] if
/// `command` cannot be started.
pub fn run_with_network(
    cgroup_cfg: Option<&cgroup::Config>,
    config: &Config,
    keep_fds: &[i32],
    command: &Command,
    debug: bool,
) -> Result<u8> {
    run(cgroup_cfg, config, keep_fds, command, debug, None)
}

const SPEC_SEALS: SealFlags = SealFlags::WRITE
    .union(SealFlags::GROW)
    .union(SealFlags::SHRINK)
    .union(SealFlags::SEAL);

/// Reopen through procfs in the final stage. Seals prevent any writer from
/// changing the validated JSON. The daemon's descriptor sweep closes this fd.
fn sealed_spec(bytes: &[u8]) -> std::io::Result<std::fs::File> {
    let fd = memfd_create(
        "billet-spec",
        MemfdFlags::NOEXEC_SEAL | MemfdFlags::ALLOW_SEALING,
    )?;
    let mut file = std::fs::File::from(fd);
    file.write_all(bytes)?;
    fcntl_add_seals(&file, SPEC_SEALS)?;
    Ok(file)
}

/// Finish the internal re-exec stage. A hidden argument alone must never
/// silently omit the supervisor requested by a spec.
///
/// # Errors
///
/// Returns an error for an invalid handoff or a failed confinement layer.
#[doc(hidden)]
pub fn finish_spec(path: &Path, command: &Command) -> Result<u8> {
    let fail = |e: std::io::Error| Error::spec(path, e.to_string());
    let mut file = std::fs::File::open(path).map_err(fail)?;
    let sealed = fcntl_get_seals(&file).is_ok_and(|seals| seals.contains(SPEC_SEALS));
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(fail)?;
    drop(file);
    let compiled = crate::spec::compile_bytes(&bytes, path, crate::seccomp::NATIVE)?;
    if compiled.needs_supervisor()
        && !(sealed && std::process::id() == 2 && rustix::process::getppid() == Pid::from_raw(1))
    {
        return Err(Error::Namespaces("invalid supervisor handoff".into()));
    }
    match crate::confine_compiled(&compiled, command)? {}
}

pub(crate) fn run(
    cgroup_cfg: Option<&cgroup::Config>,
    config: &Config,
    keep_fds: &[i32],
    command: &Command,
    debug: bool,
    spec: Option<&[u8]>,
) -> Result<u8> {
    let signals = sys::Signals::new(&MANAGED).map_err(|e| failed("setting up signals", e))?;
    sys::cloexec_inherited(keep_fds).map_err(Error::Hardening)?;
    // Create the cgroup before unsharing so failures exit cleanly before touching
    // namespaces; the guard tears down the cgroup (cgroup.kill + rmdir) on return.
    let cgroup_guard = cgroup_cfg.map(cgroup::Guard::create).transpose()?;

    let membership = cgroup_guard
        .as_ref()
        .map(cgroup::Guard::membership_file)
        .transpose()?;
    let snapshot = spec
        .map(sealed_spec)
        .transpose()
        .map_err(|e| failed("sealing spec", e))?;
    // Only the writing end survives re-exec. Init restores CLOEXEC before
    // spawning the daemon. Its failure thus produces EOF, even on exec errors.
    let (ready, writer) = sys::readiness_pipe().map_err(|e| failed("readiness pipe", e))?;
    // After unshare(CLONE_NEWPID), the next child is PID 1 of the new namespace.
    let mut spawn = std::process::Command::new("/proc/self/exe");
    spawn
        .arg("ns")
        .arg("--ready-fd")
        .arg(writer.as_raw_fd().to_string())
        .arg("--parent-in-procfs")
        .arg(procfs_pid("Pid:")?.to_string());
    if config.mount_proc {
        spawn.arg("--mount-proc");
    }
    if config.private_tmp {
        spawn.arg("--private-tmp");
    }
    if debug {
        spawn.arg("--debug");
    }
    match &config.network {
        Network::Host => {}
        Network::None => {
            spawn.arg("--net-none");
        }
        Network::Loopback => {
            spawn.arg("--net-loopback");
        }
        Network::Path(path) => {
            spawn.arg("--net-path").arg(path);
        }
    }
    spawn.arg("--");
    if let Some(file) = &snapshot {
        spawn
            .args(["/proc/self/exe", "--no-namespaces", "--spec"])
            .arg(format!("/proc/self/fd/{}", file.as_raw_fd()))
            .arg("--");
    }
    spawn.arg(&command.program).args(&command.args);
    sys::unshare_pid().map_err(|e| failed("creating namespaces", e))?;
    let child =
        sys::spawn_init(spawn, membership).map_err(|e| failed("starting namespace init", e))?;
    drop(snapshot);
    drop(writer);
    supervise(child, &signals, ready)
}

/// Own the child until it has been waited for. In particular, a caller of the
/// library may stay alive after a relay error, so parent death is no cleanup.
fn supervise(
    mut child: std::process::Child,
    signals: &sys::Signals,
    ready: std::io::PipeReader,
) -> Result<u8> {
    let outcome = child_pidfd(child.id()).and_then(|init| forward(signals, ready, &init));
    if let Err(error) = outcome {
        // SIGCHLD is managed and nothing has waited yet, so the child's PID
        // cannot be reused even if opening its pidfd was what failed.
        child
            .kill()
            .map_err(|e| failed(&format!("{error}; stopping init"), e))?;
        child
            .wait()
            .map_err(|e| failed(&format!("{error}; reaping init"), e))?;
        return Err(error);
    }
    let status = child.wait().map_err(|e| failed("waiting for init", e))?;
    if status.success() && !outcome? {
        return Err(Error::Namespaces(
            "init exited without reporting readiness".into(),
        ));
    }
    Ok(shell_status(status))
}

/// Return false on EOF before the readiness byte. Init may have failed to
/// exec the command, in which case its nonzero exit code is authoritative.
fn forward(signals: &sys::Signals, mut ready: std::io::PipeReader, init: &OwnedFd) -> Result<bool> {
    // Consume early requests without forwarding until PID 1 has a daemon.
    // Standard signals coalesce. Keep at most one entry per managed signal.
    let mut pending = Vec::with_capacity(MANAGED.len());
    while let Some(signal) = next_event(signals, Some(ready.as_fd()))? {
        if signal != SIGCHLD && !pending.contains(&signal) {
            pending.push(signal);
        }
    }
    let mut byte = [0];
    match ready.read_exact(&mut byte) {
        Ok(()) if byte == [1] => {}
        Ok(()) => return Err(Error::Namespaces("invalid init readiness byte".into())),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(false),
        Err(e) => return Err(failed("reading init readiness", e)),
    }
    drop(ready);
    for signal in pending {
        relay(init, signal)?;
    }
    // The pidfd becomes readable when PID 1 exits.
    while let Some(signal) = next_event(signals, Some(init.as_fd()))? {
        relay(init, signal)?;
    }
    Ok(true)
}

fn shell_status_raw(code: Option<i32>, signal: Option<i32>) -> u8 {
    let raw = code
        .or_else(|| signal.map(|sig| 128i32.saturating_add(sig)))
        .unwrap_or(1);
    u8::try_from(raw).unwrap_or(u8::MAX)
}

/// An exit status as `sh` reports it: the exit code, or 128 plus the signal.
fn shell_status(status: ExitStatus) -> u8 {
    shell_status_raw(status.code(), status.signal())
}

#[cfg(test)]
mod tests;
