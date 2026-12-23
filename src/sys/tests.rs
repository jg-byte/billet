// SPDX-License-Identifier: Apache-2.0

use std::os::fd::{AsFd, IntoRawFd};

use super::*;
use crate::mounts::pin;

#[test]
fn restrict_flags_match_kernel_abi() {
    for (abi, flags) in [
        (4, 0),
        (6, 0),
        (7, 2),
        (8, 10),
        (10, 10),
        (11, 26),
        (12, 26),
    ] {
        assert_eq!(restrict_flags(abi), flags);
    }
}

#[test]
fn empty_and_unhandled_rules_fail_before_the_syscall() {
    for (allowed, handled) in [(0, 1), (3, 1), (5, 12), (4, 3), (1 << 16, 0xffff)] {
        assert_eq!(
            validate_rule(allowed, handled).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
    validate_rule(4, 15).unwrap();
    validate_rule(5, 0xffff).unwrap();
}

// Changing inherited descriptor flags, signal dispositions or Landlock in a
// shared test process would make the result depend on the test scheduler.
#[test]
#[cfg_attr(miri, ignore = "requires Linux subprocesses and syscalls")]
fn syscall_ordering_and_reapplication() {
    for name in [
        "descriptor_fixture",
        "signal_fixture",
        "service_signal_fixture",
        "landlock_fixture",
        "close_inherited_fixture",
        "process_fixture",
    ] {
        crate::fixture::run(&format!("sys::tests::{name}"));
    }
}

#[test]
#[ignore = "changes the descriptor table of the entire test process"]
fn descriptor_fixture() {
    use rustix::io::{FdFlags, fcntl_getfd};
    let cloexec = |fd: &OwnedFd| fcntl_getfd(fd).unwrap().contains(FdFlags::CLOEXEC);
    let (reader, writer) = readiness_pipe().unwrap();
    assert!(fcntl_getfd(&reader).unwrap().contains(FdFlags::CLOEXEC));
    assert!(!cloexec(&writer));
    let (socket, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
    let socket = OwnedFd::from(socket);
    let pipe_fd = writer.as_raw_fd();
    let socket_fd = socket.as_raw_fd();
    for keep in [[socket_fd, pipe_fd], [pipe_fd, socket_fd]] {
        cloexec_inherited(&keep).unwrap();
        assert!(!cloexec(&writer) && !cloexec(&socket));
    }
    // A subsequent narrower list must revoke previously retained fds.
    cloexec_inherited(&[pipe_fd]).unwrap();
    assert!(!cloexec(&writer) && cloexec(&socket));
    let path = pin(std::path::Path::new("/dev/null")).unwrap();
    for invalid in [path.as_raw_fd(), 2, i32::MAX] {
        assert!(cloexec_inherited(&[pipe_fd, invalid]).is_err());
        assert!(cloexec(&writer) && cloexec(&socket));
    }
}

/// A bit of the signal mask `field` (such as `"SigCgt:"`) in /proc/self/status.
fn status_bit(field: &str, signal: i32) -> bool {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let mask = status
        .lines()
        .find_map(|line| line.strip_prefix(field))
        .unwrap();
    u64::from_str_radix(mask.trim(), 16).unwrap() & (1 << (signal - 1)) != 0
}

#[test]
#[ignore = "changes signal dispositions"]
fn signal_fixture() {
    use nix::sys::signal::{SigHandler, SigSet, Signal, raise, signal};
    let state = || {
        let blocked = SigSet::thread_get_mask().unwrap().contains(Signal::SIGUSR1);
        (
            blocked,
            status_bit("SigCgt:", libc::SIGUSR1),
            status_bit("SigIgn:", libc::SIGUSR1),
        )
    };
    let original = state();
    // SIGKILL cannot be blocked: refused before anything changes.
    let refused = Signals::new(&[libc::SIGUSR1, libc::SIGKILL]).err().unwrap();
    assert_eq!(refused.raw_os_error(), Some(libc::EINVAL));
    assert_eq!(state(), original);
    for signals in [&[libc::SIGUSR1][..], &[libc::SIGUSR1, libc::SIGUSR1][..]] {
        let signals = Signals::new(signals).unwrap();
        // Blocked, with the disposition left as it was.
        assert_eq!(state(), (true, original.1, original.2));
        let second = Signals::new(&[libc::SIGUSR2]).err().unwrap();
        assert_eq!(second.raw_os_error(), Some(libc::EBUSY));
        assert_eq!(signals.read().unwrap(), None);
        // raise targets this thread. No sleep or process-wide delivery race.
        raise(Signal::SIGUSR1).unwrap();
        assert_eq!(signals.read().unwrap(), Some(libc::SIGUSR1));
        assert_eq!(signals.read().unwrap(), None);
        drop(signals);
        assert_eq!(state(), original);
    }
    // A signal still queued when it is dropped is discarded, not delivered
    // under the restored disposition (SIGUSR1's default would end this process).
    let signals = Signals::new(&[libc::SIGUSR1]).unwrap();
    raise(Signal::SIGUSR1).unwrap();
    drop(signals);
    assert_eq!(state(), original);
    assert!(!status_bit("SigPnd:", libc::SIGUSR1) && !status_bit("ShdPnd:", libc::SIGUSR1));
    // An ignored SIGCHLD is the default while it is managed, and comes back.
    // SAFETY: SIG_IGN installs no handler code.
    unsafe { signal(Signal::SIGCHLD, SigHandler::SigIgn) }.unwrap();
    let signals = Signals::new(&[libc::SIGCHLD]).unwrap();
    assert!(!status_bit("SigIgn:", libc::SIGCHLD));
    drop(signals);
    assert!(status_bit("SigIgn:", libc::SIGCHLD));
}

/// The line of /proc/<pid>/status for a thread that blocks no signal.
const NOTHING_BLOCKED: &str = "SigBlk:\t0000000000000000";

/// What `spawn_service` hands a service: nothing blocked and nothing ignored
/// but `SIGPIPE`, which the Rust runtime of this probe ignores itself.
#[test]
#[ignore = "changes signal dispositions"]
fn service_signal_fixture() {
    use nix::sys::signal::{SigHandler, SigSet, Signal, signal};
    let mut inherited = SigSet::empty();
    inherited.add(Signal::SIGALRM);
    inherited.thread_block().unwrap();
    // SAFETY: SIG_IGN installs no handler code.
    unsafe { signal(Signal::SIGHUP, SigHandler::SigIgn) }.unwrap();
    // The signals between the standard and real-time ones, which libc reserves.
    for signal in 32..libc::SIGRTMIN() {
        kernel_disposition(signal, libc::SIG_IGN).unwrap();
        assert!(status_bit("SigIgn:", signal));
    }
    let out = spawn_service(
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "sys::tests::service_signal_probe",
                "--nocapture",
            ])
            .stdout(std::process::Stdio::piped()),
    )
    .unwrap()
    .wait_with_output()
    .unwrap();
    assert!(out.status.success(), "{}", crate::fixture::show(&out));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(NOTHING_BLOCKED), "{stdout}");
    let ignored = format!("SigIgn:\t{:016x}", 1u64 << (libc::SIGPIPE - 1));
    assert!(stdout.contains(&ignored), "{stdout}");
}

#[test]
#[ignore = "run as a child process by service_signal_fixture"]
fn service_signal_probe() {
    // The main thread's state, as exec left it; this test runs on another.
    let read = || {
        std::fs::read_to_string(format!("/proc/self/task/{}/status", std::process::id())).unwrap()
    };
    // libc blocks signals while the main thread creates this one, then restores
    // the mask it had. A signal that the service inherited blocked stays blocked.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut status = read();
    while !status.contains(NOTHING_BLOCKED) && std::time::Instant::now() < deadline {
        std::thread::yield_now();
        status = read();
    }
    for field in ["SigBlk:", "SigIgn:"] {
        println!(
            "{}",
            status.lines().find(|line| line.starts_with(field)).unwrap()
        );
    }
}

/// libtest runs this on a thread of its own, beside the main thread.
#[test]
#[cfg_attr(miri, ignore = "requires Linux unshare")]
fn a_second_thread_is_refused() {
    let refused = single_threaded().unwrap_err();
    assert!(refused.to_string().contains("single-threaded"), "{refused}");
}

#[test]
fn reads_numeric_status_fields() {
    let status = "Name:\tbillet\nThreads:\t3\nPid: 7\n";
    assert_eq!(status_field(status, "Threads:"), Some(3));
    assert_eq!(status_field(status, "Pid:"), Some(7));
    assert_eq!(status_field(status, "PPid:"), None);
    assert_eq!(status_field("Threads:\t-1\n", "Threads:"), None);
    assert_eq!(status_field("Threads:\t+1\n", "Threads:"), None);
}

#[test]
#[ignore = "installs irreversible Landlock layers"]
fn landlock_fixture() {
    use std::os::unix::fs::MetadataExt;

    const WRITE_FILE: u64 = 1 << 1;
    let version = landlock_version().unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let dir = scratch.path();
    let name = dir.join("configured");
    let moved = dir.join("moved");
    std::fs::write(&name, b"original").unwrap();
    let pinned = pin(&name).unwrap();
    let before = pinned.metadata().unwrap();

    // Force replacement between inspection and rule installation. The
    // descriptor must continue to authorize only the original object.
    std::thread::scope(|scope| {
        scope.spawn(|| {
            std::fs::rename(&name, &moved).unwrap();
            std::fs::write(&name, b"replacement").unwrap();
        });
    });
    assert_eq!(before.ino(), moved.metadata().unwrap().ino());
    assert_ne!(before.ino(), name.metadata().unwrap().ino());
    let install = |targets: &[&std::fs::File]| {
        let rules = Ruleset::create(version, WRITE_FILE, 0, 0, 0).unwrap();
        for target in targets {
            rules.path(target.as_fd(), WRITE_FILE).unwrap();
        }
        rules.restrict(version).unwrap();
        assert!(rustix::thread::no_new_privs().unwrap());
    };
    let replacement = pin(&name).unwrap();
    for targets in [&[&pinned][..], &[&pinned][..], &[&pinned, &replacement][..]] {
        install(targets);
        std::fs::write(&moved, b"allowed").unwrap();
        let error = std::fs::write(&name, b"denied").unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EACCES));
        assert_eq!(std::fs::read(&name).unwrap(), b"replacement");
    }
    scratch.close().unwrap();
}

#[test]
#[cfg_attr(miri, ignore = "requires Linux sockets")]
fn bind_device_round_trips() {
    use rustix::net::{AddressFamily, SocketFlags, SocketType, socket_with};
    let fd = socket_with(
        AddressFamily::INET,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    assert_eq!(bound_device(fd.as_fd()).unwrap(), b"");
    set_bind_device(fd.as_fd(), "lo").unwrap();
    assert_eq!(bound_device(fd.as_fd()).unwrap(), b"lo");
    assert!(set_bind_device(fd.as_fd(), "billet-missing").is_err());
}

/// The ruleset attribute grows by the fields each ABI adds, and restriction
/// flags appear with the ABI that introduced them, for every version from
/// the minimum supported one.
#[test]
fn landlock_attributes_match_every_abi() {
    const LOG_NEW_EXEC_ON: u32 = 1 << 1;
    const TSYNC: u32 = 1 << 3;
    const NO_NEW_PRIVS: u32 = 1 << 4;
    for abi in (4..=14).chain([i64::MAX]) {
        let words = 2 + usize::from(abi >= 6) + 3 * usize::from(abi >= 10) + usize::from(abi >= 12);
        assert_eq!(ruleset_len(abi), words * size_of::<u64>(), "{abi}");
        assert!(ruleset_len(abi) <= size_of::<RulesetAttr>());
        let flags = if abi >= 7 { LOG_NEW_EXEC_ON } else { 0 }
            | if abi >= 8 { TSYNC } else { 0 }
            | if abi >= 11 { NO_NEW_PRIVS } else { 0 };
        assert_eq!(restrict_flags(abi), flags, "{abi}");
    }
}

/// Building a ruleset and adding rules changes nothing until `restrict`, so
/// the kernel can check the attribute layouts here: each accepted rule is
/// read at the offsets the kernel expects, and each refused one is refused
/// for the reason it should be.
#[test]
#[cfg_attr(miri, ignore = "requires Linux Landlock")]
fn the_kernel_accepts_our_ruleset_and_rule_layouts() {
    const EXECUTE: u64 = 1;
    const WRITE_FILE: u64 = 1 << 1;
    const READ_FILE: u64 = 1 << 2;
    const READ_DIR: u64 = 1 << 3;
    const BIND_TCP: u64 = 1;
    const CONNECT_TCP: u64 = 1 << 1;
    let version = landlock_version().unwrap();
    let fs = EXECUTE | WRITE_FILE | READ_FILE | READ_DIR;
    let net = BIND_TCP | CONNECT_TCP;
    let rules = Ruleset::create(version, fs, net, 0, 0).unwrap();

    let dir = pin(std::path::Path::new("/")).unwrap();
    let file = pin(std::path::Path::new("/dev/null")).unwrap();
    rules.path(dir.as_fd(), READ_FILE | READ_DIR).unwrap();
    rules.path(file.as_fd(), READ_FILE | WRITE_FILE).unwrap();
    // Directory rights on a file: the kernel read the rights and the
    // descriptor where we put them.
    let error = rules.path(file.as_fd(), READ_DIR).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EINVAL));
    for port in [0, 53, u16::MAX] {
        rules.port(port, BIND_TCP | CONNECT_TCP).unwrap();
    }

    // Refused before the syscall: empty or unhandled rights, and permission
    // categories the ruleset does not handle.
    for refused in [
        rules.path(dir.as_fd(), 0),
        rules.path(dir.as_fd(), 1 << 20),
        rules.port(53, 1 << 2),
        rules.permission(Permission::Namespace, 1),
        rules.permission(Permission::Capability, 1),
    ] {
        assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }

    // Rights this kernel does not know are refused by the kernel.
    let unknown = Ruleset::create(version, 1 << 62, 0, 0, 0).map(drop);
    assert_eq!(unknown.unwrap_err().raw_os_error(), Some(libc::EINVAL));
}

#[test]
#[cfg_attr(miri, ignore = "requires Linux Landlock")]
fn a_handled_permission_category_with_no_rules_needs_no_syscall() {
    let version = landlock_version().unwrap();
    if version < 12 {
        eprintln!("skipped: Landlock ABI {version} has no permission rules");
        return;
    }
    let handled = Permission::Namespace.mask() | Permission::Capability.mask();
    let rules = Ruleset::create(version, 0, 0, 0, handled).unwrap();
    rules.permission(Permission::Namespace, 0).unwrap();
    rules.permission(Permission::Capability, 0).unwrap();
}

/// Untrusted descriptor numbers are checked before anything borrows them.
#[test]
#[cfg_attr(miri, ignore = "requires Linux descriptors")]
fn inherited_descriptor_numbers_are_checked_before_use() {
    const NEVER_OPEN: i32 = i32::MAX;
    for raw in [-1, 0, 1, 2, NEVER_OPEN] {
        let error = with_inherited_socket(raw, |_| ()).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EBADF), "{raw}");
        let error = readiness_writer(raw).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EBADF), "{raw}");
    }
    let file = std::fs::File::open("/dev/null").unwrap();
    let error = with_inherited_socket(file.as_raw_fd(), |_| ()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    let (socket, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
    let seen = with_inherited_socket(socket.as_raw_fd(), |fd| fd.as_raw_fd()).unwrap();
    assert_eq!(seen, socket.as_raw_fd());
}

#[test]
fn only_the_four_managed_mount_attributes_can_be_set() {
    use rustix::mount::MountAttrFlags as A;
    let managed =
        A::MOUNT_ATTR_RDONLY | A::MOUNT_ATTR_NOSUID | A::MOUNT_ATTR_NODEV | A::MOUNT_ATTR_NOEXEC;
    for bits in 0..=managed.bits() {
        let attr = mount_attr(A::from_bits_retain(bits)).unwrap();
        assert_eq!(attr.attr_set, u64::from(bits));
        assert_eq!(attr.attr_clr, u64::from(managed.bits() & !bits));
        assert_eq!((attr.propagation, attr.userns_fd), (0, 0));
    }
    for outside in [
        A::MOUNT_ATTR_NOATIME,
        A::MOUNT_ATTR_RDONLY | A::MOUNT_ATTR_NOSYMFOLLOW,
    ] {
        let error = mount_attr(outside).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EINVAL), "{outside:?}");
    }
}

#[test]
fn closing_inherited_descriptors_never_touches_stdio() {
    close_inherited(5..5).unwrap();
    close_inherited(0..0).unwrap();
    for range in [0..4, 2..4, -1..4] {
        let error = close_inherited(range.clone()).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EBADF), "{range:?}");
    }
}

#[test]
#[ignore = "closes descriptors of the entire test process"]
fn close_inherited_fixture() {
    let open = |fd: i32| std::fs::read_link(format!("/proc/self/fd/{fd}")).is_ok();
    let pipes: Vec<i32> = (0..3)
        .flat_map(|_| {
            let (reader, writer) = std::io::pipe().unwrap();
            [OwnedFd::from(reader), OwnedFd::from(writer)].map(IntoRawFd::into_raw_fd)
        })
        .collect();
    let (low, high) = (pipes[1], pipes[4]);
    close_inherited(low..high).unwrap();
    for fd in pipes {
        assert_eq!(open(fd), !(low..high).contains(&fd), "{fd}");
    }
    assert!((0..3).all(open), "stdio stays open");
}

/// Everything `harden_process` changes, in a process of its own.
#[test]
#[ignore = "changes process-wide limits, umask, directory and dumpability"]
fn process_fixture() {
    use crate::spec::{CompiledRlimits, RlimitPair};
    use rustix::process::{DumpableBehavior, Resource, dumpable_behavior, getrlimit};
    let limit = |resource| {
        let got = getrlimit(resource);
        (got.current, got.maximum)
    };
    let cwd = std::env::temp_dir();
    let missing = cwd.join(format!("billet-missing-{}", std::process::id()));
    let config = |cwd| ProcessConfig {
        mdwe: true,
        cwd: Some(cwd),
        umask: Some(0o027),
        rlimits: CompiledRlimits {
            nofile: Some(RlimitPair {
                soft: 64,
                hard: 128,
            }),
            ..CompiledRlimits::default()
        },
    };
    // Before hardening, as confinement does: a process that is no longer
    // dumpable cannot write its own /proc files without privileges.
    set_oom_score_adj(500).unwrap();
    let adj = std::fs::read_to_string("/proc/self/oom_score_adj").unwrap();
    assert_eq!(adj.trim(), "500");

    assert_eq!(
        harden_process(&config(&missing)).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    harden_process(&config(&cwd)).unwrap();

    assert_eq!(dumpable_behavior().unwrap(), DumpableBehavior::NotDumpable);
    assert_eq!(limit(Resource::Core), (Some(0), Some(0)));
    assert_eq!(limit(Resource::Rtprio), (Some(0), Some(0)));
    assert_eq!(limit(Resource::Nofile), (Some(64), Some(128)));
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    assert!(status.contains("Umask:\t0027\n"), "{status}");
    assert_eq!(
        std::env::current_dir().unwrap(),
        cwd.canonicalize().unwrap()
    );
    // MDWE: memory that was writable can never become executable.
    let page = memmap2::MmapMut::map_anon(4096).unwrap();
    let error = page.make_exec().unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EACCES));
}
