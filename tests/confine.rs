// SPDX-License-Identifier: Apache-2.0

//! End-to-end checks of each confinement layer on the running kernel.
//!
//! Each test runs this test binary again under billet, selecting the `probe`
//! test with `BILLET_PROBE=<action>`. The probe performs one operation and exits with
//! 0 on success or the raw errno on failure; a seccomp kill shows up as SIGSYS.
//! Probes run with `--rx /` so the test binary and its libraries can execute.
//!
//! seccomp policies are OCI profiles, written here as JSON exactly as a service
//! would. The probe is the Rust test harness, so the base profile allows what it
//! needs. Probes use only safe APIs (std, nix, memmap2).
//!
//! Requires Linux with Landlock ABI v6 and seccomp (kernel >= 6.12).

mod common;

use common::output::show;
use std::collections::BTreeMap;
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use assert_cmd::assert::OutputAssertExt;
use assert_cmd::cargo::cargo_bin;
use billet::Restriction;
use nix::sys::socket::{AddressFamily, SockFlag, SockType, socket};
use predicates::str::{contains, is_empty};
use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, apply_filter};
use serde_json::{Value, json};
use tempfile::{TempDir, TempPath};
use wait_timeout::ChildExt;

/// How long a probe may run before it is killed and its test fails.
const PROBE_DEADLINE: Duration = Duration::from_secs(30);

/// What the probe (the Rust test harness and its threads) needs. Names only one
/// architecture has are skipped on the other.
const BASE: &[&str] = &[
    "read",
    "write",
    "readv",
    "writev",
    "pread64",
    "pwrite64",
    "close",
    "lseek",
    "fcntl",
    "ioctl",
    "dup",
    "dup3",
    "pipe2",
    "ppoll",
    "pselect6",
    "epoll_create1",
    "epoll_ctl",
    "epoll_pwait",
    "epoll_pwait2",
    "eventfd2",
    "openat",
    "fstat",
    "statx",
    "readlinkat",
    "faccessat",
    "faccessat2",
    "getdents64",
    "getcwd",
    "brk",
    "mmap",
    "munmap",
    "mprotect",
    "mremap",
    "madvise",
    "rt_sigaction",
    "rt_sigprocmask",
    "rt_sigreturn",
    "sigaltstack",
    "restart_syscall",
    "tkill",
    "tgkill",
    "futex",
    "set_tid_address",
    "exit",
    "exit_group",
    "execve",
    "getpid",
    "gettid",
    "getppid",
    "getuid",
    "geteuid",
    "getgid",
    "getegid",
    "getresuid",
    "getresgid",
    "uname",
    "getrandom",
    "prctl",
    "prlimit64",
    "sched_yield",
    "sched_getaffinity",
    "clock_gettime",
    "clock_getres",
    "clock_nanosleep",
    "nanosleep",
    "gettimeofday",
    "newfstatat",
    "open",
    "stat",
    "lstat",
    "poll",
    "select",
    "pipe",
    "dup2",
    "access",
    "readlink",
    "getdents",
    "epoll_wait",
    "epoll_create",
    "eventfd",
    "arch_prctl",
    "time",
    "getrlimit",
    "fstatat",
    "clone",
    "clone3",
    "membarrier",
    "set_robust_list",
    "get_robust_list",
    "rseq",
    "socket",
    "socketpair",
    "bind",
    "listen",
    "accept",
    "accept4",
    "connect",
    "shutdown",
    "getsockname",
    "getpeername",
    "getsockopt",
    "setsockopt",
    "sendto",
    "sendmsg",
    "sendmmsg",
    "recvfrom",
    "recvmsg",
    "recvmmsg",
    "unlinkat",
    "renameat2",
    "mkdirat",
    "fchmod",
    "fchmodat",
    "fchown",
    "fchownat",
    "ftruncate",
    "fsync",
    "fdatasync",
    "umask",
    "utimensat",
    "unlink",
    "rename",
    "renameat",
    "mkdir",
    "rmdir",
    "chmod",
    "chown",
    "lchown",
    "creat",
    "wait4",
    "waitid",
    "kill",
    "setsid",
    "setpgid",
    "getpgid",
    "chdir",
    "fchdir",
    "fork",
    "vfork",
    "setitimer",
    "getitimer",
    "timerfd_create",
    "timerfd_settime",
    "timerfd_gettime",
    "alarm",
];

/// `EAFNOSUPPORT`, `ENOSYS`, and the `AF_*` numbers, as OCI profiles spell them.
const fn n(value: i32) -> u64 {
    value.unsigned_abs() as u64
}

/// billet run as root refuses a spec that leaves the daemon's UID or GID
/// unset. As root, a test that sets neither keeps root with `allowRoot`.
fn with_identity(spec: &Value) -> Value {
    use rustix::process::{geteuid, getuid};
    let mut spec = spec.clone();
    let chosen = ["uid", "gid"]
        .iter()
        .all(|id| spec["creds"].get(id).is_some());
    if (getuid().is_root() || geteuid().is_root()) && !chosen {
        spec["allowRoot"] = json!(true);
    }
    spec
}

/// `spec` in a temporary file, removed when the returned path is dropped.
fn write_spec(spec: &Value) -> TempPath {
    let mut file = tempfile::Builder::new()
        .prefix("billet-spec-")
        .suffix(".json")
        .tempfile()
        .unwrap();
    serde_json::to_writer(&mut file, &with_identity(spec)).unwrap();
    file.into_temp_path()
}

fn build_spec(
    default: &str,
    extra: &[Value],
    grants: &[(&str, &str)],
    bind_tcp: &[u16],
    connect_tcp: &[u16],
) -> TempPath {
    let mut syscalls = vec![json!({ "names": BASE, "action": "SCMP_ACT_ALLOW" })];
    syscalls.extend_from_slice(extra);
    let mut json_grants = vec![json!({ "path": "/", "access": "rx" })];
    for &(path, access) in grants {
        json_grants.push(json!({ "path": path, "access": access }));
    }
    write_spec(&json!({
        "landlock": {
            "grants": json_grants,
            "bindTcp": bind_tcp,
            "connectTcp": connect_tcp,
        },
        "seccomp": {
            "defaultAction": default,
            "syscalls": syscalls,
        }
    }))
}

fn seccomp_profile(default: &str, extra: &[Value]) -> Value {
    let mut syscalls = vec![json!({ "names": BASE, "action": "SCMP_ACT_ALLOW" })];
    syscalls.extend_from_slice(extra);
    json!({ "defaultAction": default, "syscalls": syscalls })
}

fn base_spec() -> TempPath {
    build_spec("SCMP_ACT_KILL_PROCESS", &[], &[], &[], &[])
}

/// W^X (`mmap` `PROT_WRITE|PROT_EXEC` and `mprotect` `PROT_EXEC` killed).
fn w_xor_x() -> [Value; 2] {
    [
        json!({ "names": ["mmap"], "action": "SCMP_ACT_KILL_PROCESS",
                "args": [{ "index": 2, "value": 6, "valueTwo": 6, "op": "SCMP_CMP_MASKED_EQ" }] }),
        json!({ "names": ["mprotect"], "action": "SCMP_ACT_KILL_PROCESS",
                "args": [{ "index": 2, "value": 4, "valueTwo": 4, "op": "SCMP_CMP_MASKED_EQ" }] }),
    ]
}

/// `prlimit64` on any process but the caller is killed (the kernel allows it
/// for any same-uid process otherwise).
fn prlimit_self_only() -> Value {
    json!({ "names": ["prlimit64"], "action": "SCMP_ACT_KILL_PROCESS",
            "args": [{ "index": 0, "value": 0, "valueTwo": 0, "op": "SCMP_CMP_NE" }] })
}

/// `socket()` outside `families` gets `EAFNOSUPPORT`.
fn socket_families(families: &[i32]) -> Value {
    let args: Vec<Value> = families
        .iter()
        .map(|&af| json!({ "index": 0, "value": n(af), "valueTwo": 0, "op": "SCMP_CMP_NE" }))
        .collect();
    json!({ "names": ["socket"], "action": "SCMP_ACT_ERRNO",
            "errnoRet": n(libc::EAFNOSUPPORT), "args": args })
}

/// `billet --spec <SPEC>`, ready for `-- CMD...`.
fn billet(spec: &Path) -> Command {
    let mut command = Command::new(cargo_bin!("billet"));
    command.arg("--spec").arg(spec);
    command
}

/// Run `BILLET_PROBE=action` under `billet --spec <spec>`. A probe that outlives
/// [`PROBE_DEADLINE`] is killed, so a bad probe fails its test instead of hanging.
fn probe_with(spec: &Path, action: &str) -> Output {
    let exe = std::env::current_exe().unwrap();
    let mut child = billet(spec)
        .arg("--")
        .arg(exe)
        .args([
            "probe",
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("BILLET_PROBE", action)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if child.wait_timeout(PROBE_DEADLINE).unwrap().is_none() {
        child.kill().unwrap();
        panic!("probe {action:?} did not finish within {PROBE_DEADLINE:?}");
    }
    child.wait_with_output().unwrap()
}

/// Run `BILLET_PROBE=action` with the base spec.
fn run_probe(grants: &[(&str, &str)], action: &str) -> Output {
    let spec = build_spec("SCMP_ACT_KILL_PROCESS", &[], grants, &[], &[]);
    probe_with(&spec, action)
}

fn code(out: &Output) -> Option<i32> {
    out.status.code()
}

fn killed_by_sigsys(out: &Output) -> bool {
    out.status.signal() == Some(libc::SIGSYS)
}

/// A policy without `namespaces` or `cgroup`, where billet becomes the service.
#[test]
fn a_service_inherits_no_ignored_or_blocked_signals() {
    use nix::sys::signal::{SigSet, Signal};
    let dir = scratch_dir("signals");
    let spec = dir.path().join("spec.json");
    std::fs::write(
        &spec,
        r#"{"landlock": {"grants": [{"path": "/", "access": "rx"}]}, "allowRoot": true}"#,
    )
    .unwrap();
    // The launcher ignores two signals and blocks a third.
    let launch = |program: &std::ffi::OsStr, args: &[&std::ffi::OsStr]| {
        let mut blocked = SigSet::empty();
        blocked.add(Signal::SIGALRM);
        let previous = blocked
            .thread_swap_mask(nix::sys::signal::SigmaskHow::SIG_BLOCK)
            .unwrap();
        let out = Command::new("sh")
            .args(["-c", r#"trap '' HUP TERM; exec "$@""#, "sh"])
            .arg(program)
            .args(args)
            .output();
        previous.thread_set_mask().unwrap();
        let out = out.unwrap();
        assert!(out.status.success(), "{}", show(&out));
        let status = String::from_utf8(out.stdout).unwrap();
        ["SigBlk:", "SigIgn:"].map(|field| {
            let value = status.lines().find_map(|line| line.strip_prefix(field));
            u64::from_str_radix(value.unwrap().trim(), 16).unwrap()
        })
    };
    let bit = |signal: Signal| 1u64 << (signal as i32 - 1);
    let status = ["cat", "/proc/self/status"].map(std::ffi::OsStr::new);
    let [blocked, ignored] = launch(status[0], &status[1..]);
    assert_ne!(blocked & bit(Signal::SIGALRM), 0);
    assert_ne!(ignored & bit(Signal::SIGHUP), 0);
    assert_ne!(ignored & bit(Signal::SIGTERM), 0);
    let billet = cargo_bin!("billet");
    let args = [
        "--spec".as_ref(),
        spec.as_os_str(),
        "--".as_ref(),
        status[0],
        status[1],
    ];
    assert_eq!(launch(billet.as_os_str(), &args), [0, 0]);
}

fn scratch_dir(name: &str) -> TempDir {
    tempfile::Builder::new()
        .prefix(&format!("billet-{name}-"))
        .tempdir()
        .unwrap()
}

/// 0 on success, else the errno.
fn io_code<T>(result: std::io::Result<T>) -> i32 {
    result.map_or_else(|e| e.raw_os_error().unwrap_or(1), |_| 0)
}

/// 0 on success, else the errno.
fn nix_code<T>(result: nix::Result<T>) -> i32 {
    result.map_or_else(|errno| errno as i32, |_| 0)
}

/// `socket:<family>,<type>`, e.g. `socket:netlink,raw`.
fn probe_socket(arg: &str) -> i32 {
    let (family, ty) = arg.split_once(',').unwrap();
    let family = match family {
        "inet" => AddressFamily::Inet,
        "netlink" => AddressFamily::Netlink,
        "packet" => AddressFamily::Packet,
        "alg" => AddressFamily::Alg,
        "key" => AddressFamily::Key,
        other => panic!("unknown family {other}"),
    };
    let ty = match ty {
        "dgram" => SockType::Datagram,
        "raw" => SockType::Raw,
        "seqpacket" => SockType::SeqPacket,
        other => panic!("unknown socket type {other}"),
    };
    nix_code(socket(family, ty, SockFlag::empty(), None))
}

/// Map a page read-write, then ask for it to become executable (W^X violation).
fn probe_write_then_exec() -> i32 {
    let page = memmap2::MmapMut::map_anon(4096).unwrap();
    io_code(page.make_exec())
}

fn reexec_probe(arg: &str) -> ! {
    let error = Command::new(std::env::current_exe().unwrap())
        .args([
            "probe",
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("BILLET_PROBE", format!("inherited:{arg}"))
        .exec();
    panic!("second exec failed: {error}");
}

fn probe_inherited_restrictions(arg: &str) -> i32 {
    assert!(rustix::thread::no_new_privs().unwrap());
    assert_eq!(nix_code(nix::sys::personality::get()), libc::ENOTTY);
    assert_eq!(io_code(std::fs::write(arg, b"changed")), libc::EACCES);
    assert_eq!(probe_write_then_exec(), libc::EACCES);
    println!("inherited-probe-ran");
    0
}

fn probe_stack(arg: &str) -> i32 {
    println!("stack-probe-ran");
    assert_eq!(std::process::id(), 2);
    assert_eq!(nix::unistd::geteuid().as_raw(), 65534);
    assert_eq!(nix::unistd::getegid().as_raw(), 65534);
    assert!(!Path::new("/sys").exists());
    assert_eq!(
        std::fs::read("/proc/version").unwrap_err().raw_os_error(),
        Some(libc::EACCES)
    );
    assert!(
        std::fs::read_to_string("/proc/self/cgroup")
            .unwrap()
            .contains(arg)
    );
    assert_eq!(nix_code(nix::sys::personality::get()), libc::ENOTTY);
    0
}

/// The probe body. Ignored by default; only meaningful with `BILLET_PROBE` set.
#[test]
#[ignore = "probe body; run under billet by the other tests"]
fn probe() {
    let Ok(action) = std::env::var("BILLET_PROBE") else {
        return;
    };
    let (verb, arg) = action.split_once(':').unwrap_or((&action, ""));
    let status = match verb {
        "read" => io_code(std::fs::read(arg)),
        "write" => io_code(std::fs::write(arg, b"x")),
        "connect" => io_code(TcpStream::connect(("127.0.0.1", arg.parse().unwrap()))),
        "bind" => io_code(TcpListener::bind(("127.0.0.1", arg.parse().unwrap()))),
        "socket" => probe_socket(arg),
        "unix" => io_code(UnixStream::connect(arg)),
        "udp" => probe_udp(arg),
        "abstract" => io_code(UnixStream::connect_addr(
            &SocketAddr::from_abstract_name(arg).unwrap(),
        )),
        "ioctl" => {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/ptmx")
                .unwrap();
            io_code(rustix::termios::tcgetattr(file).map_err(Into::into))
        }
        "reexec" => reexec_probe(arg),
        "inherited" => probe_inherited_restrictions(arg),
        "scrubbed" => {
            let core = rustix::process::getrlimit(rustix::process::Resource::Core);
            assert_eq!((core.current, core.maximum), (Some(0), Some(0)));
            assert_eq!(std::env::var("BILLET_VALUE").unwrap(), "explicit");
            assert!(std::env::var_os("SUPERVISOR_SECRET").is_none());
            assert!(std::env::var_os("LD_LIBRARY_PATH").is_none());
            println!("scrubbed-probe-ran");
            0
        }
        "fds" => {
            let entries = std::fs::read_dir("/proc/self/fd").unwrap();
            for entry in entries.flatten() {
                if let Ok(target) = std::fs::read_link(entry.path()) {
                    assert_ne!(target, Path::new(arg), "leaked fd");
                }
            }
            println!("fd-probe-ran");
            0
        }
        "keepfd" => i32::from(std::fs::write(format!("/proc/self/fd/{arg}"), b"ready\n").is_err()),
        "uid" => {
            println!("effective uid {}", rustix::process::geteuid().as_raw());
            0
        }
        "env" => i32::from(std::env::var("BILLET_VALUE").as_deref() != Ok("a=b c")),
        "stack" => probe_stack(arg),
        "wx" => probe_write_then_exec(),
        "ptrace" => nix_code(nix::sys::ptrace::traceme()),
        "personality" => nix_code(nix::sys::personality::get()),
        "mount" => nix_code(nix::mount::mount(
            None::<&str>,
            "/tmp",
            Some("tmpfs"),
            nix::mount::MsFlags::empty(),
            None::<&str>,
        )),
        "prlimit_self" => {
            let limit = rustix::process::getrlimit(rustix::process::Resource::Nofile);
            io_code(
                rustix::process::prlimit(None, rustix::process::Resource::Nofile, limit)
                    .map_err(std::io::Error::from),
            )
        }
        "prlimit_other" => {
            let pid = rustix::process::Pid::from_raw(arg.parse().unwrap());
            let small = rustix::process::Rlimit {
                current: Some(64),
                maximum: Some(64),
            };
            io_code(
                rustix::process::prlimit(pid, rustix::process::Resource::Nofile, small)
                    .map_err(std::io::Error::from),
            )
        }
        "signal" => {
            let pid = nix::unistd::Pid::from_raw(arg.parse().unwrap());
            nix_code(nix::sys::signal::kill(pid, None))
        }
        "process_settings" => probe_process_settings(arg),
        "spawn_child" => probe_spawn_child(),
        "workers" => probe_workers(),
        "worker_child" => {
            assert_eq!(nix::unistd::getppid().as_raw(), 2);
            assert_worker_policy(arg.parse().unwrap());
            0
        }
        "self_sandbox" => probe_self_sandbox(arg),
        "listen" => probe_listen(arg),
        "noop" => 0,
        other => panic!("unknown probe {other}"),
    };
    std::process::exit(status);
}

fn probe_process_settings(expected_cwd: &str) -> i32 {
    use rustix::process::Resource;
    let cwd = std::env::current_dir().unwrap();
    assert_eq!(cwd, Path::new(expected_cwd));
    let nofile = rustix::process::getrlimit(rustix::process::Resource::Nofile);
    assert_eq!((nofile.current, nofile.maximum), (Some(64), Some(128)));
    let limit = |resource| {
        let limit = rustix::process::getrlimit(resource);
        (limit.current, limit.maximum)
    };
    assert_eq!(limit(Resource::Fsize), (Some(4096), Some(4096)));
    assert_eq!(limit(Resource::Stack), (Some(8 << 20), Some(16 << 20)));
    assert_eq!(limit(Resource::Msgqueue), (Some(8192), Some(8192)));
    // Not in the spec, so forced to zero: no real-time scheduling.
    assert_eq!(limit(Resource::Rtprio), (Some(0), Some(0)));
    let adj = std::fs::read_to_string("/proc/self/oom_score_adj").unwrap();
    assert_eq!(adj.trim(), "500");
    let old = rustix::process::umask(rustix::fs::Mode::empty());
    assert_eq!(old.bits(), 0o077);
    println!("process-settings-ok");
    0
}

/// `listen:<udp port>,<tcp port>`: billet passed a UDP socket on 127.0.0.1 as
/// descriptor 3 and a listening TCP socket as descriptor 4 (`LISTEN_FDS`).
fn probe_listen(arg: &str) -> i32 {
    use nix::sys::socket::{MsgFlags, SockaddrIn, getsockname, recvfrom, sendto};
    let (udp, tcp) = arg.split_once(',').unwrap();
    let (udp, tcp): (u16, u16) = (udp.parse().unwrap(), tcp.parse().unwrap());
    let pid = std::process::id().to_string();
    assert_eq!(std::env::var("LISTEN_PID").as_deref(), Ok(pid.as_str()));
    assert_eq!(std::env::var("LISTEN_FDS").as_deref(), Ok("2"));
    assert_eq!(
        std::env::var("LISTEN_FDNAMES").as_deref(),
        Ok("dgram:stream")
    );
    let dgram = SockaddrIn::new(127, 0, 0, 1, udp);
    assert_eq!(getsockname::<SockaddrIn>(3).unwrap(), dgram);
    sendto(3, b"ping", &dgram, MsgFlags::empty()).unwrap();
    let mut buf = [0; 8];
    let (len, _) = recvfrom::<SockaddrIn>(3, &mut buf).unwrap();
    assert_eq!(&buf[..len], b"ping");
    assert_eq!(
        getsockname::<SockaddrIn>(4).unwrap(),
        SockaddrIn::new(127, 0, 0, 1, tcp)
    );
    // The kernel completes the handshake only if descriptor 4 is listening.
    io_code(TcpStream::connect(("127.0.0.1", tcp)))
}

/// Act as a daemon that sandboxes itself: install its own seccomp filter (as
/// libseccomp does, after setting `no_new_privs`) and Landlock ruleset, check
/// that both took, then try a syscall billet's filter forbids.
fn probe_self_sandbox(path: &str) -> i32 {
    std::fs::write(path, b"before").unwrap();
    let filter = SeccompFilter::new(
        BTreeMap::from([(libc::SYS_getcwd, Vec::new())]),
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM.unsigned_abs()),
        std::env::consts::ARCH.try_into().unwrap(),
    )
    .unwrap();
    apply_filter(&BpfProgram::try_from(filter).unwrap()).unwrap();
    assert_eq!(io_code(std::env::current_dir()), libc::EPERM);
    billet::spec::compile(
        serde_json::from_str(r#"{"landlock":{"grants":[{"path":"/","access":"rx"}]}}"#).unwrap(),
        Path::new("/self-sandbox"),
        billet::seccomp::NATIVE,
    )
    .unwrap()
    .landlock
    .unwrap()
    .as_policy()
    .apply()
    .unwrap();
    assert_eq!(io_code(std::fs::write(path, b"after")), libc::EACCES);
    println!("self-sandboxed");
    nix_code(nix::sys::ptrace::traceme())
}

fn assert_worker_policy(cpu: usize) {
    let allowed = rustix::thread::sched_getaffinity(None).unwrap();
    assert_eq!(allowed.count(), 1);
    assert!(allowed.is_set(cpu));
    assert!(rustix::thread::no_new_privs().unwrap());
    assert_eq!(io_code(std::fs::write("/tmp/denied", b"x")), libc::EACCES);
}

fn probe_workers() -> i32 {
    use rustix::thread::{CpuSet, sched_getaffinity, sched_setaffinity};
    assert_eq!(std::process::id(), 2);
    let allowed = sched_getaffinity(None).unwrap();
    let cpus: Vec<_> = (0..CpuSet::MAX_CPU)
        .filter(|&cpu| allowed.is_set(cpu))
        .take(2)
        .collect();
    assert_eq!(cpus.len(), 2);
    let barrier = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        for cpu in cpus {
            let barrier = &barrier;
            scope.spawn(move || {
                let mut one = CpuSet::new();
                one.set(cpu);
                sched_setaffinity(None, &one).unwrap();
                barrier.wait();
                assert_worker_policy(cpu);
                let status = Command::new(std::env::current_exe().unwrap())
                    .args(["probe", "--exact", "--ignored", "--test-threads=1"])
                    .env("BILLET_PROBE", format!("worker_child:{cpu}"))
                    .status()
                    .unwrap();
                assert!(status.success(), "child on CPU {cpu}: {status}");
            });
        }
    });
    0
}

fn probe_spawn_child() -> i32 {
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["probe", "--exact", "--ignored", "--test-threads=1"])
        .env("BILLET_PROBE", "noop")
        .status()
        .unwrap();
    i32::from(!status.success())
}

// --- Landlock: filesystem ---------------------------------------------------

#[test]
fn rw_paths_are_writable_and_nothing_else_is() {
    let rw_tmp = scratch_dir("rw");
    let rw = rw_tmp.path();
    let other_tmp = scratch_dir("other");
    let other = other_tmp.path();
    let (rw_file, other_file) = (rw.join("f"), other.join("f"));
    let rw_path = rw.to_str().unwrap();

    let out = run_probe(&[(rw_path, "rw")], &format!("write:{}", rw_file.display()));
    assert_eq!(code(&out), Some(0), "{}", show(&out));
    let out = run_probe(
        &[(rw_path, "rw")],
        &format!("write:{}", other_file.display()),
    );
    assert_eq!(code(&out), Some(libc::EACCES), "{}", show(&out));
    assert!(!other_file.exists());
}

#[test]
fn read_only_paths_cannot_be_written() {
    let dir_tmp = scratch_dir("ro");
    let dir = dir_tmp.path();
    std::fs::write(dir.join("f"), b"data").unwrap();
    let grants = [(dir.to_str().unwrap(), "ro")];
    assert_eq!(
        code(&run_probe(
            &grants,
            &format!("read:{}", dir.join("f").display())
        )),
        Some(0)
    );
    assert_eq!(
        code(&run_probe(
            &grants,
            &format!("write:{}", dir.join("f").display())
        )),
        Some(libc::EACCES)
    );
}

#[test]
fn writable_grant_does_not_follow_symlinks_to_read_only_files() {
    let dir_tmp = scratch_dir("symlink-grants");
    let dir = dir_tmp.path();
    let rw = dir.join("rw");
    std::fs::create_dir(&rw).unwrap();
    let protected = dir.join("protected");
    std::fs::write(&protected, b"unchanged").unwrap();
    let grants = [(rw.to_str().unwrap(), "rw")];
    for (name, target) in [
        ("absolute", protected.as_path()),
        ("relative", Path::new("../protected")),
    ] {
        let link = rw.join(name);
        std::os::unix::fs::symlink(target, &link).unwrap();
        let out = run_probe(&grants, &format!("write:{}", link.display()));
        assert_eq!(code(&out), Some(libc::EACCES), "{}", show(&out));
        assert_eq!(std::fs::read(&protected).unwrap(), b"unchanged");
    }
    let inside = rw.join("inside");
    std::os::unix::fs::symlink("target", &inside).unwrap();
    let out = run_probe(&grants, &format!("write:{}", inside.display()));
    assert_eq!(code(&out), Some(0), "{}", show(&out));
    assert_eq!(std::fs::read(rw.join("target")).unwrap(), b"x");
    dir_tmp.close().unwrap();
}

#[test]
fn a_missing_path_fails_before_exec() {
    let spec = build_spec(
        "SCMP_ACT_KILL_PROCESS",
        &[],
        &[("/nonexistent/billet", "ro")],
        &[],
        &[],
    );
    let out = billet(&spec)
        .args(["--", "/bin/sh", "-c", "echo started"])
        .output()
        .unwrap();
    assert_eq!(code(&out), Some(1));
    assert_eq!(out.stdout, [] as [u8; 0]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("/nonexistent/billet"));
}

// --- Landlock: TCP ------------------------------------------------------------

#[test]
fn tcp_connect_needs_an_allowlisted_port() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let action = format!("connect:{port}");
    assert_eq!(code(&run_probe(&[], &action)), Some(libc::EACCES));
    let spec = build_spec("SCMP_ACT_KILL_PROCESS", &[], &[], &[], &[port]);
    assert_eq!(code(&probe_with(&spec, &action)), Some(0));
}

#[test]
fn tcp_bind_needs_an_allowlisted_port() {
    // Find a free port, release it, and let the probe try to bind it.
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let action = format!("bind:{port}");
    assert_eq!(code(&run_probe(&[], &action)), Some(libc::EACCES));
    let spec = build_spec("SCMP_ACT_KILL_PROCESS", &[], &[], &[port], &[]);
    assert_eq!(code(&probe_with(&spec, &action)), Some(0));
}

// --- Landlock: scopes -----------------------------------------------------------

#[test]
#[ignore = "helper process"]
fn outside() {
    std::thread::sleep(Duration::from_secs(30));
}

fn outside_process() -> std::process::Child {
    Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "outside"])
        .stdout(Stdio::null())
        .spawn()
        .unwrap()
}

#[test]
fn signals_cannot_leave_the_domain() {
    let mut outside = outside_process();
    let out = run_probe(&[], &format!("signal:{}", outside.id()));
    outside.kill().unwrap();
    outside.wait().unwrap();
    assert_eq!(code(&out), Some(libc::EPERM), "{}", show(&out));
}

// --- seccomp ------------------------------------------------------------------------

#[test]
fn syscalls_outside_the_profile_kill_the_process() {
    for action in ["ptrace", "mount", "personality"] {
        assert!(killed_by_sigsys(&run_probe(&[], action)), "{action}");
    }
}

#[test]
fn write_xor_execute_survives_exec() {
    let wx = build_spec("SCMP_ACT_KILL_PROCESS", &w_xor_x(), &[], &[], &[]);
    assert!(killed_by_sigsys(&probe_with(&wx, "wx")));
    // With permissive mprotect rules the kernel itself enforces MDWE.
    assert_eq!(code(&run_probe(&[], "wx")), Some(libc::EACCES));
    let jit = write_spec(&json!({"mdwe":false,
        "landlock":{"grants":[{"path":"/","access":"rx"}]}}));
    assert_eq!(code(&probe_with(&jit, "wx")), Some(0));
}

#[test]
fn permissive_defaults_stop_before_exec() {
    for default in ["SCMP_ACT_ALLOW", "SCMP_ACT_LOG", "SCMP_ACT_TRACE"] {
        let spec = build_spec(default, &w_xor_x(), &[], &[], &[]);
        let out = billet(&spec)
            .args(["--", "/bin/sh", "-c", "echo started"])
            .output()
            .unwrap();
        assert_eq!(code(&out), Some(1), "{}", show(&out));
        assert_eq!(out.stdout, b"");
        assert!(String::from_utf8_lossy(&out.stderr).contains("denylist"));
    }
}

#[test]
fn explicit_log_rules_keep_the_default_deny_policy() {
    let base: Vec<_> = BASE
        .iter()
        .copied()
        .filter(|&name| name != "socket")
        .collect();
    let [mmap, mprotect] = w_xor_x();
    let spec = write_spec(&json!({"seccomp": {
        "defaultAction": "SCMP_ACT_KILL_PROCESS",
        "syscalls": [
            {"names": base, "action": "SCMP_ACT_ALLOW"},
            {"names": ["socket"], "action": "SCMP_ACT_LOG"},
            mmap, mprotect
        ]
    }}));
    assert!(killed_by_sigsys(&probe_with(&spec, "wx")));
    assert_eq!(code(&probe_with(&spec, "socket:inet,dgram")), Some(0));
    assert!(killed_by_sigsys(&probe_with(&spec, "personality")));
}

#[test]
fn prlimit_reaches_only_the_caller() {
    let spec = build_spec(
        "SCMP_ACT_KILL_PROCESS",
        &[prlimit_self_only()],
        &[],
        &[],
        &[],
    );
    assert_eq!(code(&probe_with(&spec, "prlimit_self")), Some(0));
    // A process outside the Landlock domain, with the same uid: changing its limits is killed.
    let mut outside = outside_process();
    let out = probe_with(&spec, &format!("prlimit_other:{}", outside.id()));
    outside.kill().unwrap();
    outside.wait().unwrap();
    assert!(killed_by_sigsys(&out), "{}", show(&out));
}

fn sock(families: &[i32], family_and_type: &str) -> Option<i32> {
    let spec = build_spec(
        "SCMP_ACT_KILL_PROCESS",
        &[socket_families(families)],
        &[],
        &[],
        &[],
    );
    code(&probe_with(&spec, &format!("socket:{family_and_type}")))
}

#[test]
fn sockets_outside_the_families_get_eafnosupport() {
    let ip = [libc::AF_UNIX, libc::AF_INET, libc::AF_INET6];
    assert_eq!(sock(&ip, "inet,dgram"), Some(0));
    assert_eq!(sock(&ip, "packet,raw"), Some(libc::EAFNOSUPPORT));
    assert_eq!(sock(&ip, "netlink,raw"), Some(libc::EAFNOSUPPORT));
    let ip_netlink = [
        libc::AF_UNIX,
        libc::AF_INET,
        libc::AF_INET6,
        libc::AF_NETLINK,
    ];
    assert_eq!(sock(&ip_netlink, "netlink,raw"), Some(0));
    assert_eq!(sock(&ip_netlink, "alg,seqpacket"), Some(libc::EAFNOSUPPORT));
    assert_eq!(sock(&ip_netlink, "key,raw"), Some(libc::EAFNOSUPPORT));
}

#[test]
fn a_refused_profile_fails_before_exec() {
    let permits_ptrace = build_spec(
        "SCMP_ACT_KILL_PROCESS",
        &[json!({ "names": ["ptrace"], "action": "SCMP_ACT_ALLOW" })],
        &[],
        &[],
        &[],
    );
    let out = billet(&permits_ptrace)
        .args(["--", "/bin/sh", "-c", "echo started"])
        .output()
        .unwrap();
    assert_eq!(code(&out), Some(1));
    assert_eq!(out.stdout, b"");
    assert!(String::from_utf8_lossy(&out.stderr).contains("ptrace may never be permitted"));
}

#[test]
fn explicit_seccomp_denial_does_not_lock_out_multi_filter_install() {
    let deny_seccomp = json!({
        "names": ["seccomp"],
        "action": "SCMP_ACT_ERRNO",
        "errnoRet": 1
    });
    let spec = build_spec("SCMP_ACT_KILL_PROCESS", &[deny_seccomp], &[], &[], &[]);
    let out = probe_with(&spec, "prlimit_self");
    assert_eq!(code(&out), Some(0), "{}", show(&out));
}

#[test]
fn check_spec_lists_what_it_permits() {
    let out = Command::new(cargo_bin!("billet"))
        .arg("--check-spec")
        .arg(base_spec().as_os_str())
        .output()
        .unwrap();
    assert_eq!(code(&out), Some(0), "{}", show(&out));
    let listed = String::from_utf8(out.stdout).unwrap();
    assert!(listed.lines().any(|l| l == "execve"));
    assert!(!listed.lines().any(|l| l == "ptrace"));
}

#[test]
fn check_spec_compiles_for_the_requested_target() {
    // Only x86_64 has open. Its conditional rules exceed the cBPF program
    // size limit on x86_64 and are omitted entirely on aarch64.
    let rules: Vec<_> = (0..1024)
        .map(|flags| {
            json!({ "names": ["open"], "action": "SCMP_ACT_ERRNO", "errnoRet": 1,
            "args": [{ "index": 1, "value": flags, "op": "SCMP_CMP_EQ" }] })
        })
        .collect();
    let spec = write_spec(&json!({ "seccomp": seccomp_profile("SCMP_ACT_KILL_PROCESS", &rules) }));
    let check = |arch| {
        Command::new(cargo_bin!("billet"))
            .arg("--check-spec")
            .arg(&spec)
            .args(["--arch", arch])
            .output()
            .unwrap()
    };
    let arm = check("aarch64");
    assert_eq!(code(&arm), Some(0), "{}", show(&arm));
    let x86 = check("x86_64");
    x86.assert()
        .code(1)
        .stdout(is_empty())
        .stderr(contains("compiling seccomp filter"));
}

// --- exec ---------------------------------------------------------------------------

#[test]
fn restrictions_survive_a_second_exec() {
    let dir_tmp = scratch_dir("reexec");
    let dir = dir_tmp.path();
    let file = dir.join("protected");
    std::fs::write(&file, b"original").unwrap();
    let mut profile = seccomp_profile("SCMP_ACT_ERRNO", &[]);
    profile["defaultErrnoRet"] = json!(libc::ENOTTY);
    let spec = write_spec(&json!({
        "landlock": {"grants": [{"path": "/", "access": "rx"}]},
        "seccomp": profile
    }));
    let out = probe_with(&spec, &format!("reexec:{}", file.display()));
    out.assert()
        .success()
        .stdout(contains("inherited-probe-ran"));
    assert_eq!(std::fs::read(&file).unwrap(), b"original");
    dir_tmp.close().unwrap();
}

#[test]
fn non_executable_commands_exit_126() {
    let dir_tmp = scratch_dir("not-executable");
    let dir = dir_tmp.path();
    let file = dir.join("command");
    std::fs::write(&file, b"#!/bin/sh\necho started\n").unwrap();
    let out = billet(&base_spec()).arg("--").arg(&file).output().unwrap();
    assert_eq!(code(&out), Some(126), "{}", show(&out));
    assert_eq!(out.stdout, b"");
    dir_tmp.close().unwrap();
}

#[test]
fn exec_failures_use_shell_exit_codes() {
    let out = billet(&base_spec())
        .args(["--", "/nonexistent/daemon"])
        .output()
        .unwrap();
    out.assert()
        .code(127)
        .stderr(contains("/nonexistent/daemon"));
}

#[test]
fn abstract_unix_connections_cannot_leave_the_domain() {
    let name = format!("billet-abstract-{}", std::process::id());
    let addr = SocketAddr::from_abstract_name(&name).unwrap();
    let _listener = UnixListener::bind_addr(&addr).unwrap();
    UnixStream::connect_addr(&addr).unwrap();
    let out = run_probe(&[], &format!("abstract:{name}"));
    assert_eq!(code(&out), Some(libc::EPERM), "{}", show(&out));
}

#[test]
fn device_ioctl_requires_an_explicit_grant() {
    for (grant, expected) in [(false, libc::EACCES), (true, 0)] {
        let spec = write_spec(&json!({"landlock":{"grants":[
            {"path":"/","access":"rx"},
            {"path":Path::new("/dev/ptmx").canonicalize().unwrap(),"access":"rw","ioctl":grant}
        ]}}));
        let out = probe_with(&spec, "ioctl");
        assert_eq!(code(&out), Some(expected), "{}", show(&out));
    }
}

#[test]
fn a_root_launch_must_choose_the_daemon_identity() {
    if !rustix::process::geteuid().is_root() {
        common::skipped(format_args!("needs root"));
        return;
    }
    // Written directly: write_spec would add the identity.
    for spec in [
        json!({ "landlock": { "grants": [{ "path": "/", "access": "rx" }] } }),
        json!({ "creds": {} }),
        json!({ "creds": { "uid": 65534 } }),
        json!({ "namespaces": {}, "creds": { "gid": 65534 } }),
    ] {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        serde_json::to_writer(&mut file, &spec).unwrap();
        let out = probe_with(file.path(), "uid");
        assert_eq!(code(&out), Some(1), "{spec}: {}", show(&out));
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("creds.uid and creds.gid"),
            "{spec}: {}",
            show(&out)
        );
        assert_eq!(
            out.stdout,
            [] as [u8; 0],
            "{spec}: the daemon must not start"
        );
    }
    // allowRoot is the explicit choice to keep billet's identity.
    let mut file = tempfile::NamedTempFile::new().unwrap();
    serde_json::to_writer(
        &mut file,
        &json!({ "allowRoot": true, "landlock": { "grants": [{ "path": "/", "access": "rx" }] } }),
    )
    .unwrap();
    let out = probe_with(file.path(), "uid");
    assert_eq!(code(&out), Some(0), "{}", show(&out));
    assert!(String::from_utf8_lossy(&out.stdout).contains("effective uid 0\n"));
}

#[test]
fn spec_environment_is_delivered_at_exec() {
    let spec = write_spec(&json!({
        "landlock":{"grants":[{"path":"/","access":"rx"}]},
        "env":{"BILLET_VALUE":"a=b c"}
    }));
    let out = probe_with(&spec, "env");
    assert_eq!(code(&out), Some(0), "{}", show(&out));
}

#[test]
fn all_layers_run_together() {
    if !cfg!(target_env = "musl") || !common::has_caps(rustix::thread::CapabilitySet::SYS_ADMIN) {
        common::skipped(format_args!("needs CAP_SYS_ADMIN and a static probe"));
        return;
    }
    let root_tmp = scratch_dir("stack");
    let root = root_tmp.path();
    let exe = std::env::current_exe().unwrap();
    let group = format!("billet-stack-{}", std::process::id());
    let spec = write_spec(&json!({
        "namespaces":{"mountProc":true},
        "cgroup":{"name":group},
        "chroot":{"root":root,"mounts":[{"path":exe,"access":"rx"},{"path":"/proc","access":"ro"}]},
        "creds":{"uid":65534,"gid":65534},
        // The daemon is PID 2 under billet's private procfs. /proc/self is a symlink.
        "landlock":{"grants":[{"path":exe,"access":"rx"},{"path":"/proc/2/cgroup","access":"ro"}]},
        "seccomp":seccomp_profile("SCMP_ACT_KILL_PROCESS", &[json!({
            "names":["personality"],"action":"SCMP_ACT_ERRNO","errnoRet":libc::ENOTTY
        })]),
        "env":{"BILLET_PROBE":format!("stack:{group}")}
    }));
    let out = Command::new(cargo_bin!("billet"))
        .arg("--spec")
        .arg(&spec)
        .arg("--")
        .arg(exe)
        .args([
            "probe",
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env_remove("BILLET_PROBE")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    if err.contains("cgroup")
        && [
            "Permission denied",
            "Read-only file system",
            "No such file or directory",
        ]
        .iter()
        .any(|s| err.contains(s))
    {
        common::skipped(format_args!("{err}"));
        return;
    }
    out.assert().success().stdout(contains("stack-probe-ran"));
    assert!(!Path::new("/sys/fs/cgroup").join(group).exists());
}

#[test]
fn clear_env_and_core_limit_survive_exec() {
    let spec = write_spec(&json!({
        "clearEnv":true,
        "landlock":{"grants":[{"path":"/","access":"rx"}]},
        "env":{"BILLET_PROBE":"scrubbed","BILLET_VALUE":"explicit"}
    }));
    let out = billet(&spec)
        .arg("--")
        .arg(std::env::current_exe().unwrap())
        .args([
            "probe",
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("SUPERVISOR_SECRET", "private")
        .env("LD_LIBRARY_PATH", "/nonexistent")
        .output()
        .unwrap();
    out.assert()
        .success()
        .stdout(contains("scrubbed-probe-ran"));
}

// Run the descriptor setup in a separate process, so other tests running in
// parallel cannot inherit it.
#[test]
#[ignore = "descriptor fixture launched in a dedicated subprocess"]
fn fd_fixture() {
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;

    // 1. Unlisted inherited regular file is closed at exec.
    let spec = write_spec(&json!({
        "landlock":{"grants":[{"path":"/","access":"rx"}]}
    }));
    let file = std::fs::File::open(&spec).unwrap();
    rustix::io::fcntl_setfd(&file, rustix::io::FdFlags::empty()).unwrap();
    let out = probe_with(
        &spec,
        &format!("fds:{}", spec.canonicalize().unwrap().display()),
    );
    out.assert().success().stdout(contains("fd-probe-ran"));

    // 2. Allowlisted pipe fd survives exec (e.g. s6 notification-fd).
    let (mut rx, tx) = std::io::pipe().unwrap();
    rustix::io::fcntl_setfd(&tx, rustix::io::FdFlags::empty()).unwrap();
    let tx_fd = tx.as_raw_fd();
    let keep_pipe_spec = write_spec(&json!({
        "landlock":{"grants":[{"path":"/","access":"rx"}]},
        "keepFds":[tx_fd]
    }));
    let out = probe_with(&keep_pipe_spec, &format!("keepfd:{tx_fd}"));
    drop(tx);
    assert!(out.status.success(), "{}", show(&out));
    let mut buf = String::new();
    rx.read_to_string(&mut buf).unwrap();
    assert_eq!(buf, "ready\n");

    // 3. Regular file or directory in keepFds is refused before exec.
    let file_fd = file.as_raw_fd();
    let bad_file_spec = write_spec(&json!({
        "landlock":{"grants":[{"path":"/","access":"rx"}]},
        "keepFds":[file_fd]
    }));
    let out = probe_with(&bad_file_spec, "env");
    assert_eq!(code(&out), Some(1), "{}", show(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("pipe or socket"),
        "{}",
        show(&out)
    );

    let dir = std::fs::File::open("/").unwrap();
    rustix::io::fcntl_setfd(&dir, rustix::io::FdFlags::empty()).unwrap();
    let bad_dir_spec = write_spec(&json!({
        "landlock":{"grants":[{"path":"/","access":"rx"}]},
        "keepFds":[dir.as_raw_fd()]
    }));
    let out = probe_with(&bad_dir_spec, "env");
    assert_eq!(code(&out), Some(1), "{}", show(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("pipe or socket"),
        "{}",
        show(&out)
    );

    // 4. Unopened fd in keepFds fails closed before exec.
    let missing_fd_spec = write_spec(&json!({
        "landlock":{"grants":[{"path":"/","access":"rx"}]},
        "keepFds":[99]
    }));
    let out = probe_with(&missing_fd_spec, "env");
    assert_eq!(code(&out), Some(1), "{}", show(&out));
}

#[test]
fn inherited_files_are_closed_at_exec() {
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["fd_fixture", "--exact", "--ignored", "--test-threads=1"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", show(&out));
}

#[test]
fn newer_landlock_rights_are_never_silently_dropped() {
    for (key, abi) in [
        ("resolveUnix", 9),
        ("bindUdp", 10),
        ("connectSendUdp", 10),
        ("allowedNamespaces", 12),
        ("allowedCapabilities", 12),
    ] {
        let spec = write_spec(&json!({
            "landlock":{"grants":[{"path":"/","access":"rx"}],(key):[]},
            "env":{"BILLET_VALUE":"a=b c"}
        }));
        let out = probe_with(&spec, "env");
        if billet::landlock::kernel_abi().unwrap() >= abi {
            assert!(out.status.success(), "{}", show(&out));
        } else {
            assert_eq!(code(&out), Some(1), "{}", show(&out));
            assert!(
                String::from_utf8_lossy(&out.stderr).contains(&format!("ABI {abi}")),
                "{}",
                show(&out)
            );
        }
    }
}

fn probe_udp(arg: &str) -> i32 {
    let (op, port) = arg.split_once(':').unwrap();
    let addr = ("127.0.0.1", port.parse::<u16>().unwrap());
    if op == "bind" {
        return io_code(std::net::UdpSocket::bind(addr));
    }
    // Start unbound to exercise the implicit local bind in both operations.
    let fd = socket(
        AddressFamily::Inet,
        SockType::Datagram,
        SockFlag::empty(),
        None,
    )
    .unwrap();
    let socket = std::net::UdpSocket::from(fd);
    match op {
        "connect" => io_code(socket.connect(addr)),
        "send" => io_code(socket.send_to(b"x", addr)),
        _ => panic!("unexpected UDP operation"),
    }
}

fn check_optional_right(policy: Value, action: &str, expected: i32, required: i64) {
    let mut landlock = policy;
    landlock["grants"] = json!([{"path":"/","access":"rx"}]);
    let spec = write_spec(&json!({"landlock":landlock}));
    let out = probe_with(&spec, action);
    if billet::landlock::kernel_abi().unwrap() < required {
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(&format!("ABI {required}")),
            "{}",
            show(&out)
        );
        assert_eq!(code(&out), Some(1), "{}", show(&out));
        assert!(out.stdout.is_empty(), "{}", show(&out));
        return;
    }
    assert_eq!(
        code(&out),
        Some(expected),
        "{action} {landlock} {}",
        show(&out)
    );
}

#[test]
fn udp_requires_local_and_remote_rights_or_fails_closed_before_exec() {
    let listener = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let requires = 10;
    for op in ["connect", "send"] {
        let action = format!("udp:{op}:{port}");
        check_optional_right(
            json!({"bindUdp":[0],"connectSendUdp":[port]}),
            &action,
            0,
            requires,
        );
        check_optional_right(
            json!({"connectSendUdp":[port]}),
            &action,
            libc::EACCES,
            requires,
        );
        check_optional_right(json!({"bindUdp":[0]}), &action, libc::EACCES, requires);
    }
    check_optional_right(json!({"bindUdp":[0]}), "udp:bind:0", 0, requires);
    check_optional_right(json!({"bindUdp":[]}), "udp:bind:0", libc::EACCES, requires);
}

#[test]
fn pathname_sockets_require_explicit_grants_or_fail_closed_before_exec() {
    let dir = scratch_dir("resolve-unix");
    let path = dir.path().join("test.sock");
    let _listener = UnixListener::bind(&path).unwrap();
    let action = format!("unix:{}", path.display());
    let requires = 9;
    check_optional_right(json!({"resolveUnix":[path]}), &action, 0, requires);
    check_optional_right(json!({"resolveUnix":[]}), &action, libc::EACCES, requires);
}

#[test]
fn named_presets_enforce_socket_families() {
    let spec = write_spec(&json!({"seccompPresets":{
        "sets":["core","net","threads"],"socketFamilies":["inet"],"allow":["ioctl"]
    }}));
    for (family, expected) in [("inet", 0), ("netlink", libc::EAFNOSUPPORT)] {
        let out = probe_with(&spec, &format!("socket:{family},dgram"));
        assert_eq!(code(&out), Some(expected), "{}", show(&out));
    }
}

#[test]
fn cwd_umask_and_rlimits_apply_before_exec() {
    let dir_tmp = scratch_dir("process-settings");
    let dir = dir_tmp.path();
    let spec = write_spec(&json!({
        "landlock": {"grants": [{"path": "/", "access": "rx"}]},
        "cwd": dir,
        "umask": 63,
        "rlimits": {
            "nofile": {"soft": 64, "hard": 128},
            "fsize": 4096,
            "stack": {"soft": 8_388_608, "hard": 16_777_216},
            "msgqueue": 8192
        },
        "oomScoreAdj": 500
    }));
    let out = probe_with(&spec, &format!("process_settings:{}", dir.display()));
    out.assert()
        .success()
        .stdout(contains("process-settings-ok"));
}

#[test]
fn the_internal_exec_flag_cannot_skip_requested_isolation() {
    for policy in [
        json!({"namespaces":{}}),
        json!({"cgroup":{"name":"handoff"}}),
    ] {
        let spec = write_spec(&policy);
        billet(&spec)
            .args(["--no-namespaces", "--", "/nonexistent"])
            .assert()
            .code(1)
            .stderr(contains("invalid supervisor handoff"));
    }
}

#[test]
fn threads_and_their_children_inherit_confinement_on_two_cpus() {
    if !common::has_caps(rustix::thread::CapabilitySet::SYS_ADMIN)
        || rustix::thread::sched_getaffinity(None).unwrap().count() < 2
        || std::env::current_exe().unwrap().starts_with("/tmp")
    {
        common::skipped(format_args!(
            "needs CAP_SYS_ADMIN, two CPUs and a probe outside /tmp"
        ));
        return;
    }
    // The private mount hides the original spec before the second exec.
    let mut spec = tempfile::NamedTempFile::new_in("/tmp").unwrap();
    serde_json::to_writer(
        &mut spec,
        &with_identity(&json!({
            "namespaces": {"mountProc":true, "privateTmp":true},
            "landlock": {"grants":[{"path":"/","access":"rx"}]},
            // Only this test needs to select specific CPUs deterministically.
            "seccompPresets": {"sets":["service"], "allow":["sched_setaffinity"]}
        })),
    )
    .unwrap();
    let out = probe_with(spec.path(), "workers");
    assert!(out.status.success(), "{}", show(&out));
}

#[test]
fn spawn_preset_allows_child_process_and_blocks_namespace_creation() {
    let spec = write_spec(&json!({
        "seccompPresets": {
            "sets": ["core", "threads", "spawn"],
            "allow": ["ioctl"]
        }
    }));
    let ok = probe_with(&spec, "spawn_child");
    assert!(ok.status.success(), "{}", show(&ok));

    // `billet ns` invokes `unshare(CLONE_NEWPID)` which must be killed by seccomp.
    let killed = Command::new(cargo_bin!("billet"))
        .args(["--spec"])
        .arg(&spec)
        .arg("--")
        .arg(cargo_bin!("billet"))
        .args(["ns", "--allow-root", "--", "/bin/true"])
        .output()
        .unwrap();
    assert_eq!(
        killed.status.signal(),
        Some(libc::SIGSYS),
        "{}",
        show(&killed)
    );
}

#[test]
fn a_daemon_can_restrict_itself_further_under_the_core_preset() {
    let dir = scratch_dir("self-sandbox");
    let file = dir.path().join("file");
    let spec = write_spec(&json!({
        // This probe uses openat2 to pin its own Landlock rule without symlinks.
        "seccompPresets": {"sets": ["core", "threads"], "allow": ["ioctl", "openat2"]}
    }));
    let out = probe_with(&spec, &format!("self_sandbox:{}", file.display()));
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("self-sandboxed"),
        "{}",
        show(&out)
    );
    // billet's filter still applies beneath the daemon's own.
    assert!(killed_by_sigsys(&out), "{}", show(&out));
}

// --- sockets ------------------------------------------------------------------------

/// A loopback port that was free a moment ago.
fn free_port(tcp: bool) -> u16 {
    if tcp {
        TcpListener::bind(("127.0.0.1", 0)).unwrap().local_addr()
    } else {
        UdpSocket::bind(("127.0.0.1", 0)).unwrap().local_addr()
    }
    .unwrap()
    .port()
}

/// UDP `dgram` (on device `lo`, with broadcast) and TCP `stream` on loopback,
/// plus the top-level fields in `extra`.
fn listen_spec(extra: &Value, udp: u16, tcp: u16) -> TempPath {
    let mut spec = json!({
        "landlock": {"grants": [{"path": "/", "access": "rx"}], "connectTcp": [tcp]},
        "sockets": [
            {"name": "dgram", "protocol": "udp", "address": format!("127.0.0.1:{udp}"),
             "device": "lo", "broadcast": true},
            {"name": "stream", "protocol": "tcp", "address": format!("127.0.0.1:{tcp}")}
        ]
    });
    for (key, value) in extra.as_object().unwrap() {
        spec[key] = value.clone();
    }
    write_spec(&spec)
}

#[test]
fn sockets_reach_the_daemon_as_listen_fds() {
    let (udp, tcp) = (free_port(false), free_port(true));
    let out = probe_with(
        &listen_spec(&json!({}), udp, tcp),
        &format!("listen:{udp},{tcp}"),
    );
    assert_eq!(code(&out), Some(0), "{}", show(&out));
}

#[test]
fn sockets_pass_through_namespaces_to_the_daemon() {
    if !common::has_caps(rustix::thread::CapabilitySet::SYS_ADMIN) {
        common::skipped(format_args!("needs CAP_SYS_ADMIN"));
        return;
    }
    let (udp, tcp) = (free_port(false), free_port(true));
    let out = probe_with(
        &listen_spec(&json!({"namespaces": {}}), udp, tcp),
        &format!("listen:{udp},{tcp}"),
    );
    assert_eq!(code(&out), Some(0), "{}", show(&out));
}

#[test]
fn a_socket_that_cannot_bind_stops_billet_before_exec() {
    let taken = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    let udp = taken.local_addr().unwrap().port();
    let out = probe_with(&listen_spec(&json!({}), udp, free_port(true)), "noop");
    assert_eq!(code(&out), Some(1), "{}", show(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("billet: sockets: dgram"),
        "{}",
        show(&out)
    );
}

// The exec stage (`--no-namespaces`, as PID 2 runs it) must find exactly the
// declared sockets at 3 and 4. Run in a dedicated subprocess so descriptor 3 is free.
#[test]
#[ignore = "listen descriptor fixture launched in a dedicated subprocess"]
fn listen_fd_fixture() {
    use std::os::fd::AsRawFd as _;
    let spec = listen_spec(&json!({}), free_port(false), free_port(true));
    let exec_stage = || {
        Command::new(cargo_bin!("billet"))
            .arg("--no-namespaces")
            .arg("--spec")
            .arg(&spec)
            .arg("--")
            .arg(std::env::current_exe().unwrap())
            .args(["probe", "--exact", "--ignored", "--test-threads=1"])
            .env("BILLET_PROBE", "noop")
            .output()
            .unwrap()
    };
    let refused = |out: &Output| {
        assert_eq!(code(out), Some(1), "{}", show(out));
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("sockets: descriptor 3 (dgram)"),
            "{}",
            show(out)
        );
    };

    // 1. Nothing was passed.
    refused(&exec_stage());

    // 2. Sockets of the right kinds, at other addresses.
    let wrong_udp = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    let wrong_tcp = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    assert_eq!(
        (wrong_udp.as_raw_fd(), wrong_tcp.as_raw_fd()),
        (3, 4),
        "fixture needs descriptors 3 and 4 free"
    );
    rustix::io::fcntl_setfd(&wrong_udp, rustix::io::FdFlags::empty()).unwrap();
    rustix::io::fcntl_setfd(&wrong_tcp, rustix::io::FdFlags::empty()).unwrap();
    refused(&exec_stage());
}

#[test]
fn the_exec_stage_rechecks_inherited_sockets() {
    let out = Command::new(std::env::current_exe().unwrap())
        .args([
            "listen_fd_fixture",
            "--exact",
            "--ignored",
            "--test-threads=1",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", show(&out));
}
