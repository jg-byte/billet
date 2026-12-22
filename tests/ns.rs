// SPDX-License-Identifier: Apache-2.0

//! `billet ns` on the running kernel: PID 1 in its own PID, IPC and mount namespaces,
//! with the supervisor's signals relayed to it. Creating namespaces needs
//! `CAP_SYS_ADMIN`; without it (or on a kernel without them) these tests skip.

mod common;

use common::output::show;

use std::io::{BufRead, BufReader, Read};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};
use std::time::Duration;

use assert_cmd::cargo::cargo_bin;
use wait_timeout::ChildExt;

const PROBE: &[&str] = &[
    "--exact",
    "probe",
    "--ignored",
    "--nocapture",
    "--test-threads=1",
];

fn probe_command(action: &str) -> Command {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(PROBE).env("NS_PROBE", action);
    cmd
}

fn isolated(args: &[&str], action: &str) -> Command {
    let mut cmd = Command::new(cargo_bin!("billet"));
    // The tests run as root to create namespaces; the probe stays root.
    cmd.arg("ns")
        .arg("--allow-root")
        .args(args)
        .arg("--")
        .arg(std::env::current_exe().unwrap())
        .args(PROBE)
        .env("NS_PROBE", action);
    cmd
}

#[test]
#[ignore = "namespace probe launched by the other tests"]
fn probe() {
    use std::fs;
    let Ok(action) = std::env::var("NS_PROBE") else {
        return;
    };
    match action.as_str() {
        "offline" => check_offline(),
        "loopback" => check_loopback(),
        "check-net" => {
            let net = fs::read_link("/proc/self/ns/net").unwrap();
            assert_eq!(net.as_os_str(), std::env::var_os("EXPECTED_NET").unwrap());
        }
        "pid" => {
            assert_eq!(std::process::id(), 2);
            assert_eq!(nix::unistd::getppid().as_raw(), 1);
        }
        "mount" => {
            let dir = std::env::var("DIR").unwrap();
            let marker = std::env::var("MARKER").unwrap();
            rustix::mount::mount(
                marker.as_str(),
                dir.as_str(),
                "tmpfs",
                rustix::mount::MountFlags::empty(),
                None,
            )
            .unwrap();
            assert!(
                fs::read_to_string("/proc/self/mountinfo")
                    .unwrap()
                    .contains(&marker)
            );
        }
        "outside" => {
            let pid =
                nix::unistd::Pid::from_raw(std::env::var("OUTSIDE").unwrap().parse().unwrap());
            assert_eq!(
                nix::sys::signal::kill(pid, None),
                Err(nix::errno::Errno::ESRCH)
            );
        }
        "proc" => check_private_proc(),
        "private-tmp" => check_private_tmp(),
        "private" => {
            let net = fs::read_link("/proc/self/ns/net").unwrap();
            assert_eq!(net.as_os_str(), std::env::var_os("net").unwrap());
            for ns in ["uts", "ipc", "pid", "mnt"] {
                let inner = fs::read_link(format!("/proc/self/ns/{ns}")).unwrap();
                assert_ne!(inner.as_os_str(), std::env::var_os(ns).unwrap());
            }
        }
        "term" => arm_term_probe(),
        "wait-term" => {
            use nix::sys::signal::{SigSet, Signal};
            let mut stop = SigSet::empty();
            stop.add(Signal::SIGTERM);
            println!("ready");
            assert_eq!(stop.wait().unwrap(), Signal::SIGTERM);
            std::process::exit(7);
        }
        "tree" => {
            let mut child = probe_command("sleep").spawn().unwrap();
            println!("ready");
            child.wait().unwrap();
        }
        "sleep" => std::thread::sleep(Duration::from_secs(30)),
        "signal" => nix::sys::signal::raise(nix::sys::signal::Signal::SIGTERM).unwrap(),
        "exit" => std::process::exit(42),
        "cgroup" => check_cgroup_limits(),
        "pinned" => check_pinned_to_cpu_0(),
        "hog" => allocate_past_memory_max(),
        "hostname" => rename_host(),
        "orphan" => {
            // Deliberately leave a child for the namespace init to reap.
            let child = probe_command("short")
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            println!("orphan={}", child.id());
            std::process::exit(0);
        }
        "short" => std::thread::sleep(Duration::from_millis(150)),
        "reap" => wait_for_orphan_reaped(),
        "init-caps" => check_init_caps(),
        "keepfd" => {
            use std::io::Write;
            let fd = std::env::var("KEEP_FD").unwrap();
            let mut f = fs::OpenOptions::new()
                .write(true)
                .open(format!("/proc/self/fd/{fd}"))
                .unwrap();
            f.write_all(b"ready\n").unwrap();
        }
        _ => panic!("unknown probe"),
    }
}

fn check_private_proc() {
    assert_eq!(std::env::current_dir().unwrap(), std::path::Path::new("/"));
    assert!(std::path::Path::new("/proc/1").is_dir());
    assert!(
        !std::path::Path::new(&format!("/proc/{}", std::env::var("OUTSIDE").unwrap())).exists()
    );
}

fn check_private_tmp() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    let marker = std::env::var("MARKER").unwrap();
    let relative = std::path::Path::new(&marker).file_name().unwrap();
    assert!(
        !std::path::Path::new(relative).exists(),
        "inherited host cwd"
    );
    assert_eq!(std::env::current_dir().unwrap(), std::path::Path::new("/"));
    assert!(
        !std::path::Path::new(&marker).exists(),
        "the host's /tmp is visible"
    );
    let mode = fs::metadata("/tmp").unwrap().permissions().mode();
    assert_eq!(mode & 0o7777, 0o1777);
    let mounts = fs::read_to_string("/proc/self/mountinfo").unwrap();
    assert!(
        mounts
            .lines()
            .any(|line| line.split(' ').nth(4) == Some("/tmp") && line.contains(" - tmpfs ")),
        "{mounts}"
    );
    fs::write(std::env::var("INSIDE").unwrap(), "inside").unwrap();
}

fn wait_ready(reader: impl BufRead) {
    for line in reader.lines() {
        if line.unwrap().ends_with("ready") {
            return;
        }
    }
    panic!("probe exited before readiness");
}

/// Whether namespaces can be created here at all.
fn available() -> bool {
    if !common::has_caps(rustix::thread::CapabilitySet::SYS_ADMIN) {
        common::skipped(format_args!("needs CAP_SYS_ADMIN"));
        return false;
    }
    true
}

fn stdout(command: &mut Command) -> String {
    let out = command.output().unwrap();
    assert!(out.status.success(), "{}", show(&out));
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn the_command_runs_under_pid_1() {
    if !available() {
        return;
    }
    stdout(&mut isolated(&[], "pid"));
}

#[test]
fn processes_outside_do_not_exist() {
    if !available() {
        return;
    }
    let mut outside = probe_command("sleep")
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let result = isolated(&[], "outside")
        .env("OUTSIDE", outside.id().to_string())
        .output()
        .unwrap();
    outside.kill().unwrap();
    outside.wait().unwrap();
    assert!(result.status.success(), "{}", show(&result));
}

#[test]
fn mounts_inside_stay_inside() {
    if !available() {
        return;
    }
    let scratch = tempfile::tempdir().unwrap();
    let dir = scratch.path();
    let marker = format!("billet-ns-marker-{}", std::process::id());
    stdout(
        isolated(&[], "mount")
            .env("DIR", dir)
            .env("MARKER", &marker),
    );
    let host = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
    assert!(!host.contains(&marker), "the mount leaked to the host");
}

#[test]
fn supervisor_sigterm_reaches_the_daemon() {
    if !available() {
        return;
    }
    let mut child = isolated(&[], "term")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    wait_ready(BufReader::new(child.stdout.as_mut().unwrap()));
    let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id()).unwrap());
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM).unwrap();
    let status = child
        .wait_timeout(Duration::from_secs(10))
        .unwrap()
        .expect("SIGTERM was not relayed: billet ns did not exit");
    assert_eq!(status.code(), Some(7), "daemon exit status comes back");
}

/// A capability field of a procfs `status` file, as a number.
fn cap_field(status: &str, key: &str) -> u64 {
    let value = status
        .lines()
        .find_map(|line| line.strip_prefix(key))
        .unwrap_or_else(|| panic!("{key} missing"));
    u64::from_str_radix(value.trim(), 16).unwrap()
}

/// PID 1 gives up every capability but `CAP_KILL` once the daemon runs, and
/// keeps its UIDs. It reduces before reporting readiness, which may come
/// after this probe starts, so wait for it.
fn check_init_caps() {
    const KILL: u64 = 1 << 5;
    let own = std::fs::read_to_string("/proc/self/status").unwrap();
    // The daemon has the launcher's capabilities; PID 1 keeps CAP_KILL of them.
    let expected = cap_field(&own, "CapPrm:") & KILL;
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let init = loop {
        let init = std::fs::read_to_string("/proc/1/status").unwrap();
        if cap_field(&init, "CapPrm:") == expected {
            break init;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "PID 1 kept its capabilities: {init}"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(cap_field(&init, "CapEff:"), expected, "{init}");
    assert_eq!(cap_field(&init, "CapInh:"), 0, "{init}");
    assert_eq!(cap_field(&init, "CapAmb:"), 0, "{init}");
    if cap_field(&own, "CapEff:") & (1 << 8) != 0 {
        // With CAP_SETPCAP, PID 1 narrows its bounding set too.
        assert_eq!(cap_field(&init, "CapBnd:"), KILL, "{init}");
    }
    let uids = |status: &str| {
        status
            .lines()
            .find(|line| line.starts_with("Uid:"))
            .unwrap()
            .to_owned()
    };
    assert_eq!(uids(&init), uids(&own), "PID 1 keeps the launcher's UIDs");
    assert!(init.contains("NoNewPrivs:\t1"), "{init}");
    check_init_fds();
}

/// Once the daemon runs, PID 1 holds stdio, its signalfd and the daemon's
/// pidfd, and nothing else: not the spec snapshot, sockets or kept descriptors.
fn check_init_fds() {
    let extra = || -> Vec<String> {
        std::fs::read_dir("/proc/1/fd")
            .unwrap()
            .map(|entry| entry.unwrap())
            .filter(|entry| entry.file_name().to_str().unwrap().parse::<u32>().unwrap() > 2)
            .map(|entry| {
                std::fs::read_link(entry.path())
                    .map_or_else(|_| "gone".into(), |link| link.display().to_string())
            })
            .collect()
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let mut fds = extra();
        fds.sort();
        if fds == ["anon_inode:[pidfd]", "anon_inode:[signalfd]"] {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "PID 1 kept descriptors: {fds:?}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// `billet --spec SPEC -- <this probe>`, with `spec` written to a temporary file.
fn under_spec(spec: &serde_json::Value, action: &str) -> (Command, tempfile::NamedTempFile) {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    serde_json::to_writer(&mut file, spec).unwrap();
    let mut cmd = Command::new(cargo_bin!("billet"));
    cmd.arg("--spec")
        .arg(file.path())
        .arg("--")
        .arg(std::env::current_exe().unwrap())
        .args(PROBE)
        .env("NS_PROBE", action);
    (cmd, file)
}

fn needs_root() -> bool {
    if !available() {
        return false;
    }
    if !rustix::process::geteuid().is_root() {
        common::skipped(format_args!("needs root"));
        return false;
    }
    true
}

#[test]
fn pid_1_keeps_only_cap_kill_once_the_daemon_runs() {
    if !available() {
        return;
    }
    stdout(&mut isolated(&["--mount-proc"], "init-caps"));
    if !rustix::process::geteuid().is_root() {
        return;
    }
    // In spec mode PID 1 inherits the spec snapshot, which it must close.
    let spec = serde_json::json!({ "allowRoot": true, "namespaces": { "mountProc": true } });
    let (mut cmd, _spec) = under_spec(&spec, "init-caps");
    stdout(&mut cmd);
}

#[test]
fn billet_ns_as_root_needs_allow_root() {
    if !rustix::process::geteuid().is_root() {
        common::skipped(format_args!("needs root"));
        return;
    }
    let out = Command::new(cargo_bin!("billet"))
        .args(["ns", "--", "/bin/sh", "-c", "echo daemon-started"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", show(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--allow-root"),
        "{}",
        show(&out)
    );
    assert_eq!(out.stdout, [] as [u8; 0], "the command must not start");
}

/// PID 1 has given up everything but `CAP_KILL`, which still lets it relay
/// the supervisor's SIGTERM to a daemon under another UID.
#[test]
fn sigterm_reaches_a_daemon_under_another_uid() {
    if !needs_root() {
        return;
    }
    let (mut cmd, _spec) = under_spec(&NOBODY_IN_NAMESPACES.clone(), "term");
    let mut child = cmd.stdout(Stdio::piped()).spawn().unwrap();
    wait_ready(BufReader::new(child.stdout.as_mut().unwrap()));
    let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id()).unwrap());
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM).unwrap();
    let status = child
        .wait_timeout(Duration::from_secs(10))
        .unwrap()
        .expect("SIGTERM was not relayed to the non-root daemon");
    assert_eq!(status.code(), Some(7), "daemon exit status comes back");
}

/// A daemon under another UID in namespaces, behind a reduced PID 1.
static NOBODY_IN_NAMESPACES: std::sync::LazyLock<serde_json::Value> = std::sync::LazyLock::new(
    || serde_json::json!({ "namespaces": {}, "creds": { "uid": 65534, "gid": 65534 } }),
);

/// Killing the outer billet stops PID 1 and every descendant of a non-root
/// daemon. The test sees the end of the namespace, not just a death signal
/// that is still armed.
#[test]
fn killing_the_launcher_stops_a_non_root_daemon_tree() {
    if !needs_root() {
        return;
    }
    let (reader, writer) = UnixStream::pair().unwrap();
    reader
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut reader = BufReader::new(reader);
    let (mut cmd, _spec) = under_spec(&NOBODY_IN_NAMESPACES.clone(), "tree");
    let mut launcher = cmd
        .stdout(Stdio::from(OwnedFd::from(writer)))
        .spawn()
        .unwrap();
    // The command keeps its copy of the write end: without this, the test
    // would hold the stream open itself and never see its end.
    drop(cmd);
    wait_ready(&mut reader);
    launcher.kill().unwrap();
    launcher.wait().unwrap();
    let mut tail = Vec::new();
    reader
        .read_to_end(&mut tail)
        .expect("namespace still running after the launcher was killed");
}

#[test]
fn killing_the_wrapper_stops_pid_1_and_its_descendants() {
    if !available() {
        return;
    }
    // Both namespace processes hold stdout open until they die. Using EOF also
    // works when the outer init has not yet reaped the namespace's PID 1.
    let (reader, writer) = UnixStream::pair().unwrap();
    reader
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut reader = BufReader::new(reader);
    let mut wrapper = isolated(&[], "tree")
        .stdout(Stdio::from(OwnedFd::from(writer)))
        .spawn()
        .unwrap();
    wait_ready(&mut reader);
    wrapper.kill().unwrap();
    wrapper.wait().unwrap();
    let mut tail = Vec::new();
    reader
        .read_to_end(&mut tail)
        .expect("namespace still running after forced stop");
}

#[test]
fn pid_1_refuses_to_exec_if_its_original_parent_is_gone() {
    // No process can have this PID. Exercise the after-prctl check independently
    // of timing and namespace availability.
    let out = Command::new(cargo_bin!("billet"))
        .args(["ns", "--parent-in-procfs", "4294967295", "--"])
        .arg(cargo_bin!("billet"))
        .arg("--help")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("supervisor exited"));
    assert_eq!(out.stdout, [] as [u8; 0]);
}

#[test]
fn exit_statuses_pass_through() {
    if !available() {
        return;
    }
    assert_eq!(isolated(&[], "exit").status().unwrap().code(), Some(42));
    assert_eq!(isolated(&[], "signal").status().unwrap().code(), Some(143));
    let missing = Command::new(cargo_bin!("billet"))
        .args(["ns", "--allow-root", "--", "/nonexistent"])
        .status()
        .unwrap();
    assert_eq!(missing.code(), Some(127));
}

fn check_cgroup_limits() {
    let group = std::path::PathBuf::from(std::env::var_os("EXPECTED_CGROUP").unwrap());
    let membership = std::fs::read_to_string("/proc/self/cgroup").unwrap();
    println!("{membership}");
    for (file, expected) in [
        ("memory.max", "67108864"),
        ("pids.max", "32"),
        ("cpu.max", "50000 100000"),
    ] {
        let value = std::fs::read_to_string(group.join(file)).unwrap();
        assert_eq!(value.trim(), expected, "{file}");
    }
    let swap = group.join("memory.swap.max");
    let swap_capped = swap.try_exists().unwrap();
    if swap_capped {
        assert_eq!(std::fs::read_to_string(swap).unwrap().trim(), "0");
    }
    // The values above only show billet wrote them; the kernel must also act on them.
    check_cpu_throttled(&group);
    check_pids_enforced();
    let no_host_swap = std::fs::read_to_string("/proc/swaps")
        .unwrap()
        .lines()
        .count()
        <= 1;
    if swap_capped || no_host_swap {
        check_memory_enforced();
    } else {
        eprintln!("skipped memory.max enforcement: host swap without swap accounting");
    }
}

/// Pinned to CPU 0 by `cpuset.cpus`: asking for every CPU still yields only
/// CPU 0, and asking for CPU 1 alone is refused. Also checks the scheduling
/// and memory files billet wrote alongside.
fn check_pinned_to_cpu_0() {
    use rustix::thread::{CpuSet, sched_getaffinity, sched_setaffinity};
    let group = std::path::PathBuf::from(std::env::var_os("EXPECTED_CGROUP").unwrap());
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let allowed = status
        .lines()
        .find_map(|line| line.strip_prefix("Cpus_allowed_list:"))
        .unwrap();
    assert_eq!(allowed.trim(), "0");

    let mut every = CpuSet::new();
    for cpu in 0..CpuSet::MAX_CPU {
        every.set(cpu);
    }
    sched_setaffinity(None, &every).unwrap();
    let granted = sched_getaffinity(None).unwrap();
    assert_eq!(granted.count(), 1);
    assert!(granted.is_set(0));
    let mut other = CpuSet::new();
    other.set(1);
    assert_eq!(
        sched_setaffinity(None, &other),
        Err(rustix::io::Errno::INVAL),
        "the daemon moved itself off its cpuset"
    );

    for (file, expected) in [
        ("cpuset.cpus.effective", "0"),
        ("cpu.weight", "50"),
        ("memory.high", "33554432"),
        ("memory.oom.group", "1"),
    ] {
        let value = std::fs::read_to_string(group.join(file)).unwrap();
        assert_eq!(value.trim(), expected, "{file}");
    }
    println!("pinned-ok");
}

fn wait_for_orphan_reaped() {
    let out = stdout(&mut probe_command("orphan"));
    let pid: u32 = out.split_once("orphan=").unwrap().1.trim().parse().unwrap();
    let path = std::path::PathBuf::from(format!("/proc/{pid}"));
    for _ in 0..100 {
        if !path.exists() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("orphan was not reaped");
}

/// Touch every page of 256 MiB so the memory is charged, not just reserved.
fn allocate_past_memory_max() {
    let mut block = vec![0u8; 256 << 20];
    for page in block.chunks_mut(4096) {
        page[0] = 1;
    }
    std::hint::black_box(&block);
}

fn rename_host() {
    rustix::system::sethostname(b"billet-probe").unwrap();
    assert_eq!(
        rustix::system::uname().nodename().to_bytes(),
        b"billet-probe"
    );
}

/// Spin for several `cpu.max` periods; a 50% quota must throttle the group.
fn check_cpu_throttled(group: &std::path::Path) {
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_millis(400) {
        std::hint::spin_loop();
    }
    let cpu_stat = std::fs::read_to_string(group.join("cpu.stat")).unwrap();
    let throttled: u64 = cpu_stat
        .lines()
        .find_map(|line| line.strip_prefix("nr_throttled "))
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        throttled > 0,
        "cpu.max never throttled the group: {cpu_stat}"
    );
}

/// Start threads until `pids.max` refuses one with `EAGAIN`.
fn check_pids_enforced() {
    let (release, parked) = std::sync::mpsc::channel::<()>();
    let parked = std::sync::Arc::new(std::sync::Mutex::new(parked));
    let mut threads = Vec::new();
    let err = loop {
        assert!(threads.len() < 64, "pids.max did not stop thread creation");
        let parked = parked.clone();
        match std::thread::Builder::new()
            .stack_size(64 << 10)
            .spawn(move || {
                let _ = parked.lock().unwrap().recv();
            }) {
            Ok(thread) => threads.push(thread),
            Err(err) => break err,
        }
    };
    assert_eq!(err.raw_os_error(), Some(libc::EAGAIN), "{err}");
    drop(release);
    for thread in threads {
        thread.join().unwrap();
    }
}

/// A child that touches 256 MiB must be OOM-killed under a 64 MiB `memory.max`.
fn check_memory_enforced() {
    let status = probe_command("hog").stdout(Stdio::null()).status().unwrap();
    assert_eq!(
        status.signal(),
        Some(libc::SIGKILL),
        "memory.max did not stop the allocation: {status:?}"
    );
}

#[test]
fn cgroup_v2_limits_are_enforced_and_cleaned_up() {
    if !available() {
        return;
    }
    let root = std::path::Path::new("/sys/fs/cgroup");
    if !root.join("cgroup.controllers").exists() {
        common::skipped(format_args!("/sys/fs/cgroup is not a cgroup v2 mount"));
        return;
    }
    let probe = format!("rc-test-{}", std::process::id());
    let cg_dir = root.join(&probe);
    let out = isolated(
        &[
            "--cgroup",
            &probe,
            "--memory-max",
            "67108864",
            "--pids-max",
            "32",
            "--cpu-quota-percent",
            "50",
        ],
        "cgroup",
    )
    .env("EXPECTED_CGROUP", &cg_dir)
    .output()
    .unwrap();
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        if cgroup_controllers_unavailable(&err) {
            common::skipped(format_args!(
                "cgroup v2 controllers unavailable here: {}",
                err.trim()
            ));
            return;
        }
        panic!("billet ns --cgroup failed unexpectedly: {err}");
    }
    let cgroup_line = String::from_utf8(out.stdout).unwrap();
    assert!(
        cgroup_line
            .lines()
            .any(|line| line.ends_with(&format!("/{probe}"))),
        "child did not join cgroup: {cgroup_line}"
    );
    assert!(
        !cg_dir.exists(),
        "cgroup directory {} was not removed on exit",
        cg_dir.display()
    );
}

/// A cgroup root with the `cpuset` controller for its children, or a skip.
fn cpuset_root() -> Option<std::path::PathBuf> {
    if !available() {
        return None;
    }
    // Not cgroup_v2_writable: its probe directory is per process, and tests
    // run in parallel.
    let root = std::path::PathBuf::from("/sys/fs/cgroup");
    if !root.join("cgroup.controllers").exists() {
        common::skipped(format_args!("/sys/fs/cgroup is not a cgroup v2 mount"));
        return None;
    }
    // Offered here; billet enables it for the cgroups it creates.
    let offered = std::fs::read_to_string(root.join("cgroup.controllers")).unwrap();
    if !offered.split_whitespace().any(|c| c == "cpuset") {
        common::skipped(format_args!("the cpuset controller is not available"));
        return None;
    }
    if std::thread::available_parallelism().map_or(1, usize::from) < 2 {
        common::skipped(format_args!("needs two CPUs"));
        return None;
    }
    Some(root)
}

#[test]
fn cpuset_pins_the_service_and_it_cannot_widen_its_affinity() {
    let Some(root) = cpuset_root() else {
        return;
    };
    let name = format!("billet-pin-{}", std::process::id());
    let out = isolated(
        &[
            "--cgroup",
            &name,
            "--cpus",
            "0",
            "--cpu-weight",
            "50",
            "--memory-high",
            "33554432",
            "--memory-max",
            "67108864",
            "--oom-group",
        ],
        "pinned",
    )
    .env("EXPECTED_CGROUP", root.join(&name))
    .output()
    .unwrap();
    assert!(out.status.success(), "{}", show(&out));
    assert!(String::from_utf8_lossy(&out.stdout).contains("pinned-ok"));
    assert!(!root.join(&name).exists());
}

/// Under a parent limited to CPU 0, asking for CPUs 0-1 yields only CPU 0,
/// and asking for CPU 1 makes the kernel fall back to the parent's CPUs. Both
/// would run the service somewhere the spec did not say, so billet refuses.
#[test]
fn a_cpuset_the_kernel_cannot_grant_exactly_is_refused() {
    let Some(root) = cpuset_root() else {
        return;
    };
    // The test's own parent needs cpuset to be limited to CPU 0; billet
    // enables it for the service's cgroup inside.
    std::fs::write(root.join("cgroup.subtree_control"), "+cpuset").unwrap();
    let parent = root.join(format!("billet-cpus-{}", std::process::id()));
    std::fs::create_dir(&parent).unwrap();
    std::fs::write(parent.join("cpuset.cpus"), "0").unwrap();
    let mut failures = Vec::new();
    for (cpus, granted) in [("0-1", "\"0\""), ("1", "\"0\""), ("8191", "")] {
        let out = isolated(
            &[
                "--cgroup",
                "svc",
                "--cgroup-root",
                parent.to_str().unwrap(),
                "--cpus",
                cpus,
            ],
            "noop-never-runs",
        )
        .output()
        .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        let refused = !out.status.success()
            && err.contains("cpuset.cpus")
            && err.contains(granted)
            && out.stdout.is_empty();
        if !refused || parent.join("svc").exists() {
            failures.push(format!("{cpus}: {}", show(&out)));
        }
    }
    std::fs::remove_dir(&parent).unwrap();
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn mount_proc_hides_host_pids() {
    if !available() {
        return;
    }
    let mut outside = probe_command("sleep")
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let out = isolated(&["--mount-proc"], "proc")
        .current_dir("/proc")
        .env("OUTSIDE", outside.id().to_string())
        .output()
        .unwrap();
    outside.kill().unwrap();
    outside.wait().unwrap();
    assert!(
        out.status.success(),
        "billet ns --mount-proc failed: {}",
        show(&out)
    );
}

#[test]
fn private_tmp_hides_the_hosts_tmp() {
    let exe = std::env::current_exe().unwrap();
    // The probe is this binary, which a private /tmp would hide.
    if !available() || exe.starts_with("/tmp") || exe.starts_with("/var/tmp") {
        return;
    }
    let marker = tempfile::Builder::new()
        .prefix("billet-private-tmp-host-")
        .tempfile_in("/tmp")
        .unwrap()
        .into_temp_path();
    let inside = format!("/tmp/billet-private-tmp-inside-{}", std::process::id());
    std::fs::write(&marker, "host").unwrap();
    let out = isolated(&["--private-tmp"], "private-tmp")
        .current_dir("/tmp")
        .env("MARKER", &marker)
        .env("INSIDE", &inside)
        .output()
        .unwrap();
    marker.close().unwrap();
    assert!(
        out.status.success(),
        "billet ns --private-tmp failed: {}",
        show(&out)
    );
    assert!(
        !std::path::Path::new(&inside).exists(),
        "a file written inside reached the host's /tmp"
    );
}

#[test]
fn blocked_sigchld_does_not_deadlock_billet_ns() {
    use nix::sys::signal::{SigSet, SigmaskHow, Signal, sigprocmask};

    if !available() {
        return;
    }

    let mut block = SigSet::empty();
    block.add(Signal::SIGCHLD);
    let mut old = SigSet::empty();
    sigprocmask(SigmaskHow::SIG_BLOCK, Some(&block), Some(&mut old)).unwrap();
    let spawned = isolated(&[], "pid").spawn();
    sigprocmask(SigmaskHow::SIG_SETMASK, Some(&old), None).unwrap();

    let mut child = spawned.unwrap();
    let status = child
        .wait_timeout(Duration::from_secs(5))
        .unwrap()
        .expect("billet ns deadlocked with inherited blocked SIGCHLD");
    assert_eq!(status.code(), Some(0));
}

#[test]
fn default_namespaces_isolate_processes_mounts_uts_and_ipc_but_share_network() {
    if !available() {
        return;
    }
    let mut cmd = isolated(&[], "private");
    for namespace in ["uts", "ipc", "pid", "mnt", "net"] {
        cmd.env(
            namespace,
            std::fs::read_link(format!("/proc/self/ns/{namespace}")).unwrap(),
        );
    }
    stdout(&mut cmd);
}

#[test]
fn hostname_changes_stay_inside_the_uts_namespace() {
    if !available() {
        return;
    }
    let host = rustix::system::uname().nodename().to_owned();
    stdout(&mut isolated(&[], "hostname"));
    assert_eq!(rustix::system::uname().nodename(), host.as_c_str());
}

#[test]
fn init_reaps_orphans_while_daemon_runs() {
    if !available() {
        return;
    }
    let out = isolated(&["--mount-proc"], "reap").output().unwrap();
    assert!(out.status.success(), "{}", show(&out));
}

#[test]
fn net_none_has_no_external_interfaces_or_route() {
    if !available() {
        return;
    }
    let out = isolated(&["--net-none", "--mount-proc"], "offline")
        .env("HOST_NET", std::fs::read_link("/proc/self/ns/net").unwrap())
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", show(&out));
}

#[test]
fn net_loopback_has_only_lo_up_and_can_talk_to_itself() {
    if !available() {
        return;
    }
    let out = isolated(&["--net-loopback", "--mount-proc"], "loopback")
        .env("HOST_NET", std::fs::read_link("/proc/self/ns/net").unwrap())
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", show(&out));
}

#[test]
fn net_path_joins_existing_network_namespace_and_rejects_non_netns() {
    if !available() {
        return;
    }
    // Start a helper in its own private network namespace, then join its netns
    // from a second `billet ns --net-path` invocation.
    let mut holder = isolated(&["--net-loopback"], "term")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    wait_ready(BufReader::new(holder.stdout.as_mut().unwrap()));

    let children = std::fs::read_to_string(format!(
        "/proc/{}/task/{}/children",
        holder.id(),
        holder.id()
    ))
    .unwrap();
    let init_pid = children.split_whitespace().next().unwrap();
    let target_ns_path = format!("/proc/{init_pid}/ns/net");
    let expected_net = std::fs::read_link(&target_ns_path).unwrap();
    let host_net = std::fs::read_link("/proc/self/ns/net").unwrap();
    assert_ne!(expected_net, host_net);

    let joined = isolated(&["--net-path", &target_ns_path], "check-net")
        .env("EXPECTED_NET", &expected_net)
        .output()
        .unwrap();

    let pid = nix::unistd::Pid::from_raw(i32::try_from(holder.id()).unwrap());
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM).unwrap();
    let _ = holder.wait_timeout(Duration::from_secs(5));

    assert!(joined.status.success(), "{}", show(&joined));

    // Non-nsfs paths must be rejected fail-closed.
    let bad = isolated(&["--net-path", "/dev/null"], "pid")
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(1), "{}", show(&bad));
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("not a Linux namespace file"),
        "{}",
        show(&bad)
    );
}

#[test]
fn term_during_namespace_startup_is_forwarded() {
    if !available() {
        return;
    }
    let mut child = isolated(&["--mount-proc"], "sleep")
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let pid = child.id();
    // NEWPID is set after signal registration and before the init handshake.
    let path = format!("/proc/{pid}/ns/pid_for_children");
    let outer = std::fs::read_link("/proc/self/ns/pid").unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !std::fs::read_link(&path).is_ok_and(|ns| ns != outer) {
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("wrapper did not create a PID namespace");
        }
        std::thread::yield_now();
    }
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(pid.try_into().unwrap()),
        nix::sys::signal::Signal::SIGTERM,
    )
    .unwrap();
    let Some(status) = child.wait_timeout(Duration::from_secs(5)).unwrap() else {
        let _ = child.kill();
        let _ = child.wait();
        panic!("early SIGTERM was lost");
    };
    assert_eq!(status.code(), Some(143));
}

#[test]
#[ignore = "single-threaded fixture for billet ns --keep-fd"]
fn keep_fd_fixture() {
    use std::os::fd::AsRawFd;

    // 1. Allowlisted pipe fd survives across billet ns PID 1 -> PID 2.
    let (mut rx, tx) = std::io::pipe().unwrap();
    rustix::io::fcntl_setfd(&tx, rustix::io::FdFlags::empty()).unwrap();
    let tx_fd = tx.as_raw_fd().to_string();
    let out = isolated(&["--keep-fd", &tx_fd], "keepfd")
        .env("KEEP_FD", &tx_fd)
        .output()
        .unwrap();
    drop(tx);
    assert!(out.status.success(), "{}", show(&out));
    let mut buf = String::new();
    rx.read_to_string(&mut buf).unwrap();
    assert_eq!(buf, "ready\n");

    // 2. Regular file fd in --keep-fd is rejected fail-closed.
    let file = std::fs::File::open("/dev/null").unwrap();
    rustix::io::fcntl_setfd(&file, rustix::io::FdFlags::empty()).unwrap();
    let file_fd = file.as_raw_fd().to_string();
    let out = isolated(&["--keep-fd", &file_fd], "pid").output().unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", show(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("pipe or socket"),
        "{}",
        show(&out)
    );
}

#[test]
fn keep_fd_preserves_pipe_and_rejects_regular_file() {
    if !available() {
        return;
    }
    let out = Command::new(std::env::current_exe().unwrap())
        .args([
            "keep_fd_fixture",
            "--exact",
            "--ignored",
            "--test-threads=1",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", show(&out));
}

fn cgroup_controllers_unavailable(err: &str) -> bool {
    err.contains("billet: cgroup")
        && (err.contains("Permission denied")
            || err.contains("Read-only file system")
            || err.contains("No such file or directory")
            // glibc and musl use different messages for EBUSY. Only the
            // controller setup can be unavailable in a populated parent.
            || (err.contains("enabling controllers for children")
                && err.contains(&std::io::Error::from_raw_os_error(libc::EBUSY).to_string())))
}

fn cgroup_v2_writable() -> Option<std::path::PathBuf> {
    let root = std::path::PathBuf::from("/sys/fs/cgroup");
    if !root.join("cgroup.controllers").exists() {
        common::skipped(format_args!("/sys/fs/cgroup is not a cgroup v2 mount"));
        return None;
    }
    let probe = root.join(format!("billet-probe-{}", std::process::id()));
    if std::fs::create_dir(&probe).is_err() {
        common::skipped(format_args!("cannot create cgroups under /sys/fs/cgroup"));
        return None;
    }
    let _ = std::fs::remove_dir(&probe);
    Some(root)
}

#[test]
fn stale_empty_cgroup_is_reused_and_cleaned_up() {
    if !available() {
        return;
    }
    let Some(root) = cgroup_v2_writable() else {
        return;
    };
    let name = format!("rc-stale-{}", std::process::id());
    let cg_dir = root.join(&name);
    let _ = std::fs::remove_dir(&cg_dir);
    std::fs::create_dir(&cg_dir).unwrap();

    // Exercise stale empty cgroup reuse without requiring subtree controllers
    // (which containers with live root-cgroup tasks cannot enable due to EBUSY).
    let out = isolated(&["--cgroup", &name], "pid").output().unwrap();
    if !out.status.success() {
        let _ = std::fs::remove_dir(&cg_dir);
        let err = String::from_utf8_lossy(&out.stderr);
        if cgroup_controllers_unavailable(&err) {
            common::skipped(format_args!(
                "cgroup v2 controllers unavailable: {}",
                err.trim()
            ));
            return;
        }
        panic!("stale empty cgroup reuse failed: {err}");
    }
    assert!(
        !cg_dir.exists(),
        "reused cgroup {} was not removed on exit",
        cg_dir.display()
    );
}

#[test]
fn concurrent_cgroup_invocation_rejects_second_without_disrupting_first() {
    if !available() {
        return;
    }
    let Some(root) = cgroup_v2_writable() else {
        return;
    };
    let name = format!("rc-race-{}", std::process::id());
    let cg_dir = root.join(&name);
    let _ = std::fs::remove_dir(&cg_dir);

    let mut first = isolated(&["--cgroup", &name], "term")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_ready(BufReader::new(first.stdout.as_mut().unwrap()));

    // Second invocation racing on the same live cgroup must fail closed
    // without disturbing the running daemon or removing its cgroup.
    let second = isolated(&["--cgroup", &name], "pid").output().unwrap();
    assert_eq!(second.status.code(), Some(1), "{}", show(&second));
    assert!(
        String::from_utf8_lossy(&second.stderr).contains("populated"),
        "{}",
        show(&second)
    );
    assert!(cg_dir.exists(), "loser removed the live cgroup");

    let pid = nix::unistd::Pid::from_raw(i32::try_from(first.id()).unwrap());
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM).unwrap();
    let status = first
        .wait_timeout(Duration::from_secs(10))
        .unwrap()
        .expect("first daemon did not exit after SIGTERM");
    assert_eq!(status.code(), Some(7));
    assert!(
        !cg_dir.exists(),
        "winner cgroup {} was not removed on exit",
        cg_dir.display()
    );
}

fn check_offline() {
    use std::fs;

    let net = fs::read_link("/proc/self/ns/net").unwrap();
    assert_ne!(net.as_os_str(), std::env::var_os("HOST_NET").unwrap());
    let devs = fs::read_to_string("/proc/net/dev").unwrap();
    let names: Vec<_> = devs
        .lines()
        .skip(2)
        .map(|l| l.split_once(':').unwrap().0.trim())
        .collect();
    assert_eq!(names, ["lo"]);
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    assert_eq!(
        socket.connect("192.0.2.1:9").unwrap_err().raw_os_error(),
        Some(libc::ENETUNREACH)
    );
}

fn check_loopback() {
    use std::fs;

    let net = fs::read_link("/proc/self/ns/net").unwrap();
    assert_ne!(net.as_os_str(), std::env::var_os("HOST_NET").unwrap());
    let devs = fs::read_to_string("/proc/net/dev").unwrap();
    let names: Vec<_> = devs
        .lines()
        .skip(2)
        .map(|l| l.split_once(':').unwrap().0.trim())
        .collect();
    assert_eq!(names, ["lo"]);

    let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = server.local_addr().unwrap();
    let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    client.send_to(b"ping", addr).unwrap();
    let mut buf = [0u8; 8];
    let (n, _) = server.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"ping");

    assert_eq!(
        client.connect("192.0.2.1:9").unwrap_err().raw_os_error(),
        Some(libc::ENETUNREACH)
    );
}

fn arm_term_probe() {
    use nix::sys::signal::{SigSet, Signal};
    use std::os::unix::process::CommandExt;
    let mask = SigSet::thread_get_mask().unwrap();
    assert!(!mask.contains(Signal::SIGTERM));
    assert!(!mask.contains(Signal::SIGCHLD));
    let mut stop = SigSet::empty();
    stop.add(Signal::SIGTERM);
    stop.thread_block().unwrap();
    // Re-exec so every test-harness thread inherits the blocked signal.
    panic!("{}", probe_command("wait-term").exec());
}
