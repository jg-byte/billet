// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
#[cfg_attr(miri, ignore = "requires Linux memfd seals")]
fn the_spec_cannot_change_between_exec_stages() {
    let bytes = br#"{"namespaces":{}}"#;
    let mut file = sealed_spec(bytes).unwrap();
    assert!(file.write_all(b" ").is_err());
    assert!(file.set_len(0).is_err());
    let path = format!("/proc/self/fd/{}", file.as_raw_fd());
    assert_eq!(std::fs::read(path).unwrap(), bytes);
}

#[test]
fn statuses_are_reported_as_sh_does() {
    assert_eq!(shell_status(ExitStatus::from_raw(0)), 0);
    assert_eq!(shell_status(ExitStatus::from_raw(7 << 8)), 7);
    assert_eq!(shell_status(ExitStatus::from_raw(libc::SIGTERM)), 143);
    assert_eq!(shell_status(ExitStatus::from_raw(libc::SIGKILL)), 137);
}

#[test]
fn parses_procfs_pid_and_rejects_malformed_or_overflowing_values() {
    let status = "Name:\tbillet\nPid:\t1234\nPPid:\t42\n";
    assert_eq!(sys::status_field(status, "Pid:"), Some(1234));
    assert_eq!(sys::status_field(status, "PPid:"), Some(42));
    assert_eq!(sys::status_field(status, "Tgid:"), None);
    assert_eq!(
        sys::status_field("PPid:\t4294967295", "PPid:"),
        Some(u32::MAX)
    );
    assert_eq!(sys::status_field("PPid:\t4294967296\n", "PPid:"), None); // u32::MAX + 1
    assert_eq!(sys::status_field("PPid:\t-1\n", "PPid:"), None);
    assert_eq!(sys::status_field("PPid:\t\n", "PPid:"), None);
    assert_eq!(sys::status_field("PPid:\t12abc\n", "PPid:"), None);
}

#[test]
#[cfg_attr(miri, ignore = "requires Linux procfs")]
fn procfs_reports_this_process() {
    assert_eq!(procfs_pid("Pid:").unwrap(), std::process::id());
    let refused = procfs_pid("NoSuchField:").unwrap_err().to_string();
    assert!(
        refused.contains("missing or invalid NoSuchField:"),
        "{refused}"
    );
}

#[test]
fn child_pids_must_be_positive_i32() {
    for id in [1, 4_194_304, i32::MAX.cast_unsigned()] {
        assert_eq!(
            child_pid(id).unwrap().as_raw_nonzero().get(),
            id.cast_signed()
        );
    }
    for id in [0, i32::MAX.cast_unsigned() + 1, u32::MAX] {
        assert!(child_pid(id).is_err(), "{id}");
    }
}

/// Exit codes pass through; a signal is 128 plus its number; anything that
/// does not fit a byte, or no status at all, still reports failure.
#[test]
fn raw_statuses_are_reported_as_sh_does() {
    for (code, signal, reported) in [
        (Some(0), None, 0),
        (Some(42), None, 42),
        (Some(255), None, 255),
        (None, Some(libc::SIGINT), 130),
        (None, Some(127), 255),
        (Some(-1), None, 255),
        (Some(256), None, 255),
        (None, Some(i32::MAX), 255),
        (None, None, 1),
    ] {
        assert_eq!(
            shell_status_raw(code, signal),
            reported,
            "{code:?} {signal:?}"
        );
    }
}

#[test]
#[cfg_attr(miri, ignore = "requires Linux subprocesses")]
fn reaping_drains_every_child_and_reports_the_main_one() {
    crate::fixture::run("namespaces::tests::reap_fixture");
    crate::fixture::run("namespaces::tests::supervisor_fixture");
}

#[test]
#[ignore = "manages signals and waits for child processes"]
fn supervisor_fixture() {
    let signals = sys::Signals::new(&MANAGED).unwrap();
    for (byte, args, success) in [
        (Some(1), &["--list"][..], true),
        (None, &["--list"][..], false),
        (
            Some(0),
            &["--ignored", "--exact", "namespaces::tests::sleep_probe"][..],
            false,
        ),
    ] {
        let (reader, mut writer) = std::io::pipe().unwrap();
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(args)
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        if let Some(byte) = byte {
            writer.write_all(&[byte]).unwrap();
        }
        drop(writer);
        let result = supervise(child, &signals, reader);
        if success {
            assert_eq!(result.unwrap(), 0);
        } else {
            assert!(result.is_err(), "{result:?}");
        }
        assert!(matches!(sys::wait_child(), Err(Errno::CHILD)));
    }
}

/// As PID 1 does: other children are reaped as they exit without ending the
/// wait, `SIGCHLD` and unknown numbers are never relayed, and a relayed stop
/// request ends the main child, whose status is then reported.
#[test]
#[ignore = "reaps every child of the test process; run by reaping_drains_every_child_and_reports_the_main_one"]
fn reap_fixture() {
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};
    let deadline = Instant::now() + Duration::from_secs(10);
    let pid = |child: &Child| child_pid(child.id()).unwrap();
    // Reaped children no longer appear in /proc; zombies still do.
    let reaped = |child: &Child| !Path::new(&format!("/proc/{}", child.id())).exists();
    // The children are copies of this test binary, so the fixture needs no
    // other program (the kernel VM's initramfs has none).
    let this = std::env::current_exe().unwrap();
    let spawn = |args: &[&str]| {
        Command::new(&this)
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    };
    let mut main = spawn(&["--ignored", "--exact", "namespaces::tests::sleep_probe"]);
    // Keep the same process handle through the post-reap relay check.
    let main_fd = child_pidfd(main.id()).unwrap();
    // One exits with 0, the other (an unknown option) with an error.
    let mut others = [spawn(&["--list"]), spawn(&["--no-such-option"])];

    while !others.iter().all(reaped) {
        assert_eq!(
            reap(pid(&main), None).unwrap(),
            None,
            "main child still runs"
        );
        assert!(Instant::now() < deadline, "other children were not reaped");
        std::thread::sleep(Duration::from_millis(5));
    }
    for raw in [SIGCHLD, 0, 999] {
        relay(&main_fd, raw).unwrap();
    }
    assert!(!reaped(&main), "main child untouched");

    relay(&main_fd, SIGTERM).unwrap();
    let status = loop {
        if let Some(status) = reap(pid(&main), None).unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "main child did not stop");
        std::thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(status, 128 + 15);
    // Relaying to a child that is gone is not an error.
    relay(&main_fd, SIGTERM).unwrap();
    // There is no remaining main child to wait for. PID 1 must fail instead
    // of sleeping forever waiting for a SIGCHLD that will never arrive.
    assert!(reap(pid(&main), None).is_err());
    // `reap` collected every child, so none is left for its handle.
    for child in std::iter::once(&mut main).chain(&mut others) {
        assert_eq!(
            child.try_wait().unwrap_err().raw_os_error(),
            Some(libc::ECHILD)
        );
    }
}

/// The main child of `reap_fixture`: sleeps until a relayed signal ends it.
#[test]
#[ignore = "run as a child process by reap_fixture"]
fn sleep_probe() {
    std::thread::sleep(std::time::Duration::from_secs(30));
}

#[test]
fn messages_name_the_daemon_rather_than_billets_own_stage() {
    let command = |program: &str, args: &[&str]| Command {
        program: program.into(),
        args: args.iter().map(Into::into).collect(),
    };
    let spec_stage = command(
        "/proc/self/exe",
        &[
            "--no-namespaces",
            "--spec",
            "/s.json",
            "--",
            "/usr/bin/daemon",
            "--",
            "x",
        ],
    );
    assert_eq!(daemon_name(&spec_stage), "/usr/bin/daemon");
    let direct = command("/bin/sh", &["-c", "true", "--", "x"]);
    assert_eq!(daemon_name(&direct), "/bin/sh");
}
