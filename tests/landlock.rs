// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::io::Write;
use std::process::Command;

use assert_cmd::assert::OutputAssertExt;
use assert_cmd::cargo::cargo_bin_cmd;
use predicates::str::{contains, is_empty};
use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, apply_filter};

#[test]
fn missing_landlock_stops_the_daemon() {
    deny_landlock_operation(libc::SYS_landlock_create_ruleset, libc::ENOSYS);
}

#[test]
fn failed_rule_installation_prevents_exec() {
    deny_landlock_operation(libc::SYS_landlock_add_rule, libc::EPERM);
}

#[test]
fn failed_enforcement_prevents_exec() {
    deny_landlock_operation(libc::SYS_landlock_restrict_self, libc::EPERM);
}

// The filter applies only to this test thread and the child it spawns.
fn deny_landlock_operation(syscall: i64, errno: i32) {
    let filter = SeccompFilter::new(
        BTreeMap::from([(syscall, Vec::new())]),
        SeccompAction::Allow,
        SeccompAction::Errno(errno.unsigned_abs()),
        std::env::consts::ARCH.try_into().unwrap(),
    )
    .unwrap();
    apply_filter(&BpfProgram::try_from(filter).unwrap()).unwrap();
    let mut spec = tempfile::Builder::new().suffix(".json").tempfile().unwrap();
    // billet run as root refuses a spec that leaves the daemon's IDs unset.
    let identity = if rustix::process::geteuid().is_root() {
        r#""allowRoot":true,"#
    } else {
        ""
    };
    write!(
        spec,
        r#"{{{identity}"landlock":{{"grants":[{{"path":"/","access":"rx"}}]}}}}"#
    )
    .unwrap();
    cargo_bin_cmd!("billet")
        .arg("--spec")
        .arg(spec.path())
        .args(["--", "/bin/sh", "-c", "echo daemon-started"])
        .assert()
        .code(1)
        .stdout(is_empty())
        .stderr(contains("applying Landlock policy"));
}

#[test]
fn landlock_synchronizes_existing_threads_on_abi8_and_later() {
    if billet::landlock::kernel_abi().unwrap() < 8 {
        return;
    }
    // TSYNC applies to the entire process, including the test harness.
    Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "tsync_fixture", "--test-threads=1"])
        .assert()
        .success()
        .stdout(contains("1 passed"));
}

#[test]
#[ignore = "irreversible process-wide Landlock restriction"]
fn tsync_fixture() {
    use billet::Restriction;
    let (ready, started) = std::sync::mpsc::sync_channel(0);
    let (send, receive) = std::sync::mpsc::sync_channel(0);
    let worker = std::thread::spawn(move || {
        std::fs::File::open("/dev/null").unwrap();
        ready.send(()).unwrap();
        receive.recv().unwrap();
        std::fs::File::open("/dev/null").unwrap_err().raw_os_error()
    });
    // The same worker must observe success before TSYNC and denial after.
    started.recv().unwrap();
    let policy = billet::spec::compile(
        serde_json::from_str(r#"{"landlock":{"grants":[]}}"#).unwrap(),
        std::path::Path::new("/tsync"),
        billet::seccomp::NATIVE,
    )
    .unwrap()
    .landlock
    .unwrap();
    policy.as_policy().apply().unwrap();
    send.send(()).unwrap();
    assert_eq!(worker.join().unwrap(), Some(libc::EACCES));
}
