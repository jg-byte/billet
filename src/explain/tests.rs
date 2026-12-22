// SPDX-License-Identifier: Apache-2.0

use super::{Denial, Verdict, denials, parse};
use crate::seccomp::Arch;

/// As `dmesg` prints it when no audit daemon runs.
const DMESG_KILL: &str = r#"[ 1234.567890] audit: type=1326 audit(1734300000.123:45): auid=4294967295 uid=65534 gid=65534 ses=4294967295 subj=unconfined pid=4242 comm="prometheus-node" exe="/usr/bin/prometheus-node-exporter" sig=31 arch=c000003e syscall=137 compat=0 ip=0x4a3f1e code=0x80000000"#;

#[test]
fn a_seccomp_kill_names_the_syscall_for_its_architecture() {
    assert_eq!(
        parse(DMESG_KILL),
        Some(Denial::Syscall {
            process: Some("prometheus-node".into()),
            pid: Some("4242".into()),
            arch: Some(Arch::X86_64),
            call: "statfs".into(),
            verdict: Verdict::KilledProcess,
        })
    );
    // The same number is another syscall on aarch64.
    let arm = DMESG_KILL.replace("arch=c000003e syscall=137", "arch=c00000b7 syscall=43");
    assert!(matches!(parse(&arm), Some(Denial::Syscall { call, .. }) if call == "statfs"));
}

#[test]
fn audit_log_and_ausearch_forms_are_understood() {
    // auditd writes values with special bytes as hex: 6E6F6465 is "node".
    let audit_log = "type=SECCOMP msg=audit(1734300000.123:45): auid=4294967295 uid=65534 \
                     pid=7 comm=6E6F6465 exe=\"/usr/bin/node\" sig=31 arch=c00000b7 \
                     syscall=117 compat=0 ip=0x1 code=0x80000000";
    assert!(matches!(
        parse(audit_log),
        Some(Denial::Syscall { process: Some(p), call, .. }) if p == "node" && call == "ptrace"
    ));
    let interpreted = "type=SECCOMP msg=audit(12/16/2026 01:00:00.123:45) : auid=unset \
                       uid=nobody pid=7 comm=node sig=SIGSYS arch=x86_64 syscall=statfs \
                       compat=0 ip=0x1 code=kill";
    assert!(matches!(
        parse(interpreted),
        Some(Denial::Syscall { call, verdict: Verdict::KilledProcess, .. }) if call == "statfs"
    ));
}

#[test]
fn calls_the_filter_let_through_are_not_denials() {
    for code in ["0x7ffc0000", "0x7fff0000", "0x7fc00000"] {
        assert_eq!(
            parse(&DMESG_KILL.replace("0x80000000", code)),
            None,
            "{code}"
        );
    }
    assert_eq!(
        parse("audit: type=1300 audit(1:2): arch=c000003e syscall=137"),
        None
    );
    assert_eq!(parse("an ordinary kernel message"), None);
}

#[test]
fn advice_points_to_the_spec_field_that_allows_the_call() {
    let text = parse(DMESG_KILL).unwrap().to_string();
    assert!(
        text.starts_with("seccomp: prometheus-node (pid 4242) killed for calling statfs on x86_64"),
        "{text}"
    );
    assert!(
        text.contains("\"service\" to seccompPresets.sets"),
        "{text}"
    );
    assert!(
        text.contains("\"statfs\" to seccompPresets.allow"),
        "{text}"
    );

    let never = parse(&DMESG_KILL.replace("syscall=137", "syscall=101")).unwrap();
    assert!(
        never.to_string().contains("Billet never allows ptrace"),
        "{never}"
    );

    let unknown = parse(&DMESG_KILL.replace("syscall=137", "syscall=9999")).unwrap();
    assert!(unknown.to_string().contains("syscall 9999"), "{unknown}");
}

#[test]
fn a_landlock_denial_names_the_grant_that_allows_it() {
    let line = r#"audit: type=1423 audit(1734300000.200:46): domain=195ba459b blockers=fs.write_file path="/run/udev/data" dev="tmpfs" ino=1234"#;
    let denial = parse(line).unwrap();
    assert_eq!(
        denial,
        Denial::Access {
            blockers: vec!["fs.write_file".into()],
            object: vec![
                ("path".into(), "/run/udev/data".into()),
                ("dev".into(), "tmpfs".into()),
                ("ino".into(), "1234".into()),
            ],
        }
    );
    let text = denial.to_string();
    assert!(text.contains("path=/run/udev/data"), "{text}");
    assert!(text.contains("\"access\": \"rw\""), "{text}");

    let tcp =
        "audit: type=1423 audit(1:2): domain=1 blockers=net.connect_tcp daddr=127.0.0.1 dest=80";
    assert!(
        parse(tcp)
            .unwrap()
            .to_string()
            .contains("landlock.connectTcp")
    );
}

#[test]
fn each_distinct_denial_is_reported_once() {
    let input = [DMESG_KILL, "unrelated", DMESG_KILL].join("\n");
    assert_eq!(denials(&input).len(), 1);
}
