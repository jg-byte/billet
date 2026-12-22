// SPDX-License-Identifier: Apache-2.0

use super::*;

fn parse(json: &str) -> LinuxSeccomp {
    serde_json::from_str(json).expect("valid OCI seccomp JSON")
}

fn resolve_for(json: &str, arch: Arch) -> std::result::Result<Checked, String> {
    resolve(&parse(json), Abi::of(arch))
}

/// A reduced OCI seccomp profile (modeled after `OpenWrt`'s umdns profile).
const UMDNS: &str = r#"{
    "defaultAction": "SCMP_ACT_KILL_PROCESS",
    "syscalls": [{
        "names": ["bind", "close", "openat", "open", "read", "write", "exit_group"],
        "action": "SCMP_ACT_ALLOW"
    }]
}"#;

#[test]
fn resolves_an_existing_profile_on_both_architectures() {
    let a64 = resolve_for(UMDNS, Arch::Aarch64).unwrap();
    let x86 = resolve_for(UMDNS, Arch::X86_64).unwrap();
    // `open` exists only on x86_64; aarch64 skips it rather than failing.
    assert!(!a64.permitted().contains(&"open"));
    assert!(x86.permitted().contains(&"open"));
    assert_eq!(a64.resolved.default, Action::KillProcess);
}

#[test]
fn resolves_actions_and_operators() {
    let json = r#"{
        "defaultAction": "SCMP_ACT_ERRNO",
        "defaultErrnoRet": 38,
        "syscalls": [
            {"names": ["mprotect"], "action": "SCMP_ACT_ALLOW"},
            {"names": ["mprotect"], "action": "SCMP_ACT_KILL_PROCESS",
             "args": [{"index": 2, "value": 4, "valueTwo": 4, "op": "SCMP_CMP_MASKED_EQ"}]},
            {"names": ["socket"], "action": "SCMP_ACT_ERRNO", "errnoRet": 97,
             "args": [{"index": 0, "value": 1, "valueTwo": 0, "op": "SCMP_CMP_NE"}]}
        ]
    }"#;
    let checked = resolve_for(json, Arch::Aarch64).unwrap();
    let r = &checked.resolved;
    assert_eq!(r.default, Action::Errno(38));
    let mprotect = Arch::Aarch64.resolve("mprotect").unwrap();
    assert_eq!(
        r.rules[1],
        (
            Action::KillProcess,
            Rule {
                nr: mprotect,
                conds: vec![Cond {
                    arg: 2,
                    op: Op::MaskedEq { mask: 4 },
                    value: 4
                }]
            }
        )
    );
    assert_eq!(r.rules[2].0, Action::Errno(97));
    assert_eq!(
        r.rules[2].1.conds,
        vec![Cond {
            arg: 0,
            op: Op::Ne,
            value: 1
        }]
    );
}

#[test]
fn refuses_what_it_cannot_enforce_exactly() {
    let refused = |json: &str| resolve_for(json, Arch::Aarch64).unwrap_err();
    let allow = |names: &str| {
        format!(
            r#"{{"defaultAction":"SCMP_ACT_KILL_PROCESS","syscalls":[{{"names":[{names}],"action":"SCMP_ACT_ALLOW"}}]}}"#
        )
    };
    for action in ["SCMP_ACT_ALLOW", "SCMP_ACT_LOG", "SCMP_ACT_TRACE"] {
        let profile = format!(r#"{{"defaultAction":"{action}"}}"#);
        for arch in Arch::ALL {
            assert!(
                resolve_for(&profile, arch)
                    .unwrap_err()
                    .contains("denylist")
            );
        }
    }
    assert!(refused(&allow(r#""ptrace""#)).contains("ptrace may never"));
    assert!(refused(&allow(r#""no_such_call""#)).contains("unknown syscall"));
    assert!(refused(r#"{"defaultAction":"SCMP_ACT_NOTIFY"}"#).contains("NOTIFY"));
    assert!(
        refused(r#"{"defaultAction":"SCMP_ACT_KILL","architectures":["SCMP_ARCH_X86_64"]}"#)
            .contains("not for aarch64")
    );
    assert!(
        refused(r#"{"defaultAction":"SCMP_ACT_KILL","flags":["SECCOMP_FILTER_FLAG_LOG"]}"#)
            .contains("flags")
    );
    assert!(
        refused(r#"{"defaultAction":"SCMP_ACT_ERRNO","defaultErrnoRet":5000}"#)
            .contains("over 4095")
    );
    let bad_arg = |arg: &str| {
        format!(
            r#"{{"defaultAction":"SCMP_ACT_KILL","syscalls":[{{"names":["read"],"action":"SCMP_ACT_ALLOW","args":[{arg}]}}]}}"#
        )
    };
    assert!(refused(&bad_arg(r#"{"index":6,"value":0,"op":"SCMP_CMP_EQ"}"#)).contains("over 5"));
    assert!(
        refused(&bad_arg(
            r#"{"index":0,"value":4,"op":"SCMP_CMP_MASKED_EQ"}"#
        ))
        .contains("needs valueTwo")
    );
    assert!(
        refused(&bad_arg(
            r#"{"index":0,"value":1,"valueTwo":2,"op":"SCMP_CMP_EQ"}"#
        ))
        .contains("valueTwo")
    );
    let conflict = r#"{"defaultAction":"SCMP_ACT_KILL","syscalls":[
        {"names":["read"],"action":"SCMP_ACT_ERRNO","errnoRet":1},
        {"names":["read"],"action":"SCMP_ACT_ERRNO","errnoRet":2}]}"#;
    assert!(refused(conflict).contains("two different"));

    // SCMP_ACT_TRACE carries a 16-bit payload up to 65535, not MAX_ERRNO (4095).
    let trace_ok = r#"{"defaultAction":"SCMP_ACT_KILL","syscalls":[{"names":["read"],"action":"SCMP_ACT_TRACE","errnoRet":65535}]}"#;
    assert!(resolve_for(trace_ok, Arch::Aarch64).is_ok());
    let trace_over = r#"{"defaultAction":"SCMP_ACT_KILL","syscalls":[{"names":["read"],"action":"SCMP_ACT_TRACE","errnoRet":65536}]}"#;
    assert!(refused(trace_over).contains("over 65535"));

    // x86_64 legacy syscalls in NEVER are forbidden on x86_64, but callers of
    // resolve_with_never can explicitly override the forbidden list.
    assert!(
        resolve_for(&allow(r#""mknod""#), Arch::X86_64)
            .unwrap_err()
            .contains("may never be permitted")
    );
    assert!(
        resolve_for(&allow(r#""modify_ldt""#), Arch::X86_64)
            .unwrap_err()
            .contains("may never be permitted")
    );
    assert!(resolve_with_never(&parse(&allow(r#""mknod""#)), Abi::X86_64, &[]).is_ok());
}
