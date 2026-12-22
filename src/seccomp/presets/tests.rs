// SPDX-License-Identifier: Apache-2.0

use std::path::Path;

use super::Presets;
use crate::seccomp::profile::{LinuxSeccompAction, LinuxSeccompOperator};
use crate::seccomp::{Abi, Arch};
use crate::spec;

#[test]
fn presets_validate_and_compile_for_both_architectures() {
    let raw: spec::RawSpec = serde_json::from_str(
        r#"{"seccompPresets":{
            "sets":["core","net","threads","fsWrite","timers","spawn","clock"],
            "socketFamilies":["inet","inet6"],
            "allow":["ioctl"]
        }}"#,
    )
    .unwrap();
    for arch in Arch::ALL {
        let compiled = spec::compile(raw.clone(), Path::new("/test"), Abi::of(arch)).unwrap();
        let checked = compiled.seccomp_checked.unwrap();
        for name in [
            "execve",
            "connect",
            "clone",
            "renameat2",
            "timerfd_create",
            "wait4",
            "clock_adjtime",
            "socket",
            "ioctl",
        ] {
            assert!(
                checked.permitted().contains(&name),
                "{arch:?} missing {name}"
            );
        }
    }
}

#[test]
fn presets_reject_typos_and_forbidden_syscalls() {
    for json in [
        r#"{"sets":["typo"]}"#,
        r#"{"sets":[],"allow":["mount"]}"#,
        r#"{"sets":["net"],"socketFamilies":["other"]}"#,
        r#"{"sets":[],"allow":["socket"]}"#,
        r#"{"sets":["threads"],"allow":["clone"]}"#,
        r#"{"sets":["spawn"],"allow":["clone3"]}"#,
    ] {
        if let Ok(raw) = serde_json::from_str(&format!(r#"{{"seccompPresets":{json}}}"#)) {
            assert!(spec::compile(raw, Path::new("/test"), crate::seccomp::NATIVE).is_err());
        }
    }
}

#[test]
fn core_lets_a_daemon_restrict_itself_further() {
    let raw: spec::RawSpec =
        serde_json::from_str(r#"{"seccompPresets":{"sets":["core"]}}"#).unwrap();
    for arch in Arch::ALL {
        let compiled = spec::compile(raw.clone(), Path::new("/test"), Abi::of(arch)).unwrap();
        let checked = compiled.seccomp_checked.unwrap();
        for name in [
            "seccomp",
            "landlock_create_ruleset",
            "landlock_add_rule",
            "landlock_restrict_self",
            "prctl",
        ] {
            assert!(
                checked.permitted().contains(&name),
                "{arch:?} missing {name}"
            );
        }
    }
}

/// The `prctl` options a preset allows. Every `prctl` rule must match exactly
/// one option, so no other option is ever allowed.
fn prctl_options(sets: &str) -> Vec<libc::c_int> {
    let presets: Presets = serde_json::from_str(&format!(r#"{{"sets":{sets}}}"#)).unwrap();
    presets
        .expand()
        .unwrap()
        .syscalls
        .unwrap()
        .into_iter()
        .filter(|rule| rule.names.iter().any(|name| name == "prctl"))
        .map(|rule| {
            assert_eq!(rule.names, ["prctl"]);
            assert_eq!(rule.action, LinuxSeccompAction::ScmpActAllow);
            let [arg] = rule.args.unwrap().try_into().unwrap();
            assert_eq!((arg.index, arg.op), (0, LinuxSeccompOperator::ScmpCmpEq));
            libc::c_int::try_from(arg.value).unwrap()
        })
        .collect()
}

#[test]
fn prctl_is_limited_to_the_options_each_set_needs() {
    let nnp = [libc::PR_SET_NO_NEW_PRIVS, libc::PR_GET_NO_NEW_PRIVS];
    let name = [libc::PR_SET_NAME, libc::PR_GET_NAME];
    assert_eq!(prctl_options(r#"["net"]"#), Vec::<i32>::new());
    assert_eq!(prctl_options(r#"["core"]"#), nnp);
    assert_eq!(prctl_options(r#"["threads"]"#), name);
    assert_eq!(prctl_options(r#"["core","threads"]"#), [nnp, name].concat());
}

fn permitted(presets: &str, arch: Arch) -> Vec<String> {
    let raw: spec::RawSpec =
        serde_json::from_str(&format!(r#"{{"seccompPresets":{presets}}}"#)).unwrap();
    let compiled = spec::compile(raw, Path::new("/test"), Abi::of(arch)).unwrap();
    let checked = compiled.seccomp_checked.unwrap();
    checked.permitted().into_iter().map(str::to_owned).collect()
}

#[test]
fn service_allows_what_a_typical_daemon_calls() {
    for arch in Arch::ALL {
        let permitted = permitted(r#"{"sets":["service"]}"#, arch);
        for name in [
            "read",
            "openat",
            "renameat2",
            "connect",
            "socket",
            "clone",
            "wait4",
            "execve",
            "timerfd_create",
            "ioctl",
            "statfs",
            "inotify_add_watch",
            "signalfd4",
            "sendfile",
            "seccomp",
            "landlock_restrict_self",
            "prctl",
        ] {
            assert!(
                permitted.iter().any(|p| p == name),
                "{arch:?} missing {name}"
            );
        }
        for name in [
            "clock_settime",
            "setuid",
            "mount",
            "ptrace",
            "mlock",
            "fchown",
        ] {
            assert!(
                !permitted.iter().any(|p| p == name),
                "{arch:?} allows {name}"
            );
        }
    }
}

/// The socket families `service` allows: `unix`, `inet` and `inet6` unless
/// `socketFamilies` says otherwise, and none for `[]`.
#[test]
fn service_defaults_to_ordinary_socket_families() {
    let families = |presets: &str| -> Vec<u64> {
        let presets: Presets = serde_json::from_str(presets).unwrap();
        presets
            .expand()
            .unwrap()
            .syscalls
            .unwrap()
            .into_iter()
            .filter(|rule| {
                rule.names == ["socket"] && rule.action == LinuxSeccompAction::ScmpActAllow
            })
            .flat_map(|rule| rule.args.unwrap_or_default())
            .filter(|arg| arg.index == 0)
            .map(|arg| arg.value)
            .collect()
    };
    let (unix, inet, inet6, netlink) = (1, 2, 10, 16);
    let mut default = families(r#"{"sets":["service"]}"#);
    default.sort_unstable();
    assert_eq!(default, [unix, inet, inet6]);
    assert_eq!(
        families(r#"{"sets":["service"],"socketFamilies":["netlink"]}"#),
        [netlink]
    );
    assert_eq!(
        families(r#"{"sets":["service"],"socketFamilies":[]}"#),
        Vec::<u64>::new()
    );
    assert!(
        families(r#"{"sets":["net"]}"#).is_empty(),
        "other sets default to none"
    );
}

#[test]
fn service_includes_every_other_set_but_clock() {
    for arch in Arch::ALL {
        let service = permitted(r#"{"sets":["service"]}"#, arch);
        let others = permitted(
            r#"{"sets":["core","net","fsWrite","threads","timers","spawn"],"socketFamilies":["unix"]}"#,
            arch,
        );
        for name in &others {
            assert!(service.contains(name), "{arch:?}: service lacks {name}");
        }
        assert!(!service.iter().any(|name| name == "clock_adjtime"));
    }
}

#[test]
fn names_the_sets_that_allow_a_call() {
    assert_eq!(super::sets_allowing("read"), ["core", "service"]);
    assert_eq!(super::sets_allowing("statfs"), ["service"]);
    assert_eq!(super::sets_allowing("seccomp"), ["core", "service"]);
    assert_eq!(super::sets_allowing("clock_adjtime"), ["clock"]);
    assert_eq!(super::sets_allowing("mlock"), Vec::<&str>::new());
    assert_eq!(super::sets_allowing("socket"), Vec::<&str>::new());
}
