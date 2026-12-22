// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn parses_all_documented_capabilities_and_rejects_unknown() {
    // rustix's named flags drive parsing, bounding-set drops and ambient raises:
    // CAP_CHOWN = 0 ..= CAP_CHECKPOINT_RESTORE = 40, with no bit duplicated or
    // skipped, or a capability would go unaccounted for.
    const STANDARD_CAPABILITIES: usize = 41;
    let named: Vec<_> = CapabilitySet::all().iter_names().collect();
    assert_eq!(named.len(), STANDARD_CAPABILITIES);
    for (bit, (name, expected)) in named.into_iter().enumerate() {
        assert_eq!(expected.bits(), 1_u64 << bit, "{name}");
        assert_eq!(parse_capability(&name.to_ascii_lowercase()), Some(expected));
        assert_eq!(parse_capability(&format!("CAP_{name}")), Some(expected));
        assert_eq!(parse_capability(&format!("cap_{name}")), Some(expected));
    }
    for bad in ["", "cap_", "all", "root", "net_admin "] {
        assert_eq!(parse_capability(bad), None, "accepted {bad:?}");
    }
}

#[test]
fn accepted_capability_names_are_reviewed() {
    // Review new names and renames when updating rustix. Keep this list
    // in the binary so the test works without a checkout or a subprocess.
    let expected = [
        "chown",
        "dac_override",
        "dac_read_search",
        "fowner",
        "fsetid",
        "kill",
        "setgid",
        "setuid",
        "setpcap",
        "linux_immutable",
        "net_bind_service",
        "net_broadcast",
        "net_admin",
        "net_raw",
        "ipc_lock",
        "ipc_owner",
        "sys_module",
        "sys_rawio",
        "sys_chroot",
        "sys_ptrace",
        "sys_pacct",
        "sys_admin",
        "sys_boot",
        "sys_nice",
        "sys_resource",
        "sys_time",
        "sys_tty_config",
        "mknod",
        "lease",
        "audit_write",
        "audit_control",
        "setfcap",
        "mac_override",
        "mac_admin",
        "syslog",
        "wake_alarm",
        "block_suspend",
        "audit_read",
        "perfmon",
        "bpf",
        "checkpoint_restore",
    ];
    let names: Vec<_> = CapabilitySet::all()
        .iter_names()
        .map(|(name, _)| name.to_ascii_lowercase())
        .collect();
    assert_eq!(names, expected);
}

#[test]
fn parses_all_securebits_and_validates_uid_gid() {
    assert_eq!(
        parse_securebit("noroot"),
        Some(CapabilitiesSecureBits::NO_ROOT)
    );
    assert_eq!(
        parse_securebit("noroot_locked"),
        Some(CapabilitiesSecureBits::NO_ROOT_LOCKED)
    );
    assert_eq!(
        parse_securebit("SECBIT_NO_SETUID_FIXUP"),
        Some(CapabilitiesSecureBits::NO_SETUID_FIXUP)
    );
    assert_eq!(
        parse_securebit("keep_caps"),
        Some(CapabilitiesSecureBits::KEEP_CAPS)
    );
    assert_eq!(
        parse_securebit("no_cap_ambient_raise_locked"),
        Some(CapabilitiesSecureBits::NO_CAP_AMBIENT_RAISE_LOCKED)
    );
    assert_eq!(
        parse_securebit("no_root"),
        Some(CapabilitiesSecureBits::NO_ROOT)
    );
    assert_eq!(parse_securebit("unknown"), None);
    assert_eq!(parse_securebit("noroot_unknown"), None);
    assert!(is_valid_id(0));
    assert!(is_valid_id(906));
    assert!(!is_valid_id(u32::MAX));
}

fn status_field(status: &str, key: &str) -> String {
    status
        .lines()
        .find_map(|line| line.strip_prefix(key))
        .unwrap_or_else(|| panic!("{key} missing"))
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// This thread's credentials, as the kernel reports them. Billet is single
/// threaded, so the thread's are the process's.
fn thread_status() -> String {
    std::fs::read_to_string("/proc/thread-self/status").unwrap()
}

/// Every credential field of [`thread_status`].
fn credentials() -> Vec<String> {
    let status = thread_status();
    [
        "Uid:",
        "Gid:",
        "Groups:",
        "CapInh:",
        "CapPrm:",
        "CapEff:",
        "CapBnd:",
        "CapAmb:",
        "NoNewPrivs:",
    ]
    .map(|key| status_field(&status, key))
    .into()
}

#[test]
fn reserved_ids_are_refused_before_any_change() {
    for policy in [
        Policy {
            uid: Some(u32::MAX),
            gid: None,
            clear_groups: false,
            caps: CapabilitySet::empty(),
            securebits: CapabilitiesSecureBits::empty(),
            no_new_privs: false,
        },
        Policy {
            uid: None,
            gid: Some(u32::MAX),
            clear_groups: false,
            caps: CapabilitySet::empty(),
            securebits: CapabilitiesSecureBits::empty(),
            no_new_privs: false,
        },
    ] {
        // Miri can check the rejection path. /proc describes its host
        // interpreter, so only native Linux can compare live credentials.
        #[cfg(not(miri))]
        let before = credentials();
        let refused = policy.apply().unwrap_err().to_string();
        assert!(refused.contains("u32::MAX"), "{refused}");
        #[cfg(not(miri))]
        assert_eq!(credentials(), before);
    }
}

/// Run each credential fixture in its own process. With the privileges to
/// change credentials, check what a policy leaves behind; without them,
/// check that applying one fails instead of half-succeeding silently.
#[test]
#[cfg_attr(miri, ignore = "requires Linux subprocesses and syscalls")]
fn credential_policies() {
    let needed = CapabilitySet::SETUID | CapabilitySet::SETGID | CapabilitySet::SETPCAP;
    let held = capabilities(None).is_ok_and(|sets| sets.effective.contains(needed));
    if held {
        for name in [
            "drop_to_service_fixture",
            "drop_everything_fixture",
            "reduce_init_fixture",
        ] {
            crate::fixture::run(&format!("creds::tests::{name}"));
        }
    } else {
        crate::fixture::privileged(needed);
        for name in ["unprivileged_fixture", "reduce_init_unprivileged_fixture"] {
            crate::fixture::run(&format!("creds::tests::{name}"));
        }
    }
}

fn policy_with(uid: Option<u32>, gid: Option<u32>) -> Policy {
    Policy {
        uid,
        gid,
        clear_groups: true,
        caps: CapabilitySet::empty(),
        securebits: CapabilitiesSecureBits::empty(),
        no_new_privs: true,
    }
}

#[test]
fn a_root_launch_needs_both_ids_or_allow_root() {
    let unset = [
        None,
        Some(policy_with(None, None)),
        Some(policy_with(Some(1001), None)),
        Some(policy_with(None, Some(1001))),
    ];
    for policy in &unset {
        let err = require_identity(policy.as_ref(), false, true).unwrap_err();
        assert!(err.to_string().contains("creds.uid and creds.gid"), "{err}");
        assert!(err.to_string().contains("allowRoot"), "{err}");
        require_identity(policy.as_ref(), true, true).unwrap();
        // Without UID 0 the caller's identity is the daemon's to keep.
        require_identity(policy.as_ref(), false, false).unwrap();
    }
    for (uid, gid) in [(1001, 1001), (0, 0), (0, 1001)] {
        require_identity(Some(&policy_with(Some(uid), Some(gid))), false, true).unwrap();
    }
}

#[test]
fn billet_ns_as_root_needs_allow_root() {
    let err = require_root_opt_in(false, true).unwrap_err();
    assert!(err.to_string().contains("--allow-root"), "{err}");
    require_root_opt_in(true, true).unwrap();
    require_root_opt_in(false, false).unwrap();
    require_root_opt_in(true, false).unwrap();
}

/// What PID 1 keeps: its UIDs, its death signal and `CAP_KILL`.
fn check_reduced_init(kept: CapabilitySet) {
    use rustix::process::{Signal, parent_process_death_signal, set_parent_process_death_signal};
    set_parent_process_death_signal(Some(Signal::KILL)).unwrap();
    let uid_before = status_field(&thread_status(), "Uid:");
    reduce_init().unwrap();
    let status = thread_status();
    assert_eq!(status_field(&status, "Uid:"), uid_before);
    assert_eq!(
        parent_process_death_signal().unwrap(),
        Some(Signal::KILL),
        "a capability reduction must not clear the death signal"
    );
    let kept = format!("{:016x}", kept.bits());
    for key in ["CapPrm:", "CapEff:"] {
        assert_eq!(status_field(&status, key), kept, "{key}");
    }
    for key in ["CapInh:", "CapAmb:"] {
        assert_eq!(status_field(&status, key), "0000000000000000", "{key}");
    }
    assert_eq!(status_field(&status, "NoNewPrivs:"), "1");
    // Nothing dropped comes back: capset may only shrink the permitted set.
    let all = CapabilitySet::all();
    assert_eq!(
        set_capabilities(
            None,
            CapabilitySets {
                effective: all,
                permitted: all,
                inheritable: CapabilitySet::empty(),
            },
        ),
        Err(Errno::PERM)
    );
}

/// A privileged PID 1 ends with `CAP_KILL` alone, in the bounding set too,
/// and no supplementary groups.
#[test]
#[ignore = "changes this thread's credentials; run by credential_policies"]
fn reduce_init_fixture() {
    check_reduced_init(INIT_CAPS);
    let status = thread_status();
    let kill = format!("{:016x}", INIT_CAPS.bits());
    assert_eq!(status_field(&status, "CapBnd:"), kill);
    assert_eq!(status_field(&status, "Groups:"), "");
    assert_eq!(
        configure_capability_in_ambient_set(CapabilitySet::SYS_ADMIN, true),
        Err(Errno::PERM)
    );
}

/// Without the capabilities to narrow the bounding set or groups, the
/// reduction skips those steps rather than failing.
#[test]
#[ignore = "changes this thread's credentials; run by credential_policies"]
fn reduce_init_unprivileged_fixture() {
    let permitted = capabilities(None).unwrap().permitted;
    check_reduced_init(permitted & INIT_CAPS);
}

/// The typical service: a fixed UID/GID, no supplementary groups, one
/// capability kept through exec, locked securebits and `no_new_privs`.
#[test]
#[ignore = "changes this thread's credentials; run by credential_policies"]
fn drop_to_service_fixture() {
    let policy = Policy {
        uid: Some(65_534),
        gid: Some(65_533),
        clear_groups: true,
        caps: CapabilitySet::NET_BIND_SERVICE,
        securebits: CapabilitiesSecureBits::NO_ROOT | CapabilitiesSecureBits::NO_ROOT_LOCKED,
        no_new_privs: true,
    };
    policy.apply().unwrap();
    let status = thread_status();
    assert_eq!(status_field(&status, "Uid:"), "65534 65534 65534 65534");
    assert_eq!(status_field(&status, "Gid:"), "65533 65533 65533 65533");
    assert_eq!(status_field(&status, "Groups:"), "");
    let kept = format!("{:016x}", CapabilitySet::NET_BIND_SERVICE.bits());
    for key in ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"] {
        assert_eq!(status_field(&status, key), kept, "{key}");
    }
    assert_eq!(status_field(&status, "NoNewPrivs:"), "1");
    let bits = capabilities_secure_bits().unwrap();
    assert!(bits.contains(policy.securebits), "{bits:?}");
    assert!(
        !bits.contains(CapabilitiesSecureBits::KEEP_CAPS),
        "keep_caps must be cleared again"
    );

    // Nothing dropped can be regained.
    let root = Uid::from_raw(0);
    assert_eq!(set_thread_res_uid(root, root, root), Err(Errno::PERM));
    assert_eq!(
        configure_capability_in_ambient_set(CapabilitySet::SYS_ADMIN, true),
        Err(Errno::PERM)
    );
    assert!(set_capabilities_secure_bits(CapabilitiesSecureBits::empty()).is_err());
}

/// A UID change with no capabilities leaves none in any set, and does not
/// set `no_new_privs` unless asked.
#[test]
#[ignore = "changes this thread's credentials; run by credential_policies"]
fn drop_everything_fixture() {
    let policy = Policy {
        uid: Some(65_534),
        gid: Some(65_534),
        clear_groups: true,
        caps: CapabilitySet::empty(),
        securebits: CapabilitiesSecureBits::empty(),
        no_new_privs: false,
    };
    policy.apply().unwrap();
    let status = thread_status();
    assert_eq!(status_field(&status, "Uid:"), "65534 65534 65534 65534");
    for key in ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"] {
        assert_eq!(status_field(&status, key), "0000000000000000", "{key}");
    }
    assert_eq!(status_field(&status, "NoNewPrivs:"), "0");
    assert!(
        !capabilities_secure_bits()
            .unwrap()
            .contains(CapabilitiesSecureBits::KEEP_CAPS)
    );
}

/// Without `CAP_SETPCAP` the first step, narrowing the bounding set, fails,
/// so nothing after it runs.
#[test]
#[ignore = "changes this thread's credentials; run by credential_policies"]
fn unprivileged_fixture() {
    let policy = Policy {
        uid: None,
        gid: None,
        clear_groups: false,
        caps: CapabilitySet::empty(),
        securebits: CapabilitiesSecureBits::empty(),
        no_new_privs: true,
    };
    let before = credentials();
    let refused = policy.apply().unwrap_err().to_string();
    assert!(refused.contains("bounding set"), "{refused}");
    assert_eq!(credentials(), before);
}
