// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn validates_service_names() {
    for good in ["hostapd", "hickory-dns", "ntpd-rs", "a", "0svc"] {
        assert!(is_valid_name(good), "rejected {good:?}");
    }
    for bad in [
        "",
        "-lead",
        "../escape",
        "a/b",
        "UPPER",
        "has_underscore",
        "has.dot",
        &"a".repeat(MAX_NAME_LEN + 1),
    ] {
        assert!(!is_valid_name(bad), "accepted {bad:?}");
    }
}

#[test]
fn service_names_follow_the_grammar_for_every_byte() {
    for b in 0..=u8::MAX {
        let first = b.is_ascii_lowercase() || b.is_ascii_digit();
        assert_eq!(valid_name_bytes(&[b]), first, "first byte {b:#04x}");
        assert_eq!(
            valid_name_bytes(&[b'a', b]),
            first || b == b'-',
            "later byte {b:#04x}"
        );
    }
    assert!(valid_name_bytes(&[b'a'; MAX_NAME_LEN]));
    assert!(!valid_name_bytes(&[b'a'; MAX_NAME_LEN + 1]));
}

#[test]
fn formats_cpu_max_values() {
    let nz = |v| NonZeroU32::new(v).unwrap();
    assert_eq!(cpu_max_value(nz(1)), "1000 100000");
    assert_eq!(cpu_max_value(nz(50)), "50000 100000");
    assert_eq!(cpu_max_value(nz(100)), "100000 100000");
    assert_eq!(cpu_max_value(nz(250)), "250000 100000");
}

#[test]
fn guard_rejects_invalid_name_before_touching_filesystem() {
    let cfg = Config {
        root: PathBuf::from("/nonexistent"),
        name: "../bad".into(),
        limits: Limits::default(),
    };
    let err = Guard::create(&cfg).unwrap_err();
    assert!(err.to_string().contains("invalid cgroup service name"));
}

#[test]
fn parses_cgroup_populated_events() {
    assert!(!is_cgroup_populated(b"populated 0\nfrozen 0\n"));
    assert!(is_cgroup_populated(b"populated 1\nfrozen 0\n"));
    assert!(is_cgroup_populated(b""));
}

#[test]
#[cfg_attr(miri, ignore = "requires Linux openat2 syscall")]
fn guard_refuses_populated_existing_cgroup_and_checks_inode_on_cleanup() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().to_path_buf();
    let svc = root.join("live-svc");
    fs::create_dir_all(&svc).unwrap();
    fs::write(svc.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();

    let cfg = Config {
        root: root.clone(),
        name: "live-svc".into(),
        limits: Limits::default(),
    };
    // A plain directory, so past the cgroup v2 check.
    let create = |cfg: &Config| Guard::create_in(cfg, open_dir(&root).unwrap());
    let refused = Guard::create(&cfg).unwrap_err();
    assert!(
        refused.to_string().contains("not a cgroup v2 mount"),
        "{refused}"
    );
    let err = create(&cfg).unwrap_err();
    assert!(err.to_string().contains("populated"), "{err}");
    assert!(svc.exists(), "must not kill or remove existing live cgroup");

    // Fresh empty cgroup succeeds, and replacing its inode stops Guard::cleanup
    // from touching the replacement directory.
    let fresh = Config {
        root: root.clone(),
        name: "fresh-svc".into(),
        limits: Limits::default(),
    };
    let guard = create(&fresh).unwrap();
    let fresh_dir = guard.path().to_path_buf();
    fs::write(fresh_dir.join("cgroup.events"), "populated 0\n").unwrap();
    assert!(create(&fresh).unwrap_err().to_string().contains("in use"));
    fs::remove_file(fresh_dir.join("cgroup.events")).unwrap();
    fs::remove_dir(&fresh_dir).unwrap();
    fs::create_dir(&fresh_dir).unwrap();
    fs::write(fresh_dir.join("cgroup.procs"), "untouched").unwrap();
    assert!(guard.membership_file().is_err());
    fs::remove_file(fresh_dir.join("cgroup.procs")).unwrap();
    guard.cleanup();
    assert!(fresh_dir.exists(), "cleanup touched a replaced inode");
}

#[test]
fn only_a_complete_empty_field_allows_cgroup_reuse() {
    for field in ["populated 0", " populated 0\t", "populated 0\r"] {
        let events = format!("frozen 0\n{field}\nother 1\n");
        assert!(!is_cgroup_populated(events.as_bytes()), "{events:?}");
    }
    for field in [
        "populated",
        "populated 00",
        "unpopulated 0",
        "populated 0 extra",
        "populated 0\0",
    ] {
        let events = format!("frozen 0\n{field}\n");
        assert!(is_cgroup_populated(events.as_bytes()), "{events:?}");
    }
}

/// The canonical list for a set of CPUs: ascending, adjacent CPUs as ranges.
fn canonical(cpus: &[u32]) -> String {
    let mut runs: Vec<(u32, u32)> = Vec::new();
    for &cpu in cpus {
        match runs.last_mut() {
            Some(run) if run.1 + 1 == cpu => run.1 = cpu,
            _ => runs.push((cpu, cpu)),
        }
    }
    runs.iter()
        .map(|&(low, high)| {
            if low == high {
                low.to_string()
            } else {
                format!("{low}-{high}")
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

#[test]
fn every_set_of_ten_cpus_parses_to_its_canonical_list() {
    for bits in 1u32..1 << 10 {
        let cpus: Vec<u32> = (0..10).filter(|cpu| bits & (1 << cpu) != 0).collect();
        let expected = canonical(&cpus);
        // Written backwards, one CPU at a time, with each one repeated.
        let scattered = cpus
            .iter()
            .rev()
            .flat_map(|cpu| [cpu.to_string(), cpu.to_string()])
            .collect::<Vec<_>>()
            .join(",");
        let list = CpuList::parse(&scattered).unwrap();
        assert_eq!(list.to_string(), expected, "{scattered}");
        assert_eq!(CpuList::parse(&expected).unwrap(), list, "{expected}");
        for cpu in 0..12 {
            assert_eq!(list.contains(cpu), cpus.contains(&cpu), "{expected} {cpu}");
        }
    }
}

#[test]
fn overlapping_and_adjacent_ranges_merge() {
    for (list, expected) in [
        ("0-3,2-5", "0-5"),
        ("4-5,0-3", "0-5"),
        ("0-1,3-4", "0-1,3-4"),
        ("2-2", "2"),
        ("0-8191", "0-8191"),
        ("007", "7"),
    ] {
        assert_eq!(
            CpuList::parse(list).unwrap().to_string(),
            expected,
            "{list}"
        );
    }
}

#[test]
fn malformed_cpu_lists_are_refused() {
    use CpuListError::{Empty, Malformed, OutOfRange, Reversed};
    for (list, expected) in [
        ("", Empty),
        (",", Malformed(String::new())),
        ("0,", Malformed(String::new())),
        (",0", Malformed(String::new())),
        ("-", Malformed("-".into())),
        ("0-", Malformed("0-".into())),
        ("-0", Malformed("-0".into())),
        ("1-2-3", Malformed("1-2-3".into())),
        (" 0", Malformed(" 0".into())),
        ("0\n", Malformed("0\n".into())),
        ("+1", Malformed("+1".into())),
        ("a", Malformed("a".into())),
        ("0:1", Malformed("0:1".into())),
        ("3-1", Reversed("3-1".into())),
        ("8192", OutOfRange("8192".into())),
        ("0-8192", OutOfRange("8192".into())),
        ("4294967296", OutOfRange("4294967296".into())),
    ] {
        assert_eq!(CpuList::parse(list), Err(expected), "{list:?}");
    }
}

#[test]
fn limits_refuse_weights_above_the_kernel_maximum_and_unreachable_memory_high() {
    let weight = |w| Limits {
        cpu_weight: NonZeroU16::new(w),
        ..Limits::default()
    };
    assert_eq!(weight(1).validate(), Ok(()));
    assert_eq!(weight(CPU_WEIGHT_MAX).validate(), Ok(()));
    assert_eq!(
        weight(CPU_WEIGHT_MAX + 1).validate(),
        Err(LimitsError::CpuWeight(CPU_WEIGHT_MAX + 1))
    );
    let memory = |high, max| Limits {
        memory_high: NonZeroU64::new(high),
        memory_max: NonZeroU64::new(max),
        ..Limits::default()
    };
    assert_eq!(memory(4096, 4096).validate(), Ok(()));
    assert_eq!(memory(4096, 0).validate(), Ok(()));
    assert_eq!(
        memory(4097, 4096).validate(),
        Err(LimitsError::MemoryHigh {
            high: 4097,
            max: 4096
        })
    );
}

#[test]
fn every_limit_counts_against_is_empty() {
    assert!(Limits::default().is_empty());
    for limits in [
        Limits {
            oom_group: true,
            ..Limits::default()
        },
        Limits {
            cpus: Some(CpuList::parse("0").unwrap()),
            ..Limits::default()
        },
        Limits {
            cpu_weight: NonZeroU16::new(1),
            ..Limits::default()
        },
        Limits {
            memory_high: NonZeroU64::new(1),
            ..Limits::default()
        },
    ] {
        assert!(!limits.is_empty(), "{limits:?}");
    }
}

#[test]
fn only_missing_controllers_are_requested() {
    let available = "cpuset cpu io memory pids";
    for (enabled, wanted, expected) in [
        ("", &[][..], Ok(None)),
        ("memory pids", &["memory", "pids"][..], Ok(None)),
        (
            "memory",
            &["cpuset", "memory", "pids"][..],
            Ok(Some("+cpuset +pids".to_owned())),
        ),
        ("", &["cpu"][..], Ok(Some("+cpu".to_owned()))),
        ("", &["memory", "rdma"][..], Err("rdma")),
        // Enabled already counts, even if the parent no longer offers it.
        ("rdma", &["rdma"][..], Ok(None)),
    ] {
        assert_eq!(
            controller_request(enabled, available, wanted),
            expected,
            "{enabled:?} {wanted:?}"
        );
    }
}

#[test]
fn each_limit_names_its_controller() {
    let only = |limits: Limits| limits.controllers();
    assert_eq!(only(Limits::default()), Vec::<&str>::new());
    assert_eq!(
        only(Limits {
            cpus: Some(CpuList::parse("0").unwrap()),
            ..Limits::default()
        }),
        ["cpuset"]
    );
    assert_eq!(
        only(Limits {
            cpu_weight: NonZeroU16::new(1),
            ..Limits::default()
        }),
        ["cpu"]
    );
    assert_eq!(
        only(Limits {
            cpu_quota_percent: NonZeroU32::new(1),
            ..Limits::default()
        }),
        ["cpu"]
    );
    assert_eq!(
        only(Limits {
            oom_group: true,
            ..Limits::default()
        }),
        ["memory"]
    );
    assert_eq!(
        only(Limits {
            memory_high: NonZeroU64::new(1),
            ..Limits::default()
        }),
        ["memory"]
    );
    assert_eq!(
        only(Limits {
            pids_max: NonZeroU32::new(1),
            ..Limits::default()
        }),
        ["pids"]
    );
}
