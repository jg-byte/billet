// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::seccomp::{Arch, NATIVE};

fn parse_compile(json: &str) -> Result<CompiledSpec> {
    let raw: RawSpec = serde_json::from_str(json).unwrap();
    compile(raw, Path::new("/test-spec.json"), NATIVE)
}

#[test]
fn compiles_full_and_partial_specs() {
    let full = parse_compile(
        r#"{
            "chroot": {
                "root": "/run/confine/demo",
                "mounts": [
                    {"path": "/nix/store", "access": "rx"},
                    {"path": "/run/demo", "access": "rw"}
                ],
                "manifests": [{"path": "/etc/closure.list", "access": "rx"}],
                "tmpfsSize": 2097152
            },
            "creds": {
                "uid": 906,
                "gid": 906,
                "caps": ["net_admin", "cap_net_bind_service"],
                "securebits": ["noroot", "noroot_locked"]
            },
            "landlock": {
                "grants": [
                    {"path": "/nix/store", "access": "rx"},
                    {"path": "/run/demo", "access": "rw"}
                ],
                "bindTcp": [53],
                "connectTcp": [443]
            },
            "seccomp": {
                "defaultAction": "SCMP_ACT_KILL_PROCESS",
                "syscalls": [{"names": ["execve", "exit_group"], "action": "SCMP_ACT_ALLOW"}]
            },
            "env": {
                "SSL_CERT_FILE": "/nix/store/ca.crt"
            }
        }"#,
    )
    .unwrap();
    let chroot = full.chroot.unwrap();
    assert_eq!(chroot.root.as_path(), Path::new("/run/confine/demo"));
    assert_eq!(chroot.mounts.len(), 2);
    assert_eq!(chroot.manifests.len(), 1);
    assert_eq!(chroot.tmpfs_size, 2_097_152);

    let creds = full.creds.unwrap();
    assert_eq!(creds.uid, Some(906));
    assert_eq!(creds.gid, Some(906));
    assert!(creds.clear_groups);
    assert!(creds.no_new_privs);
    assert_eq!(
        creds.caps,
        CapabilitySet::NET_ADMIN | CapabilitySet::NET_BIND_SERVICE
    );
    assert_eq!(
        creds.securebits,
        CapabilitiesSecureBits::NO_ROOT | CapabilitiesSecureBits::NO_ROOT_LOCKED
    );

    let ll = full.landlock.unwrap();
    assert_eq!(ll.grants.len(), 2);
    assert_eq!(ll.bind_tcp, vec![53]);
    assert_eq!(ll.connect_tcp, vec![443]);
    assert!(full.seccomp.is_some());
    assert_eq!(
        full.seccomp_checked.unwrap().permitted(),
        vec!["execve", "exit_group"]
    );
    assert_eq!(
        full.env.get("SSL_CERT_FILE").map(String::as_str),
        Some("/nix/store/ca.crt")
    );

    // Creds-only (setpriv replacement) succeeds cleanly.
    let creds_only = parse_compile(r#"{"creds": {"uid": 902, "caps": ["net_admin"]}}"#).unwrap();
    assert!(creds_only.chroot.is_none());
    assert!(creds_only.creds.is_some());
    assert!(creds_only.landlock.is_none());
    assert!(creds_only.seccomp.is_none());

    // Cross-arch seccomp compilation succeeds on aarch64 ABI.
    let raw: RawSpec = serde_json::from_str(
        r#"{"seccomp":{"defaultAction":"SCMP_ACT_KILL_PROCESS","syscalls":[{"names":["execve"],"action":"SCMP_ACT_ALLOW"}]}}"#,
    )
    .unwrap();
    assert!(compile(raw, Path::new("/arm.json"), seccomp::Abi::of(Arch::Aarch64)).is_ok());
}

#[test]
fn forbidden_syscalls_reject_the_entire_mixed_spec_on_each_abi() {
    for arch in Arch::ALL {
        let mut checked = 0;
        for &name in seccomp::NEVER {
            if arch.resolve(name).is_none() {
                continue;
            }
            for action in ["SCMP_ACT_ALLOW", "SCMP_ACT_LOG", "SCMP_ACT_TRACE"] {
                checked += 1;
                // A conditional permission buried after a valid rule must still
                // invalidate the profile, even with another valid restriction.
                let raw: RawSpec = serde_json::from_value(serde_json::json!({
                    "creds": {"uid": 65534, "gid": 65534},
                    "seccomp": {
                        "defaultAction": "SCMP_ACT_KILL_PROCESS",
                        "syscalls": [
                            {"names": ["execve"], "action": "SCMP_ACT_ALLOW"},
                            {"names": ["read", name], "action": action,
                             "args": [{"index": 0, "op": "SCMP_CMP_EQ", "value": 1}]}
                        ]
                    }
                }))
                .unwrap();
                let err =
                    compile(raw, Path::new("/test-spec.json"), seccomp::Abi::of(arch)).unwrap_err();
                assert!(
                    matches!(&err, Error::SeccompProfile { reason, .. }
                        if reason == &format!("{name} may never be permitted")),
                    "{arch:?} {action} {name}: {err}"
                );
            }
        }
        assert!(checked > 0, "no forbidden syscalls resolved for {arch:?}");
    }
}

#[test]
fn invalid_layer_cannot_be_silently_dropped_from_a_mixed_spec() {
    for bad in [
        r#"{"creds": {}, "chroot": {"root": "/a/../b"}}"#,
        r#"{"landlock": {}, "creds": {"gid": 4294967295}}"#,
        r#"{"creds": {}, "landlock": {"bindTcp": [443, 0]}}"#,
        r#"{"creds": {}, "seccomp": {"defaultAction": "SCMP_ACT_ALLOW"}}"#,
    ] {
        assert!(parse_compile(bad).is_err(), "accepted bad spec: {bad}");
    }
}

#[test]
fn rejects_invalid_or_empty_specs_and_unknown_fields() {
    assert!(serde_json::from_str::<RawSpec>(r#"{"unknownField": true}"#).is_err());

    for bad in [
        "{}",
        r#"{"creds": {"caps": ["nonexistent"]}}"#,
        r#"{"creds": {"securebits": ["bogus"]}}"#,
        r#"{"creds": {"uid": 4294967295}}"#,
        r#"{"chroot": {"root": "/"}}"#,
        r#"{"chroot": {"root": "/run/x", "tmpfsSize": 65536}}"#,
        r#"{"chroot": {"root": "/run/x", "mounts": [{"path": "/a", "access": "rw"}], "tmpfsSize": 512}}"#,
        r#"{"chroot": {"root": "/run/x", "mounts": [{"path": "/etc", "access": "ro"}, {"path": "/etc", "access": "rw"}]}}"#,
        r#"{"landlock": {"grants": [{"path": "relative", "access": "rx"}]}}"#,
        r#"{"landlock": {"bindTcp": [0]}}"#,
        r#"{"landlock": {"connectTcp": [0]}}"#,
        r#"{"creds": {}, "env": {"BAD=KEY": "val"}}"#,
        r#"{"creds": {}, "env": {"": "val"}}"#,
        r#"{"creds": {}, "env": {"KEY": "bad\u0000val"}}"#,
        r#"{"seccomp": {"defaultAction": "SCMP_ACT_ALLOW", "syscalls": []}}"#,
    ] {
        assert!(parse_compile(bad).is_err(), "accepted bad spec: {bad}");
    }
}

#[test]
fn optional_landlock_controls_distinguish_absent_and_empty() {
    let spec = parse_compile(r#"{"landlock":{"bindUdp":[0],"connectSendUdp":[53],"resolveUnix":[],"grants":[{"path":"/dev/ptmx","access":"rw","ioctl":true}]}}"#).unwrap();
    let ll = spec.landlock.unwrap();
    assert!(ll.grants[0].ioctl);
    assert_eq!(ll.resolve_unix, Some(vec![]));
    assert_eq!(ll.bind_udp, Some(vec![0]));
    assert_eq!(ll.connect_send_udp, Some(vec![53]));
    assert!(!ll.allow_abi4);
    assert!(parse_compile(r#"{"landlock":{"resolveUnix":["relative"]}}"#).is_err());
    assert!(parse_compile(r#"{"landlock":{"connectSendUdp":[0]}}"#).is_err());
    assert!(serde_json::from_str::<RawSpec>(r#"{"landlock":{"bindUdp":null}}"#).is_err());
}

#[test]
fn landlock_permission_lists_use_linux_masks() {
    let p = parse_compile(
        r#"{"landlock":{"allowedCapabilities":["net_raw"],"allowedNamespaces":["net","mount"]}}"#,
    )
    .unwrap()
    .landlock
    .unwrap();
    assert_eq!(p.allowed_capabilities, Some(1 << 13));
    assert_eq!(p.allowed_namespaces, Some(0x4002_0000));
    let p = parse_compile(r#"{"landlock":{"allowedCapabilities":[]}}"#)
        .unwrap()
        .landlock
        .unwrap();
    assert_eq!(p.allowed_capabilities, Some(0));
    assert_eq!(p.allowed_namespaces, None);
    assert!(parse_compile(r#"{"landlock":{"allowedNamespaces":["typo"]}}"#).is_err());
}

#[test]
fn namespaces_and_cgroup_spec_validation() {
    let compiled = parse_compile(
        r#"{
            "namespaces": {"mountProc": true, "netNone": true},
            "cgroup": {
                "name": "example",
                "root": "/sys/fs/cgroup",
                "memoryMax": 16777216,
                "pidsMax": 4,
                "cpuQuotaPercent": 25
            }
        }"#,
    )
    .unwrap();
    assert_eq!(
        compiled.namespaces,
        Some(namespaces::Config {
            mount_proc: true,
            private_tmp: false,
            network: namespaces::Network::None,
        })
    );
    let loopback = parse_compile(r#"{"namespaces": {"netLoopback": true}}"#).unwrap();
    assert_eq!(
        loopback.namespaces,
        Some(namespaces::Config {
            mount_proc: false,
            private_tmp: false,
            network: namespaces::Network::Loopback,
        })
    );
    let net_path = parse_compile(r#"{"namespaces": {"netPath": "/run/netns/wg0"}}"#).unwrap();
    assert_eq!(
        net_path.namespaces,
        Some(namespaces::Config {
            mount_proc: false,
            private_tmp: false,
            network: namespaces::Network::Path(PathBuf::from("/run/netns/wg0")),
        })
    );
    for bad in [
        r#"{"namespaces": {"netNone": true, "netLoopback": true}}"#,
        r#"{"namespaces": {"netNone": true, "netPath": "/run/netns/wg0"}}"#,
        r#"{"namespaces": {"netLoopback": true, "netPath": "/run/netns/wg0"}}"#,
        r#"{"namespaces": {"netPath": "relative/netns"}}"#,
    ] {
        assert!(
            parse_compile(bad).is_err(),
            "accepted bad namespaces: {bad}"
        );
    }
    let cg = compiled.cgroup.unwrap();
    assert_eq!(cg.name, "example");
    assert_eq!(cg.root, PathBuf::from("/sys/fs/cgroup"));
    assert_eq!(cg.limits.memory_max.map(NonZeroU64::get), Some(16_777_216));
    assert_eq!(cg.limits.pids_max.map(NonZeroU32::get), Some(4));
    assert_eq!(cg.limits.cpu_quota_percent.map(NonZeroU32::get), Some(25));

    for bad in [
        r#"{"cgroup": {"name": "../escape"}}"#,
        r#"{"cgroup": {"name": "Bad"}}"#,
        r#"{"cgroup": {"name": "ok", "root": "relative"}}"#,
    ] {
        assert!(
            parse_compile(bad).is_err(),
            "accepted bad cgroup spec: {bad}"
        );
    }
    for zero in [
        r#"{"cgroup": {"name": "ok", "memoryMax": 0}}"#,
        r#"{"cgroup": {"name": "ok", "pidsMax": 0}}"#,
        r#"{"cgroup": {"name": "ok", "cpuQuotaPercent": 0}}"#,
    ] {
        assert!(
            serde_json::from_str::<RawSpec>(zero).is_err(),
            "accepted zero cgroup limit: {zero}"
        );
    }
}

#[test]
fn keep_fds_validates_bounds_and_duplicates() {
    let ok: RawSpec = serde_json::from_str(
        r#"{"landlock": {"grants": [{"path": "/usr", "access": "rx"}]}, "keepFds": [5, 3]}"#,
    )
    .unwrap();
    let compiled = compile(ok, Path::new("/spec.json"), seccomp::NATIVE).unwrap();
    assert_eq!(compiled.keep_fds, vec![3, 5]);

    for bad in [
        r#"{"landlock": {"grants": [{"path": "/usr", "access": "rx"}]}, "keepFds": [0]}"#,
        r#"{"landlock": {"grants": [{"path": "/usr", "access": "rx"}]}, "keepFds": [2]}"#,
        r#"{"landlock": {"grants": [{"path": "/usr", "access": "rx"}]}, "keepFds": [3, 3]}"#,
        r#"{"landlock": {"grants": [{"path": "/usr", "access": "rx"}]}, "keepFds": [2147483648]}"#,
    ] {
        let raw: RawSpec = serde_json::from_str(bad).unwrap();
        assert!(
            compile(raw, Path::new("/spec.json"), seccomp::NATIVE).is_err(),
            "accepted bad keepFds: {bad}"
        );
    }
}

#[test]
fn keep_fds_round_trip_as_a_set_and_reject_any_invalid_insertion() {
    for size in [0, 1, 3, 16, 64, 257] {
        let mut expected: Vec<i32> = (3..3 + size).collect();
        expected.push(i32::MAX);
        let mut raw: Vec<_> = expected.iter().rev().map(|fd| fd.cast_unsigned()).collect();
        for position in [0, raw.len() / 2, raw.len()] {
            raw.rotate_left(position);
            assert_eq!(validate_keep_fds(&raw).unwrap(), expected);
            for bad in [0, 1, 2, 1 << 31, u32::MAX, raw[0]] {
                raw.insert(position, bad);
                assert!(
                    validate_keep_fds(&raw).is_err(),
                    "accepted {bad} at {position}"
                );
                raw.remove(position);
            }
        }
    }
}

#[test]
fn optional_landlock_controls_preserve_omitted_empty_and_reject_null() {
    for key in [
        "allowedCapabilities",
        "allowedNamespaces",
        "resolveUnix",
        "bindUdp",
        "connectSendUdp",
    ] {
        for value in [None, Some("[]"), Some("null")] {
            let field = value.map_or_else(String::new, |v| format!(r#""{key}":{v}"#));
            let json = format!(r#"{{"landlock":{{{field}}}}}"#);
            if value == Some("null") {
                assert!(serde_json::from_str::<RawSpec>(&json).is_err(), "{json}");
                continue;
            }
            let layer = parse_compile(&json).unwrap().landlock.unwrap();
            let policy = layer.as_policy();
            let present = |name| value.is_some() && name == key;
            assert_eq!(
                policy.allowed_capabilities,
                present("allowedCapabilities").then_some(0)
            );
            assert_eq!(
                policy.allowed_namespaces,
                present("allowedNamespaces").then_some(0)
            );
            assert_eq!(
                policy.resolve_unix,
                present("resolveUnix").then_some([].as_slice())
            );
            assert_eq!(policy.bind_udp, present("bindUdp").then_some([].as_slice()));
            assert_eq!(
                policy.connect_send_udp,
                present("connectSendUdp").then_some([].as_slice())
            );
        }
    }
}

#[test]
fn shipped_example_specs_compile_for_all_arches() {
    for (name, text) in [(
        "node-exporter.json",
        include_str!("../../examples/node-exporter.json"),
    )] {
        let raw: RawSpec = serde_json::from_str(text).unwrap();
        for arch in Arch::ALL {
            let compiled = compile(
                raw.clone(),
                &Path::new("/examples").join(name),
                seccomp::Abi::of(arch),
            )
            .unwrap_or_else(|e| panic!("{name} {arch:?}: {e}"));
            assert!(compiled.creds.is_some(), "{name}");
            assert!(compiled.landlock.is_some(), "{name}");
            assert!(compiled.seccomp.is_some(), "{name}");
        }
    }
}

#[test]
fn cwd_umask_and_rlimits_validate_and_reject_invalid_values() {
    let ok = parse_compile(
        r#"{
            "creds": {},
            "cwd": "/var/empty",
            "umask": 23,
            "rlimits": {
                "nofile": 256,
                "nproc": {"soft": 8, "hard": 16},
                "fsize": 1048576,
                "memlock": 0,
                "cpu": {"soft": 10, "hard": 10},
                "as": 67108864
            }
        }"#,
    )
    .unwrap();
    assert_eq!(ok.cwd.as_deref(), Some(Path::new("/var/empty")));
    assert_eq!(ok.umask, Some(0o027));
    assert_eq!(
        ok.rlimits.nofile,
        Some(RlimitPair {
            soft: 256,
            hard: 256
        })
    );
    assert_eq!(ok.rlimits.nproc, Some(RlimitPair { soft: 8, hard: 16 }));
    assert_eq!(
        ok.rlimits.fsize,
        Some(RlimitPair {
            soft: 1_048_576,
            hard: 1_048_576,
        })
    );
    assert_eq!(ok.rlimits.memlock, Some(RlimitPair { soft: 0, hard: 0 }));
    assert_eq!(ok.rlimits.cpu, Some(RlimitPair { soft: 10, hard: 10 }));
    assert_eq!(
        ok.rlimits.address_space,
        Some(RlimitPair {
            soft: 67_108_864,
            hard: 67_108_864,
        })
    );

    for bad in [
        r#"{"creds": {}, "cwd": "relative/dir"}"#,
        r#"{"creds": {}, "cwd": "/bad\u0000path"}"#,
        r#"{"creds": {}, "umask": 512}"#,
        r#"{"creds": {}, "rlimits": {"nofile": {"soft": 32, "hard": 16}}}"#,
    ] {
        assert!(parse_compile(bad).is_err(), "accepted bad spec: {bad}");
    }
    // Unknown rlimit fields (e.g. core) are rejected by serde.
    assert!(
        serde_json::from_str::<RawSpec>(r#"{"creds": {}, "rlimits": {"core": 1024}}"#).is_err()
    );
    assert!(
        serde_json::from_str::<RawSpec>(
            r#"{"creds": {}, "rlimits": {"nofile": {"soft": 1, "hard": 2, "extra": 3}}}"#
        )
        .is_err()
    );
}

#[test]
fn sockets_compile_and_join_the_preserved_descriptors() {
    let spec = parse_compile(
        r#"{
            "creds": {},
            "keepFds": [9],
            "sockets": [
                {"name": "lan10", "protocol": "udp", "address": "0.0.0.0:67",
                 "device": "lan10", "broadcast": true, "reuseAddr": true},
                {"name": "dns", "protocol": "tcp", "address": "[::]:53"}
            ]
        }"#,
    )
    .unwrap();
    let [lan, dns] = spec.sockets.as_slice() else {
        panic!("expected two sockets: {:?}", spec.sockets);
    };
    assert_eq!(lan.name, "lan10");
    assert_eq!(lan.protocol, sockets::Protocol::Udp);
    assert_eq!(lan.address, "0.0.0.0:67".parse().unwrap());
    assert_eq!(lan.device.as_deref(), Some("lan10"));
    assert!(lan.broadcast && lan.reuse_addr);
    assert_eq!(dns.protocol, sockets::Protocol::Tcp);
    assert_eq!(dns.device, None);
    assert!(!dns.broadcast && !dns.reuse_addr);
    assert_eq!(spec.preserved_fds(), [3, 4, 9]);
    assert_eq!(
        parse_compile(r#"{"creds": {}, "keepFds": [9]}"#)
            .unwrap()
            .preserved_fds(),
        [9]
    );
}

#[test]
fn malformed_sockets_are_refused() {
    for bad in [
        r#"{"creds": {}, "sockets": [{"name": "a", "protocol": "udp", "address": "0.0.0.0:67", "backlog": 5}]}"#,
        r#"{"creds": {}, "sockets": [{"name": "a", "protocol": "sctp", "address": "0.0.0.0:67"}]}"#,
        r#"{"creds": {}, "sockets": [{"name": "a", "protocol": "udp", "address": "localhost:67"}]}"#,
        r#"{"creds": {}, "sockets": [{"protocol": "udp", "address": "0.0.0.0:67"}]}"#,
    ] {
        assert!(
            serde_json::from_str::<RawSpec>(bad).is_err(),
            "parsed {bad}"
        );
    }
    for (bad, reason) in [
        (
            r#"{"creds": {}, "keepFds": [3], "sockets": [{"name": "a", "protocol": "udp", "address": "0.0.0.0:67"}]}"#,
            "keepFds entry 3 collides",
        ),
        (
            r#"{"creds": {}, "env": {"LISTEN_PID": "1"}, "sockets": [{"name": "a", "protocol": "udp", "address": "0.0.0.0:67"}]}"#,
            "env cannot set LISTEN_PID",
        ),
    ] {
        let err = parse_compile(bad).unwrap_err().to_string();
        assert!(err.contains(reason), "{bad}: {err}");
    }
}

#[test]
fn cpu_memory_and_oom_settings_compile() {
    let compiled = parse_compile(
        r#"{
            "cgroup": {
                "name": "example",
                "memoryMax": 16777216,
                "memoryHigh": 12582912,
                "oomGroup": true,
                "cpuWeight": 50,
                "cpus": "2-3,1"
            },
            "oomScoreAdj": -500,
            "rlimits": {"stack": 1048576, "rtprio": 0, "msgqueue": {"soft": 0, "hard": 8192}}
        }"#,
    )
    .unwrap();
    let limits = compiled.cgroup.unwrap().limits;
    assert_eq!(limits.memory_high.map(NonZeroU64::get), Some(12_582_912));
    assert!(limits.oom_group);
    assert_eq!(limits.cpu_weight.map(NonZeroU16::get), Some(50));
    assert_eq!(limits.cpus.unwrap().to_string(), "1-3");
    assert_eq!(compiled.oom_score_adj, Some(-500));
    let pair = |soft, hard| Some(RlimitPair { soft, hard });
    assert_eq!(compiled.rlimits.stack, pair(1_048_576, 1_048_576));
    assert_eq!(compiled.rlimits.rtprio, pair(0, 0));
    assert_eq!(compiled.rlimits.msgqueue, pair(0, 8192));
    assert_eq!(
        parse_compile(r#"{"cgroup": {"name": "a"}}"#)
            .unwrap()
            .oom_score_adj,
        None
    );
}

#[test]
fn out_of_range_cpu_memory_and_oom_settings_are_refused() {
    for json in [
        r#"{"cgroup": {"name": "a", "cpus": ""}}"#,
        r#"{"cgroup": {"name": "a", "cpus": "1-0"}}"#,
        r#"{"cgroup": {"name": "a", "cpus": 0}}"#,
        r#"{"cgroup": {"name": "a", "cpuWeight": 0}}"#,
        r#"{"cgroup": {"name": "a", "memoryHigh": 0}}"#,
        r#"{"cgroup": {"name": "a"}, "oomScoreAdj": 32768}"#,
        r#"{"cgroup": {"name": "a"}, "rlimits": {"rtprio": {"soft": 2, "hard": 1}}}"#,
    ] {
        let refused = serde_json::from_str::<RawSpec>(json)
            .map_err(|e| e.to_string())
            .and_then(|raw| compile(raw, Path::new("/s.json"), NATIVE).map_err(|e| e.to_string()));
        assert!(refused.is_err(), "accepted {json}");
    }
    for (json, reason) in [
        (
            r#"{"cgroup": {"name": "a", "cpuWeight": 10001}}"#,
            "cpuWeight 10001",
        ),
        (
            r#"{"cgroup": {"name": "a", "memoryMax": 4096, "memoryHigh": 4097}}"#,
            "memoryHigh (4097) exceeds memoryMax (4096)",
        ),
        (
            r#"{"cgroup": {"name": "a"}, "oomScoreAdj": 1001}"#,
            "oomScoreAdj 1001",
        ),
        (
            r#"{"cgroup": {"name": "a"}, "oomScoreAdj": -1001}"#,
            "oomScoreAdj -1001",
        ),
    ] {
        let err = parse_compile(json).unwrap_err().to_string();
        assert!(err.contains(reason), "{json}: {err}");
    }
    for edge in [-1000, 1000] {
        let json = format!(r#"{{"cgroup": {{"name": "a"}}, "oomScoreAdj": {edge}}}"#);
        assert_eq!(parse_compile(&json).unwrap().oom_score_adj, Some(edge));
    }
}

#[test]
fn env_files_are_absolute_paths_and_comments_are_ignored() {
    use crate::envfile::EnvFile;
    let compiled = parse_compile(
        r#"{
            "namespaces": {},
            "envFiles": ["/etc/default/foo", "-/etc/default/foo.local"],
            "comment": ["converted from foo.service"]
        }"#,
    )
    .unwrap();
    assert_eq!(
        compiled.env_files,
        [
            EnvFile {
                path: PathBuf::from("/etc/default/foo"),
                optional: false
            },
            EnvFile {
                path: PathBuf::from("/etc/default/foo.local"),
                optional: true
            },
        ]
    );
    for bad in [
        r#"{"namespaces": {}, "envFiles": ["etc/default/foo"]}"#,
        r#"{"namespaces": {}, "envFiles": ["-"]}"#,
        r#"{"namespaces": {}, "comment": "not a list"}"#,
    ] {
        assert!(refused(bad), "{bad}");
    }
}

#[test]
fn namespaces_can_have_a_private_tmp() {
    let compiled = parse_compile(r#"{"namespaces": {"privateTmp": true}}"#).unwrap();
    assert!(compiled.namespaces.unwrap().private_tmp);
}

#[test]
fn sockets_may_be_unix_sockets() {
    let compiled = parse_compile(
        r#"{
            "namespaces": {},
            "sockets": [
                {"name": "fpm", "protocol": "unix", "address": "/run/php/fpm.sock",
                 "owner": 33, "group": 33, "mode": 432},
                {"name": "dns", "protocol": "tcp", "address": "[::]:53", "v6Only": true}
            ]
        }"#,
    )
    .unwrap();
    assert_eq!(
        compiled.sockets[0].address,
        crate::sockets::Address::Unix(PathBuf::from("/run/php/fpm.sock"))
    );
    assert_eq!(compiled.sockets[0].mode, Some(0o660));
    assert!(compiled.sockets[1].v6_only);
    for bad in [
        r#"{"namespaces": {}, "sockets": [{"name": "x", "protocol": "tcp", "address": "/run/x.sock"}]}"#,
        r#"{"namespaces": {}, "sockets": [{"name": "x", "protocol": "unix", "address": "run/x.sock"}]}"#,
        r#"{"namespaces": {}, "sockets": [{"name": "x", "protocol": "udp", "address": "0.0.0.0:53", "mode": 420}]}"#,
    ] {
        assert!(refused(bad), "{bad}");
    }
}

/// Whether billet refuses `json`, when parsing it or compiling it.
fn refused(json: &str) -> bool {
    !serde_json::from_str::<RawSpec>(json)
        .is_ok_and(|raw| compile(raw, Path::new("/test-spec.json"), NATIVE).is_ok())
}

#[test]
fn allow_root_marks_every_root_daemon() {
    let refused = |json: &str, why: &str| {
        let err = parse_compile(json).unwrap_err().to_string();
        assert!(err.contains(why), "{json}: {err}");
    };
    refused(
        r#"{"creds":{"uid":0,"gid":0}}"#,
        "creds.uid 0 runs the daemon as root",
    );
    refused(
        r#"{"allowRoot":true,"creds":{"uid":1001,"gid":1001}}"#,
        "allowRoot conflicts with creds.uid 1001",
    );
    for accepted in [
        r#"{"allowRoot":true,"creds":{"uid":0,"gid":0}}"#,
        r#"{"allowRoot":true,"creds":{"caps":["net_bind_service"]}}"#,
        r#"{"allowRoot":true,"landlock":{"grants":[]}}"#,
        r#"{"creds":{"uid":1001,"gid":1001}}"#,
    ] {
        parse_compile(accepted).unwrap_or_else(|e| panic!("{accepted}: {e}"));
    }
}
