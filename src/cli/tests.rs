// SPDX-License-Identifier: Apache-2.0

use clap::error::ErrorKind;

use super::*;

fn parse(args: &[&str]) -> Result<Action, clap::Error> {
    ConfineArgs::try_parse_from(std::iter::once("billet").chain(args.iter().copied()))
        .map(ConfineArgs::into_action)
}

#[test]
fn the_command_line_definitions_are_valid() {
    use clap::CommandFactory;
    ConfineArgs::command().debug_assert();
    NsArgs::command().debug_assert();
}

#[test]
fn parses_a_full_command_line() {
    let action = parse(&[
        "--spec",
        "/etc/confine/sshd.json",
        "--",
        "/bin/daemon",
        "--spec",
    ])
    .unwrap();
    let Action::Run {
        spec,
        command,
        no_namespaces,
        debug,
    } = action
    else {
        panic!("expected Run, got {action:?}");
    };
    assert!(!no_namespaces);
    assert!(!debug);
    assert_eq!(spec, PathBuf::from("/etc/confine/sshd.json"));
    // Flags after `--` belong to the daemon.
    assert_eq!(command.program, "/bin/daemon");
    assert_eq!(command.args, ["--spec"]);
}

#[test]
fn parses_check_spec() {
    assert_eq!(
        parse(&["--check-spec", "s.json", "--arch", "x86_64"]).unwrap(),
        Action::CheckSpec {
            spec: PathBuf::from("s.json"),
            arch: Some(Arch::X86_64)
        }
    );
}

#[test]
fn rejects_bad_command_lines() {
    for args in [
        &[][..],
        &["--", "/bin/d"],
        &["--spec", "/s.json"],
        &["--spec", "/s.json", "--"],
        &["--spec", "relative.json", "--", "x"],
        &["--check-spec", "s.json", "--", "x"],
        &["--check-spec", "s.json", "--arch", "riscv64"],
        &["--check-spec", "s.json", "--spec", "/s.json"],
        &["--arch", "x86_64", "--spec", "/s.json", "--", "x"],
        &["--arch", "aarch64"],
        &["--bogus", "--spec", "/s.json", "--", "x"],
    ] {
        let err = parse(args).expect_err(&format!("accepted {args:?}"));
        assert_ne!(err.kind(), ErrorKind::DisplayHelp, "{args:?}");
        assert_eq!(err.exit_code(), 2, "{args:?}");
    }
}

#[test]
fn parses_billet_ns_subcommand_with_cgroup_limits() {
    let Action::Ns(args) = parse(&[
        "ns",
        "--cgroup",
        "hostapd",
        "--cgroup-root",
        "/sys/fs/cgroup",
        "--memory-max",
        "67108864",
        "--pids-max",
        "32",
        "--cpu-quota-percent",
        "100",
        "--",
        "/bin/hostapd",
    ])
    .unwrap() else {
        panic!("expected Ns action");
    };
    let cfg = args.cgroup_config().unwrap();
    assert_eq!(cfg.name, "hostapd");
    assert_eq!(cfg.root, PathBuf::from("/sys/fs/cgroup"));
    assert_eq!(cfg.limits.memory_max.map(NonZeroU64::get), Some(67_108_864));
    assert_eq!(cfg.limits.pids_max.map(NonZeroU32::get), Some(32));
    assert_eq!(cfg.limits.cpu_quota_percent.map(NonZeroU32::get), Some(100));

    // Without --cgroup, cgroup_config() is None.
    let Action::Ns(plain) = parse(&["ns", "--", "/bin/d"]).unwrap() else {
        panic!("expected Ns action");
    };
    assert!(plain.cgroup_config().is_none());
    assert!(!plain.mount_proc);

    let Action::Ns(with_proc) = parse(&["ns", "--mount-proc", "--", "/bin/d"]).unwrap() else {
        panic!("expected Ns action");
    };
    assert!(with_proc.mount_proc);
    assert!(!with_proc.private_tmp);

    let Action::Ns(with_tmp) = parse(&["ns", "--private-tmp", "--", "/bin/d"]).unwrap() else {
        panic!("expected Ns action");
    };
    assert!(with_tmp.private_tmp);

    for bad in [
        &["ns", "--memory-max", "1024", "--", "/bin/d"][..],
        &["ns", "--pids-max", "8", "--", "/bin/d"],
        &["ns", "--cpu-quota-percent", "50", "--", "/bin/d"],
        &["ns", "--cgroup", "../bad", "--", "/bin/d"],
        &[
            "ns",
            "--cgroup",
            "hostapd",
            "--memory-max",
            "0",
            "--",
            "/bin/d",
        ],
        &[
            "ns",
            "--cgroup",
            "hostapd",
            "--pids-max",
            "0",
            "--",
            "/bin/d",
        ],
        &[
            "ns",
            "--cgroup",
            "hostapd",
            "--cpu-quota-percent",
            "0",
            "--",
            "/bin/d",
        ],
        &[
            "ns",
            "--cgroup",
            "hostapd",
            "--cgroup-root",
            "rel",
            "--",
            "/bin/d",
        ],
    ] {
        assert!(parse(bad).is_err(), "accepted {bad:?}");
    }
}

#[test]
fn parses_billet_ns_network_and_keep_fd_options() {
    let Action::Ns(with_fds) =
        parse(&["ns", "--keep-fd", "5", "--keep-fd", "3", "--", "/bin/d"]).unwrap()
    else {
        panic!("expected Ns action");
    };
    assert_eq!(with_fds.keep_fds, vec![5, 3]);
    assert!(!with_fds.allow_root);

    let Action::Ns(as_root) = parse(&["ns", "--allow-root", "--", "/bin/d"]).unwrap() else {
        panic!("expected Ns action");
    };
    assert!(as_root.allow_root);

    let Action::Ns(with_lo) = parse(&["ns", "--net-loopback", "--", "/bin/d"]).unwrap() else {
        panic!("expected Ns action");
    };
    assert_eq!(with_lo.network(), crate::namespaces::Network::Loopback);

    let Action::Ns(with_path) =
        parse(&["ns", "--net-path", "/run/netns/wg0", "--", "/bin/d"]).unwrap()
    else {
        panic!("expected Ns action");
    };
    assert_eq!(
        with_path.network(),
        crate::namespaces::Network::Path(PathBuf::from("/run/netns/wg0"))
    );

    for bad in [
        &["ns", "--net-none", "--net-loopback", "--", "/bin/d"][..],
        &[
            "ns",
            "--net-none",
            "--net-path",
            "/run/netns/wg0",
            "--",
            "/bin/d",
        ],
        &[
            "ns",
            "--net-loopback",
            "--net-path",
            "/run/netns/wg0",
            "--",
            "/bin/d",
        ],
        &["ns", "--net-path", "relative/netns", "--", "/bin/d"],
        &["ns", "--keep-fd", "0", "--", "/bin/d"],
        &["ns", "--keep-fd", "2", "--", "/bin/d"],
        &["ns", "--keep-fd", "2147483648", "--", "/bin/d"],
        &["ns", "--keep-fd", "-1", "--", "/bin/d"],
    ] {
        assert!(parse(bad).is_err(), "accepted {bad:?}");
    }
}
