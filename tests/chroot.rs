// SPDX-License-Identifier: Apache-2.0

//! Chroot mount permission-group and credential checks (`billet --spec`).
//!
//! Entering a chroot or switching UID/GID needs root; as an unprivileged user
//! these tests check the validations that reject bad specs/directories first.
//!
//! The success tests copy this test binary into an empty rootfs and run it
//! there as a probe, requiring a statically linked (`musl`) test binary.

mod common;

use common::output::show;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use assert_cmd::assert::OutputAssertExt;
use assert_cmd::cargo::{cargo_bin, cargo_bin_cmd};
use predicates::boolean::PredicateBooleanExt;
use predicates::str::{contains, is_empty};
use serde_json::{Value, json};
use tempfile::{NamedTempFile, TempDir};

/// Arguments that run this binary's `probe` test.
const PROBE_ARGS: [&str; 4] = ["probe", "--exact", "--ignored", "--nocapture"];

fn is_root() -> bool {
    use rustix::thread::CapabilitySet;
    common::has_caps(
        CapabilitySet::SYS_ADMIN
            | CapabilitySet::SYS_CHROOT
            | CapabilitySet::SETPCAP
            | CapabilitySet::SETUID
            | CapabilitySet::SETGID,
    )
}

/// A new directory with a random name in the temporary directory, removed
/// when dropped.
fn rootfs_dir(name: &str, mode: u32) -> TempDir {
    rootfs_dir_in(&std::env::temp_dir(), name, mode)
}

/// A new directory with a random name in `parent`, set to `mode` after it is
/// created so that the umask does not narrow it.
fn rootfs_dir_in(parent: &Path, name: &str, mode: u32) -> TempDir {
    let dir = tempfile::Builder::new()
        .prefix(&format!("billet-fs-{name}-"))
        .tempdir_in(parent)
        .unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode)).unwrap();
    dir
}

/// billet run as root refuses a spec that leaves the daemon's UID or GID
/// unset. As root, a test that sets neither keeps root with `allowRoot`.
fn with_identity(spec: &Value) -> Value {
    use rustix::process::{geteuid, getuid};
    let mut spec = spec.clone();
    let chosen = ["uid", "gid"]
        .iter()
        .all(|id| spec["creds"].get(id).is_some());
    if (getuid().is_root() || geteuid().is_root()) && !chosen {
        spec["allowRoot"] = json!(true);
    }
    spec
}

fn write_spec(spec: &Value) -> NamedTempFile {
    let mut file = tempfile::Builder::new()
        .prefix("billet-spec-")
        .suffix(".json")
        .tempfile()
        .unwrap();
    serde_json::to_writer(&mut file, &with_identity(spec)).unwrap();
    file
}

/// `billet --spec SPEC --`, to which the test adds the command.
fn billet(spec: &NamedTempFile) -> assert_cmd::Command {
    let mut command = cargo_bin_cmd!("billet");
    command.arg("--spec").arg(spec.path()).arg("--");
    command
}

/// Probe body: list `/` and report `/proc` visibility and `/proc/self/status` fields.
#[test]
#[ignore = "probe body; run under billet by the other tests"]
fn probe() {
    if std::env::var_os("BILLET_SEE_PROBE").is_some()
        || std::env::var_os("BILLET_FLAGS_PROBE").is_some()
    {
        report_paths();
        std::process::exit(0);
    }
    if std::env::var_os("BILLET_CHROOT_PROBE").is_some() {
        if let Some(source) = std::env::var_os("BILLET_BIND_PROBE") {
            check_bind_permissions(PathBuf::from(source).as_path());
        }
        let mut names: Vec<_> = std::fs::read_dir("/")
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        println!("ROOT={}", names.join(","));
        println!("CWD={}", std::env::current_dir().unwrap().display());
        println!("PROC={}", std::path::Path::new("/proc").exists());
        std::process::exit(0);
    }
    if std::env::var_os("BILLET_SUID_PROBE").is_some() {
        println!("EUID={}", rustix::process::geteuid().as_raw());
        std::process::exit(0);
    }
    if std::env::var_os("BILLET_CREDS_PROBE").is_some() {
        if let Some(secret) = std::env::var_os("BILLET_CREDS_SECRET") {
            check_dropped_privileges(PathBuf::from(secret).as_path());
        }
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        for key in [
            "Uid:",
            "Gid:",
            "Groups:",
            "NoNewPrivs:",
            "CapEff:",
            "CapPrm:",
            "CapInh:",
            "CapAmb:",
            "CapBnd:",
        ] {
            if let Some(line) = status.lines().find(|l| l.starts_with(key)) {
                println!("{line}");
            }
        }
        std::process::exit(0);
    }
}

/// Print, for the paths in `BILLET_SEE_PROBE`, what each looks like inside the
/// jail, and for those in `BILLET_FLAGS_PROBE`, its mount's access flags.
fn report_paths() {
    let paths = |var| {
        std::env::var_os(var).map_or_else(Vec::new, |list| std::env::split_paths(&list).collect())
    };
    for path in paths("BILLET_SEE_PROBE") {
        let state = match std::fs::read_dir(&path) {
            Ok(entries) => {
                let mut names: Vec<_> = entries
                    .map(|e| e.unwrap().file_name().into_string().unwrap())
                    .collect();
                names.sort();
                format!("dir:{}", names.join(","))
            }
            Err(_) if path.exists() => "file".to_owned(),
            Err(_) => "missing".to_owned(),
        };
        println!("SEE {}={state}", path.display());
    }
    for path in paths("BILLET_FLAGS_PROBE") {
        use rustix::fs::StatVfsMountFlags as F;
        let flags = rustix::fs::statvfs(&path).unwrap().f_flag;
        let names: Vec<_> = [
            (F::RDONLY, "ro"),
            (F::NOSUID, "nosuid"),
            (F::NODEV, "nodev"),
            (F::NOEXEC, "noexec"),
        ]
        .into_iter()
        .filter(|(flag, _)| flags.contains(*flag))
        .map(|(_, name)| name)
        .collect();
        println!("FLAGS {}={}", path.display(), names.join(","));
    }
}

/// Whether the tests that enter a chroot cannot run here (reported as skipped).
fn jail_unavailable() -> bool {
    if !is_root() {
        common::skipped(format_args!("needs root"));
        return true;
    }
    if !cfg!(target_env = "musl") {
        // The probe is this test binary, copied into an empty rootfs: it must be
        // statically linked, which Rust's musl targets are and gnu targets are not.
        common::skipped(format_args!("needs a statically linked (musl) test binary"));
        return true;
    }
    false
}

/// A directory holding a copy of this test binary as `probe` and a manifest,
/// `rx.list`, that grants it `rx`, for [`run_in_tmpfs_jail`].
fn jail_probe() -> TempDir {
    let dir = rootfs_dir("probe", 0o755);
    let probe = dir.path().join("probe");
    std::fs::copy(std::env::current_exe().unwrap(), &probe).unwrap();
    std::fs::write(dir.path().join("rx.list"), format!("{}\n", probe.display())).unwrap();
    dir
}

/// Run the probe from `probe_dir` in a fresh `tmpfs` rootfs at `root` with
/// `mounts` granted, in a private mount namespace.
fn run_in_tmpfs_jail(
    probe_dir: &TempDir,
    root: &Path,
    mounts: &Value,
    env: &[(&str, &[&Path])],
) -> Output {
    let spec = write_spec(&json!({
        "namespaces": {},
        "chroot": {
            "root": root,
            "manifests": [{ "path": probe_dir.path().join("rx.list"), "access": "rx" }],
            "mounts": mounts
        }
    }));
    let mut command = billet(&spec);
    command.arg(probe_dir.path().join("probe")).args(PROBE_ARGS);
    for (key, paths) in env {
        command.env(key, std::env::join_paths(paths.iter()).unwrap());
    }
    command.output().unwrap()
}

#[test]
fn only_the_configured_rootfs_is_visible() {
    if !is_root() {
        common::skipped(format_args!("needs root"));
        return;
    }
    if !cfg!(target_env = "musl") {
        // The probe is this test binary, copied into an empty rootfs: it must be
        // statically linked, which Rust's musl targets are and gnu targets are not.
        common::skipped(format_args!("needs a statically linked (musl) test binary"));
        return;
    }
    let dir = rootfs_dir("ok", 0o755);
    let exe = std::env::current_exe().unwrap();
    std::fs::copy(&exe, dir.path().join("probe")).unwrap();
    std::fs::create_dir(dir.path().join("granted")).unwrap();

    let spec = write_spec(&json!({ "chroot": { "root": dir.path() } }));
    billet(&spec)
        .arg("/probe")
        .args(PROBE_ARGS)
        .env("BILLET_CHROOT_PROBE", "1")
        .current_dir("/tmp")
        .assert()
        .success()
        .stdout(
            contains("ROOT=granted,probe\n")
                .and(contains("CWD=/\n"))
                .and(contains("PROC=false\n")),
        );
}

#[test]
fn a_writable_rootfs_is_refused() {
    let dir = rootfs_dir("writable", 0o777);
    let spec = write_spec(&json!({ "chroot": { "root": dir.path() } }));
    billet(&spec)
        .arg("/x")
        .assert()
        .code(1)
        .stderr(contains("must be owned by root"));
}

#[test]
fn an_inherited_directory_fd_is_refused() {
    if !is_root() {
        common::skipped(format_args!("needs root (ownership check runs first)"));
        return;
    }
    let dir = rootfs_dir("fd", 0o755);
    let spec = write_spec(&json!({ "chroot": { "root": dir.path() } }));
    // Pass a directory outside the rootfs as an inherited descriptor.
    Command::new(cargo_bin!("billet"))
        .arg("--spec")
        .arg(spec.path())
        .args(["--", "/x"])
        .stdin(std::fs::File::open("/").unwrap())
        .assert()
        .code(1)
        .stderr(contains("inherited fd 0 is a directory"));
}

#[test]
fn a_missing_command_inside_the_rootfs_exits_127() {
    if !is_root() {
        common::skipped(format_args!("needs root"));
        return;
    }
    let dir = rootfs_dir("missing", 0o755);
    let spec = write_spec(&json!({ "chroot": { "root": dir.path() } }));
    billet(&spec).arg("/nonexistent").assert().code(127);
}

#[test]
fn a_root_slash_rootfs_is_refused() {
    let spec = write_spec(&json!({ "chroot": { "root": "/" } }));
    billet(&spec).arg("/x").assert().code(1);
}

#[test]
fn conflicting_mount_grants_fail_before_chroot() {
    let spec = write_spec(&json!({
        "chroot": {
            "root": "/tmp/confine-nonexistent-rootfs",
            "mounts": [
                { "path": "/etc", "access": "ro" },
                { "path": "/etc", "access": "rw" }
            ]
        }
    }));
    billet(&spec)
        .arg("/x")
        .assert()
        .code(1)
        .stderr(contains("conflicting access"));
}

/// Without `CAP_DAC_OVERRIDE`, `CAP_SETUID`, or `CAP_SYS_RESOURCE`, the kernel
/// refuses root-only files, regaining UID 0, and raising the core-dump limit.
fn check_dropped_privileges(secret: &std::path::Path) {
    let err = std::fs::read(secret).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::EACCES), "{secret:?}");
    assert_eq!(
        nix::unistd::setuid(nix::unistd::Uid::from_raw(0)),
        Err(nix::errno::Errno::EPERM)
    );
    let core = rustix::process::Rlimit {
        current: Some(1 << 20),
        maximum: Some(1 << 20),
    };
    assert_eq!(
        rustix::process::setrlimit(rustix::process::Resource::Core, core),
        Err(rustix::io::Errno::PERM)
    );
    println!("CREDS_ENFORCED");
}

fn check_bind_permissions(source: &std::path::Path) {
    for target in [PathBuf::from("/new"), source.join("ro/new")] {
        let err = std::fs::write(&target, b"unexpected").unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EROFS), "{target:?}");
    }
    assert_eq!(std::fs::read(source.join("ro/config")).unwrap(), b"config");
    std::fs::write(source.join("rw/state"), b"updated").unwrap();
    for mount in ["ro", "rw"] {
        let exe = source.join(mount).join("program");
        let err = Command::new(&exe).arg("--list").status().unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EACCES), "{exe:?}");
    }
    if std::env::var_os("BILLET_NODEV_PROBE").is_some() {
        // Bind mounts outside /dev are nodev: a device node planted in a granted
        // directory must not open, even for reading.
        for mount in ["ro", "rw"] {
            let node = source.join(mount).join("null");
            let err = std::fs::File::open(&node).unwrap_err();
            assert_eq!(err.raw_os_error(), Some(libc::EACCES), "{node:?}");
        }
    }
}

#[test]
fn tmpfs_perm_group_mounts_rx_from_and_grants() {
    if !is_root() {
        common::skipped(format_args!("needs root"));
        return;
    }
    if !cfg!(target_env = "musl") {
        common::skipped(format_args!("needs a statically linked (musl) test binary"));
        return;
    }
    let rootfs = rootfs_dir("tmpfs-rootfs", 0o755);
    let src_dir = rootfs_dir("tmpfs-src", 0o755);
    let readonly_dir = src_dir.path().join("ro");
    let writable_dir = src_dir.path().join("rw");
    std::fs::create_dir(&readonly_dir).unwrap();
    std::fs::create_dir(&writable_dir).unwrap();

    let exe = std::env::current_exe().unwrap();
    let probe_bin = src_dir.path().join("probe");
    std::fs::copy(&exe, &probe_bin).unwrap();
    std::fs::write(readonly_dir.join("config"), b"config").unwrap();
    let mut nodes_open_on_host = true;
    for mount in [&readonly_dir, &writable_dir] {
        std::fs::copy(&exe, mount.join("program")).unwrap();
        // A user namespace (rootless containers) cannot create device nodes.
        nodes_open_on_host &= rustix::fs::mknodat(
            rustix::fs::CWD,
            mount.join("null"),
            rustix::fs::FileType::CharacterDevice,
            rustix::fs::Mode::from_raw_mode(0o666),
            rustix::fs::makedev(1, 3),
        )
        .is_ok();
    }
    // The in-jail check is only meaningful if the nodes open outside billet; a
    // nodev host temp directory would make it pass for the wrong reason.
    nodes_open_on_host &= std::fs::File::open(writable_dir.join("null")).is_ok();
    if !nodes_open_on_host {
        eprintln!("skipped nodev check: device nodes unavailable in the host temp directory");
    }

    let manifest = src_dir.path().join("rx.list");
    std::fs::write(&manifest, format!("# probe\n{}\n", probe_bin.display())).unwrap();

    let spec = write_spec(&json!({
        "namespaces": {},
        "chroot": {
            "root": rootfs.path(),
            "manifests": [{ "path": manifest, "access": "rx" }],
            "mounts": [
                { "path": readonly_dir, "access": "ro" },
                { "path": writable_dir, "access": "rw" }
            ]
        }
    }));

    // `namespaces: {}` puts billet in a private mount namespace so bind mounts
    // cannot touch the host mount table and are torn down automatically.
    billet(&spec)
        .arg(&probe_bin)
        .args(PROBE_ARGS)
        .env("BILLET_CHROOT_PROBE", "1")
        .env("BILLET_BIND_PROBE", src_dir.path())
        .envs(nodes_open_on_host.then_some(("BILLET_NODEV_PROBE", "1")))
        .assert()
        .success()
        .stdout(contains("CWD=/\n").and(contains("PROC=false\n")));
    assert_eq!(
        std::fs::read(writable_dir.join("state")).unwrap(),
        b"updated"
    );
    assert!(!readonly_dir.join("new").exists());
    assert!(!rootfs.path().join("new").exists());
    // Closing fails if a mount outlived billet's namespace.
    src_dir.close().unwrap();
    rootfs.close().unwrap();
}

#[test]
fn setuid_binaries_in_granted_mounts_do_not_elevate() {
    if !is_root() {
        common::skipped(format_args!("needs root"));
        return;
    }
    if !cfg!(target_env = "musl") {
        common::skipped(format_args!("needs a statically linked (musl) test binary"));
        return;
    }
    // Place the host-side control binary under world-traversable /tmp so UID
    // 65534 can execute it even when $TMPDIR is 0700 (e.g. inside `nix develop`).
    let src_dir = rootfs_dir_in(Path::new("/tmp"), "suid-src", 0o755);
    let bin_dir = src_dir.path().join("bin");
    std::fs::create_dir(&bin_dir).unwrap();
    let probe = bin_dir.join("probe");
    std::fs::copy(std::env::current_exe().unwrap(), &probe).unwrap();
    std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o4755)).unwrap();
    // Without no_new_privs, nosuid is the only thing stopping the setuid bit.
    let creds = json!({ "uid": 65534, "gid": 65534, "noNewPrivs": false });

    // Control: outside billet's mounts the bit must elevate, or the check below
    // would pass for the wrong reason.
    let host = run_suid_probe(&probe, &json!({ "creds": creds }));
    if host == "EUID=0" {
        let rootfs = rootfs_dir("suid-rootfs", 0o755);
        let jailed = run_suid_probe(
            &probe,
            &json!({
                "namespaces": {},
                "chroot": {
                    "root": rootfs.path(),
                    "mounts": [{ "path": bin_dir, "access": "rx" }]
                },
                "creds": creds
            }),
        );
        assert_eq!(jailed, "EUID=65534");
        rootfs.close().unwrap();
    } else {
        eprintln!(
            "skipped nosuid check: setuid does not elevate in the host temp directory ({host})"
        );
    }
    src_dir.close().unwrap();
}

fn run_suid_probe(probe: &Path, spec: &Value) -> String {
    let spec = write_spec(spec);
    let assert = billet(&spec)
        .arg(probe)
        .args(PROBE_ARGS)
        .env("BILLET_SUID_PROBE", "1")
        .assert()
        .success();
    // With one test thread, libtest prints the test's name earlier on the line.
    String::from_utf8_lossy(&assert.get_output().stdout)
        .lines()
        .find_map(|line| line.find("EUID=").map(|start| line[start..].to_owned()))
        .expect("the probe did not print its EUID")
}

#[test]
fn creds_drops_uid_gid_groups_and_preserves_ambient_caps() {
    if !is_root() {
        common::skipped(format_args!("needs root"));
        return;
    }
    check_exec_caps("creds-empty", &[], 0);
    // CAP_NET_ADMIN is bit 12. Verify it survives with no inherited extras.
    check_exec_caps("creds-net-admin", &["net_admin"], 1 << 12);
}

fn check_exec_caps(name: &str, caps: &[&str], expected: u64) {
    let spec = write_spec(&json!({
        "creds": {
            "uid": 65534,
            "gid": 65534,
            "caps": caps,
            "securebits": ["noroot", "noroot_locked"],
            "noNewPrivs": true
        }
    }));
    let secret_dir = rootfs_dir(&format!("{name}-secret"), 0o755);
    let secret = secret_dir.path().join("secret");
    std::fs::write(&secret, b"root only").unwrap();
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
    let exe = std::env::current_exe().unwrap();
    let assert = billet(&spec)
        .arg(&exe)
        .args(PROBE_ARGS)
        .env("BILLET_CREDS_PROBE", "1")
        .env("BILLET_CREDS_SECRET", &secret)
        .assert()
        .success()
        .stdout(
            contains("Uid:\t65534\t65534\t65534\t65534")
                .and(contains("Gid:\t65534\t65534\t65534\t65534"))
                .and(contains("NoNewPrivs:\t1"))
                .and(contains("CREDS_ENFORCED\n")),
        );
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout);
    assert!(
        stdout.lines().any(|line| line.trim() == "Groups:"),
        "{stdout}"
    );
    for key in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
        let field = format!("{key}:\t{expected:016x}");
        assert!(
            stdout.lines().any(|line| line == field),
            "missing {field}: {stdout}"
        );
    }
}

#[test]
fn a_symlink_rootfs_base_is_refused() {
    let target = rootfs_dir("symlink-target", 0o755);
    let links = rootfs_dir("symlink", 0o755);
    let link = links.path().join("root");
    std::os::unix::fs::symlink(target.path(), &link).unwrap();
    let spec = write_spec(&json!({ "chroot": { "root": link } }));
    billet(&spec)
        .arg("/x")
        .assert()
        .code(1)
        .stderr(contains("not a directory"));
}

#[test]
fn chroot_cwd_resolves_inside_rootfs_and_fails_closed_when_inaccessible() {
    if !is_root() || !cfg!(target_env = "musl") {
        common::skipped(format_args!("needs root + static musl test binary"));
        return;
    }
    let dir = rootfs_dir("cwd", 0o755);
    let exe = std::env::current_exe().unwrap();
    std::fs::copy(&exe, dir.path().join("probe")).unwrap();
    std::fs::create_dir(dir.path().join("work")).unwrap();
    std::fs::create_dir(dir.path().join("root-only")).unwrap();
    std::fs::set_permissions(
        dir.path().join("root-only"),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let spec = |cwd: &str| {
        write_spec(&json!({
            "chroot": { "root": dir.path() },
            "creds": { "uid": 65534, "gid": 65534 },
            "cwd": cwd
        }))
    };

    // 1. Accessible directory inside chroot succeeds after dropping creds.
    billet(&spec("/work"))
        .arg("/probe")
        .args(PROBE_ARGS)
        .env("BILLET_CHROOT_PROBE", "1")
        .assert()
        .success()
        .stdout(contains("CWD=/work\n"));

    // 2. Root-only or missing directory fails closed after creds drop (before execve).
    for cwd in ["/root-only", "/missing"] {
        billet(&spec(cwd))
            .arg("/probe")
            .args(PROBE_ARGS)
            .env("BILLET_CHROOT_PROBE", "1")
            .assert()
            .append_context("cwd", cwd)
            .code(1)
            .stdout(is_empty());
    }
}

#[test]
fn concurrent_namespaces_chroot_instances_share_same_root_path_cleanly() {
    if !is_root() || !cfg!(target_env = "musl") {
        common::skipped(format_args!("needs root + static musl test binary"));
        return;
    }
    let rootfs = rootfs_dir("concurrent-root", 0o755);
    let src_dir = rootfs_dir("concurrent-src", 0o755);
    let exe = std::env::current_exe().unwrap();
    let probe_src = src_dir.path().join("probe");
    std::fs::copy(&exe, &probe_src).unwrap();

    let spec = write_spec(&json!({
        "namespaces": {},
        "chroot": {
            "root": rootfs.path(),
            "mounts": [
                { "path": src_dir.path(), "access": "rx" }
            ]
        }
    }));

    let spawn_one = || {
        Command::new(cargo_bin!("billet"))
            .arg("--spec")
            .arg(spec.path())
            .arg("--")
            .arg(&probe_src)
            .args(PROBE_ARGS)
            .env("BILLET_CHROOT_PROBE", "1")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap()
    };

    let first = spawn_one();
    let second = spawn_one();
    for (idx, child) in [first, second].into_iter().enumerate() {
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(0), "instance {idx}: {}", show(&out));
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("CWD=/\n"),
            "instance {idx}: {}",
            show(&out)
        );
    }
}

// --- Mount hardening (cases from nsjail's mount regression tests) ---------------

#[test]
fn symlinks_planted_in_a_writable_grant_cannot_redirect_a_nested_grant() {
    if jail_unavailable() {
        return;
    }
    let rootfs = rootfs_dir("nested-rootfs", 0o755);
    let src = rootfs_dir("nested-src", 0o755);
    let secret_dir = rootfs_dir("nested-secret", 0o700);
    let secret = secret_dir.path();
    std::fs::write(secret.join("secret"), b"host").unwrap();
    std::fs::create_dir(secret.join("inner")).unwrap();
    let state = src.path().join("state");
    let sub = state.join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::write(sub.join("own"), b"own").unwrap();
    let nested = |leaf: &Path| {
        json!([
            { "path": state, "access": "rw" },
            { "path": leaf, "access": "rx" }
        ])
    };

    // Control: a real directory nested in a writable grant is mounted as granted.
    let out = run_in_tmpfs_jail(
        &jail_probe(),
        rootfs.path(),
        &nested(&sub),
        &[("BILLET_SEE_PROBE", &[&sub])],
    );
    assert_eq!(out.status.code(), Some(0), "{}", show(&out));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&format!("SEE {}=dir:own\n", sub.display())),
        "{stdout}"
    );

    // A daemon holding the rw grant replaces `sub` with a symlink. On the next
    // start, neither the symlink nor a grant beneath it may expose a host
    // directory: billet must refuse before exec. "../.." resolves to the host
    // temp directory from the source and to the jail's copy of it from the
    // mount point, so following it would mount the host directory, secret
    // included, over the jail's.
    std::fs::remove_dir_all(&sub).unwrap();
    let mut failures = Vec::new();
    for (case, target, leaf) in [
        ("absolute", secret.to_path_buf(), sub.clone()),
        ("intermediate", secret.to_path_buf(), sub.join("inner")),
        ("relative", PathBuf::from("../.."), sub.clone()),
    ] {
        let _ = std::fs::remove_file(&sub);
        std::os::unix::fs::symlink(&target, &sub).unwrap();
        let out = run_in_tmpfs_jail(
            &jail_probe(),
            rootfs.path(),
            &nested(&leaf),
            &[("BILLET_SEE_PROBE", &[secret])],
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        if stdout.contains(&format!("SEE {}=dir:", secret.display())) {
            failures.push(format!(
                "{case}: host directory exposed in the jail: {stdout}"
            ));
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        if out.status.code() != Some(1) || !stderr.contains("symlink") {
            failures.push(format!("{case}: not refused before exec: {}", show(&out)));
        }
    }
    let _ = std::fs::remove_file(&sub);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    for dir in [rootfs, src, secret_dir] {
        dir.close().unwrap();
    }
}

#[test]
fn mounts_beneath_a_granted_directory_stay_hidden() {
    use rustix::mount::{MountFlags, UnmountFlags, mount, unmount};
    if jail_unavailable() {
        return;
    }
    let rootfs = rootfs_dir("submount-rootfs", 0o755);
    let src = rootfs_dir("submount-src", 0o755);
    let inner = src.path().join("inner");
    std::fs::create_dir(&inner).unwrap();
    mount(
        c"billet-test",
        &inner,
        c"tmpfs",
        MountFlags::empty(),
        Some(c"size=65536"),
    )
    .unwrap();
    std::fs::write(inner.join("hidden"), b"submount").unwrap();

    let out = run_in_tmpfs_jail(
        &jail_probe(),
        rootfs.path(),
        &json!([{ "path": src.path(), "access": "rw" }]),
        &[("BILLET_SEE_PROBE", &[&inner])],
    );
    let hidden_on_host = inner.join("hidden").exists();
    unmount(&inner, UnmountFlags::DETACH).unwrap();
    assert!(
        hidden_on_host,
        "control: the submount must be visible outside billet"
    );
    assert_eq!(out.status.code(), Some(0), "{}", show(&out));
    // The grant is the directory itself, not whatever is mounted beneath it.
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&format!("SEE {}=dir:\n", inner.display())),
        "{stdout}"
    );
    src.close().unwrap();
    rootfs.close().unwrap();
}

#[test]
fn a_grant_above_the_rootfs_does_not_expose_the_jail() {
    if jail_unavailable() {
        return;
    }
    let parent_dir = rootfs_dir("ancestor", 0o755);
    let parent = parent_dir.path();
    let rootfs = parent.join("rootfs");
    std::fs::create_dir(&rootfs).unwrap();
    std::fs::set_permissions(&rootfs, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(parent.join("visible"), b"").unwrap();

    let out = run_in_tmpfs_jail(
        &jail_probe(),
        &rootfs,
        &json!([{ "path": parent, "access": "ro" }]),
        &[("BILLET_SEE_PROBE", &[parent, &rootfs])],
    );
    assert_eq!(out.status.code(), Some(0), "{}", show(&out));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&format!("SEE {}=dir:rootfs,visible\n", parent.display())),
        "{stdout}"
    );
    // Inside, the granted copy of the rootfs directory is the empty host
    // directory, not billet's tmpfs with the jail's own mounts.
    assert!(
        stdout.contains(&format!("SEE {}=dir:\n", rootfs.display())),
        "{stdout}"
    );
    parent_dir.close().unwrap();
}

#[test]
fn every_mount_carries_exactly_its_access_flags() {
    if jail_unavailable() {
        return;
    }
    let rootfs = rootfs_dir("flags-rootfs", 0o755);
    let src = rootfs_dir("flags-src", 0o755);
    let (ro, rw) = (src.path().join("ro"), src.path().join("rw"));
    std::fs::create_dir(&ro).unwrap();
    std::fs::create_dir(&rw).unwrap();
    let dev_null = Path::new("/dev/null");
    let probe_dir = jail_probe();
    let probe = probe_dir.path().join("probe");

    let out = run_in_tmpfs_jail(
        &probe_dir,
        rootfs.path(),
        &json!([
            { "path": ro, "access": "ro" },
            { "path": rw, "access": "rw" },
            { "path": dev_null, "access": "rw" }
        ]),
        &[(
            "BILLET_FLAGS_PROBE",
            &[Path::new("/"), &ro, &rw, &probe, dev_null],
        )],
    );
    assert_eq!(out.status.code(), Some(0), "{}", show(&out));
    let stdout = String::from_utf8_lossy(&out.stdout);
    // Each mount differs from the others in at least one flag, so a flag that
    // is set on the wrong mount, or missing, shows up.
    for (path, flags) in [
        (Path::new("/"), "ro,nosuid,nodev,noexec"),
        (ro.as_path(), "ro,nosuid,nodev,noexec"),
        (rw.as_path(), "nosuid,nodev,noexec"),
        (probe.as_path(), "ro,nosuid,nodev"),
        (dev_null, "nosuid,noexec"),
    ] {
        assert!(
            stdout.contains(&format!("FLAGS {}={flags}\n", path.display())),
            "{} should be {flags}: {stdout}",
            path.display()
        );
    }
    src.close().unwrap();
    rootfs.close().unwrap();
}
