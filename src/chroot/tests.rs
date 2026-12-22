// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn non_root_abs_path_accepts_and_normalizes_clean_paths() {
    let p = NonRootAbsPath::parse("/etc//ssl/").unwrap();
    assert_eq!(p.as_path(), Path::new("/etc/ssl"));

    let root = NonRootAbsPath::parse("/run/confine/demo").unwrap();
    assert_eq!(
        p.join_under(&root),
        PathBuf::from("/run/confine/demo/etc/ssl")
    );
}

#[test]
fn non_root_abs_path_rejects_root_relative_nul_and_traversal() {
    assert!(matches!(
        NonRootAbsPath::parse(""),
        Err(PathError::NotAbsolute(_))
    ));
    assert!(matches!(
        NonRootAbsPath::parse("etc/ssl"),
        Err(PathError::NotAbsolute(_))
    ));
    assert!(matches!(NonRootAbsPath::parse("/"), Err(PathError::IsRoot)));
    assert!(matches!(
        NonRootAbsPath::parse("///"),
        Err(PathError::IsRoot)
    ));
    assert!(matches!(
        NonRootAbsPath::parse("/etc/\0bad"),
        Err(PathError::ContainsNul(_))
    ));
    for traversal in ["/.", "/..", "/a/./b", "/a/../b", "/a/.."] {
        assert!(
            matches!(
                NonRootAbsPath::parse(traversal),
                Err(PathError::ContainsTraversal(_))
            ),
            "expected ContainsTraversal for {traversal}"
        );
    }
}

/// Every path of up to eight bytes over the bytes the validator
/// distinguishes. Any other byte behaves like `a`.
#[test]
#[cfg_attr(miri, ignore = "exhaustive enumeration is slow under Miri")]
fn non_root_abs_path_validator_is_exhaustively_correct_up_to_eight_bytes() {
    const ALPHABET: [u8; 4] = [b'/', b'.', b'a', 0];
    let mut path = Vec::with_capacity(8);
    for len in 0..=8u32 {
        for mut n in 0..ALPHABET.len().pow(len) {
            path.clear();
            for _ in 0..len {
                path.push(ALPHABET[n % ALPHABET.len()]);
                n /= ALPHABET.len();
            }
            let segments = || path.get(1..).unwrap_or_default().split(|&b| b == b'/');
            let expected = path.first() == Some(&b'/')
                && !path.contains(&0)
                && segments().any(|s| !s.is_empty())
                && segments().all(|s| s != b"." && s != b"..");
            assert_eq!(
                validate_non_root_abs_bytes(&path).is_ok(),
                expected,
                "{:?}",
                path.escape_ascii().to_string()
            );
        }
    }
}

#[test]
fn dev_entry_detection_requires_child_of_dev() {
    assert!(!NonRootAbsPath::parse("/dev").unwrap().is_dev_entry());
    assert!(!NonRootAbsPath::parse("/device/foo").unwrap().is_dev_entry());
    assert!(NonRootAbsPath::parse("/dev/null").unwrap().is_dev_entry());
    assert!(NonRootAbsPath::parse("/dev/ptmx").unwrap().is_dev_entry());
}

#[test]
fn parse_path_list_skips_comments_and_tracks_line_numbers() {
    let parsed =
        parse_path_list("\n# toolchain libraries\n  /usr/lib  \n\n/lib64/\n# trailing comment\n")
            .unwrap();
    assert_eq!(
        parsed,
        vec![
            NonRootAbsPath::parse("/usr/lib").unwrap(),
            NonRootAbsPath::parse("/lib64").unwrap(),
        ]
    );

    let (line, err) = parse_path_list("/usr/lib\n# ok\nrelative/path\n").unwrap_err();
    assert_eq!(line, 3);
    assert!(matches!(err, PathError::NotAbsolute(_)));

    let (line, err) = parse_path_list("/\n").unwrap_err();
    assert_eq!(line, 1);
    assert!(matches!(err, PathError::IsRoot));
}

#[test]
fn mount_plan_dedups_orders_and_rejects_conflicts() {
    let etc_ssl = NonRootAbsPath::parse("/etc/ssl").unwrap();
    let etc = NonRootAbsPath::parse("/etc").unwrap();
    let var_run = NonRootAbsPath::parse("/run/demo").unwrap();

    let plan = MountPlan::new(
        [
            MountEntry {
                path: etc_ssl.clone(),
                access: Access::ReadOnly,
            },
            MountEntry {
                path: etc.clone(),
                access: Access::ReadOnly,
            },
            MountEntry {
                path: etc.clone(),
                access: Access::ReadOnly,
            },
            MountEntry {
                path: var_run.clone(),
                access: Access::ReadWrite,
            },
        ],
        DEFAULT_TMPFS_SIZE,
    )
    .unwrap();

    let ordered: Vec<_> = plan.entries().map(|(p, a)| (p.clone(), a)).collect();
    assert_eq!(
        ordered,
        vec![
            (etc.clone(), Access::ReadOnly),
            (etc_ssl, Access::ReadOnly),
            (var_run, Access::ReadWrite),
        ]
    );

    let conflict = MountPlan::new(
        [
            MountEntry {
                path: etc.clone(),
                access: Access::ReadOnly,
            },
            MountEntry {
                path: etc,
                access: Access::ReadWrite,
            },
        ],
        DEFAULT_TMPFS_SIZE,
    )
    .unwrap_err();
    assert!(matches!(
        conflict,
        PlanError::ConflictingAccess {
            first: Access::ReadOnly,
            second: Access::ReadWrite,
            ..
        }
    ));

    let small = MountPlan::new([], 1024).unwrap_err();
    assert_eq!(small, PlanError::TmpfsSizeTooSmall(1024));
}

#[test]
fn path_and_access_map_to_exact_mount_attributes() {
    use rustix::mount::MountAttrFlags as A;
    let base = A::MOUNT_ATTR_NOSUID;
    for (path, required) in [
        ("/dev", base | A::MOUNT_ATTR_NODEV),
        ("/device/foo", base | A::MOUNT_ATTR_NODEV),
        ("/dev/null", base),
        ("/usr/bin/service", base | A::MOUNT_ATTR_NODEV),
    ] {
        let src = NonRootAbsPath::parse(path).unwrap();
        for (access, restrictions) in [
            (
                Access::ReadOnly,
                A::MOUNT_ATTR_RDONLY | A::MOUNT_ATTR_NOEXEC,
            ),
            (Access::ReadExecute, A::MOUNT_ATTR_RDONLY),
            (Access::ReadWrite, A::MOUNT_ATTR_NOEXEC),
        ] {
            assert_eq!(
                bind_mount_attrs(access, src.is_dev_entry()),
                required | restrictions,
                "{path} {access:?}"
            );
        }
    }
}

#[test]
fn normalization_is_idempotent_and_keeps_mounts_beneath_root() {
    let root = NonRootAbsPath::parse("/run/billet/service").unwrap();
    let components = [
        "",
        "usr",
        "lib",
        ".config",
        "..data",
        "dev",
        "é",
        ".",
        "..",
        "bad\0path",
    ];
    for a in components {
        for b in components {
            for c in components {
                let path = format!("//{a}/{b}//{c}/");
                let parsed = NonRootAbsPath::parse(&path);
                let valid = [a, b, c].iter().any(|s| !s.is_empty())
                    && [a, b, c]
                        .iter()
                        .all(|&s| !matches!(s, "." | "..") && !s.contains('\0'));
                assert_eq!(parsed.is_ok(), valid, "{path:?}");
                if let Ok(target) = parsed {
                    assert_eq!(NonRootAbsPath::parse(target.as_path()).unwrap(), target);
                    let joined = target.join_under(&root);
                    let suffix = joined.strip_prefix(root.as_path()).unwrap();
                    assert_eq!(suffix, target.as_path().strip_prefix("/").unwrap());
                    assert!(
                        suffix
                            .components()
                            .all(|part| matches!(part, Component::Normal(_)))
                    );
                }
            }
        }
    }
}

/// Every permission mode, with and without the directory type bits, for root
/// and other owners: a root must be a root-owned directory that neither group
/// nor others can write.
#[test]
#[cfg_attr(miri, ignore = "exhaustive enumeration is slow under Miri")]
fn a_root_must_be_a_root_owned_directory_no_one_else_can_write() {
    let shared_write = libc::S_IWGRP | libc::S_IWOTH;
    for perms in 0..=0o7777 {
        for mode in [perms, perms | libc::S_IFDIR] {
            for uid in [0, 1, 65_534, u32::MAX] {
                let safe = uid == 0 && mode & shared_write == 0;
                let expected = (!safe).then_some(RootFault::Shared { uid, mode });
                assert_eq!(root_fault(true, uid, mode), expected, "{uid} {mode:o}");
                assert_eq!(root_fault(false, uid, mode), Some(RootFault::NotADirectory));
            }
        }
    }
}

/// A scratch directory with a random name, removed when dropped.
fn scratch() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("billet-chroot-")
        .tempdir()
        .unwrap()
}

fn open_directory(path: &Path) -> OwnedFd {
    openat2(
        CWD,
        path,
        OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::empty(),
    )
    .unwrap()
}

fn abs(path: impl Into<PathBuf>) -> NonRootAbsPath {
    NonRootAbsPath::parse(path).unwrap()
}

#[test]
#[cfg_attr(miri, ignore = "requires Linux openat2")]
fn mount_points_are_created_beneath_the_rootfs_without_following_symlinks() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let scratch = scratch();
    let rootfs = open_directory(scratch.path());

    let dir = open_dirs_beneath(rootfs.as_fd(), Path::new("/a/b/c")).unwrap();
    for created in ["a", "a/b", "a/b/c"] {
        let meta = std::fs::metadata(scratch.path().join(created)).unwrap();
        assert!(meta.is_dir(), "{created}");
        assert_eq!(meta.permissions().mode() & 0o7777, 0o755, "{created}");
    }
    let again = open_dirs_beneath(rootfs.as_fd(), Path::new("/a/b/c")).unwrap();
    assert_eq!(fstat(&dir).unwrap().st_ino, fstat(&again).unwrap().st_ino);

    let leaf = open_or_create_file(dir.as_fd(), OsStr::new("leaf")).unwrap();
    assert_eq!(file_type(leaf.as_fd()).unwrap(), FileType::RegularFile);
    assert_eq!(
        std::fs::read(scratch.path().join("a/b/c/leaf")).unwrap(),
        b""
    );
    std::fs::write(scratch.path().join("a/b/c/leaf"), b"kept").unwrap();
    open_or_create_file(dir.as_fd(), OsStr::new("leaf")).unwrap();
    assert_eq!(
        std::fs::read(scratch.path().join("a/b/c/leaf")).unwrap(),
        b"kept"
    );

    // A symlink is refused, even one that points back inside the rootfs,
    // and nothing is created through it. Directories are opened one
    // component at a time with O_NOFOLLOW | O_DIRECTORY, so a symlinked
    // directory fails as ENOTDIR; a file mount point fails as ELOOP.
    symlink(scratch.path().join("a"), scratch.path().join("link")).unwrap();
    symlink("/etc/passwd", scratch.path().join("a/b/c/file-link")).unwrap();
    symlink("/tmp", scratch.path().join("a/b/c/dir-link")).unwrap();
    let refused = [
        open_dirs_beneath(rootfs.as_fd(), Path::new("/link/new")).map(drop),
        open_or_create_dir(dir.as_fd(), OsStr::new("dir-link")).map(drop),
        open_or_create_file(dir.as_fd(), OsStr::new("file-link")).map(drop),
    ];
    assert_eq!(
        refused,
        [Err(Errno::NOTDIR), Err(Errno::NOTDIR), Err(Errno::LOOP)]
    );
    assert!(!scratch.path().join("a/new").exists());

    // A file where a directory belongs, and a name that climbs out.
    assert_eq!(
        open_dirs_beneath(rootfs.as_fd(), Path::new("/a/b/c/leaf/x")).map(drop),
        Err(Errno::NOTDIR)
    );
    assert!(open_or_create_dir(dir.as_fd(), OsStr::new("..")).is_err());
    assert!(open_or_create_file(dir.as_fd(), OsStr::new("../escape")).is_err());
    assert!(!scratch.path().join("a/b/escape").exists());
}

/// Every check `graft` makes before it touches a mount, which therefore runs
/// without privileges: the source and the mount point are opened without
/// following symlinks and must be the same kind of file.
#[test]
#[cfg_attr(miri, ignore = "requires Linux openat2")]
fn graft_refuses_bad_sources_and_mount_points_before_mounting() {
    use std::os::unix::fs::symlink;
    let scratch = scratch();
    let src = scratch.path().join("src");
    let rootfs_dir = scratch.path().join("rootfs");
    std::fs::create_dir_all(src.join("dir")).unwrap();
    std::fs::write(src.join("file"), b"").unwrap();
    std::fs::create_dir(&rootfs_dir).unwrap();
    symlink(src.join("dir"), src.join("dir-link")).unwrap();
    symlink(&src, scratch.path().join("src-link")).unwrap();
    let rootfs = open_directory(&rootfs_dir);
    let refusal = |path: &Path| {
        graft(rootfs.as_fd(), &rootfs_dir, &abs(path), Access::ReadOnly)
            .unwrap_err()
            .to_string()
    };

    assert!(refusal(&src.join("missing")).contains("does not exist"));
    assert!(refusal(&src.join("dir-link")).contains("contains a symlink"));
    assert!(refusal(&scratch.path().join("src-link/file")).contains("contains a symlink"));

    let mirror = abs(&src).join_under(&abs(&rootfs_dir));
    std::fs::create_dir_all(mirror.parent().unwrap()).unwrap();
    symlink("/", &mirror).unwrap();
    let planted = refusal(&src.join("dir"));
    assert!(
        planted.contains("mount point for") && planted.contains("is a symlink or not a directory"),
        "{planted}"
    );

    std::fs::remove_file(&mirror).unwrap();
    std::fs::create_dir(&mirror).unwrap();
    std::fs::write(mirror.join("dir"), b"").unwrap();
    std::fs::create_dir(mirror.join("file")).unwrap();
    assert!(refusal(&src.join("dir")).contains("is a symlink or not a directory"));
    assert!(refusal(&src.join("file")).contains("exists and is a directory"));
}

#[test]
#[cfg_attr(miri, ignore = "requires file system access")]
fn load_plan_merges_manifests_and_names_the_bad_line() {
    fn config(manifests: &[(&Path, Access)], mounts: &[(&str, Access)]) -> ChrootConfig {
        ChrootConfig {
            root: abs("/run/demo"),
            mounts: mounts
                .iter()
                .map(|&(path, access)| MountEntry {
                    path: abs(path),
                    access,
                })
                .collect(),
            manifests: manifests
                .iter()
                .map(|&(path, access)| Manifest {
                    path: path.to_path_buf(),
                    access,
                })
                .collect(),
            tmpfs_size: DEFAULT_TMPFS_SIZE,
        }
    }
    fn refusal(config: &ChrootConfig) -> String {
        load_plan(config).unwrap_err().to_string()
    }
    let scratch = scratch();
    let good = scratch.path().join("good");
    let bad = scratch.path().join("bad");
    let missing = scratch.path().join("missing");
    std::fs::write(&good, "# libraries\n/usr/lib\n\n/etc/ssl/\n").unwrap();
    std::fs::write(&bad, "/usr/lib\nrelative\n").unwrap();

    let loaded = load_plan(&config(
        &[(&good, Access::ReadOnly)],
        &[
            ("/var/lib/demo", Access::ReadWrite),
            ("/usr/lib", Access::ReadOnly),
        ],
    ))
    .unwrap();
    let entries: Vec<_> = loaded
        .entries()
        .map(|(path, access)| (path.to_string(), access))
        .collect();
    assert_eq!(
        entries,
        [
            ("/etc/ssl".to_owned(), Access::ReadOnly),
            ("/usr/lib".to_owned(), Access::ReadOnly),
            ("/var/lib/demo".to_owned(), Access::ReadWrite),
        ]
    );
    assert_eq!(loaded.tmpfs_size(), DEFAULT_TMPFS_SIZE);

    let conflict = refusal(&config(
        &[(&good, Access::ReadOnly)],
        &[("/usr/lib", Access::ReadWrite)],
    ));
    assert!(
        conflict.contains("conflicting access (rw vs ro)"),
        "{conflict}"
    );
    let line = refusal(&config(&[(&bad, Access::ReadOnly)], &[]));
    assert!(
        line.contains(&format!("manifest {} line 2", bad.display())),
        "{line}"
    );
    let unread = refusal(&config(&[(&missing, Access::ReadOnly)], &[]));
    assert!(unread.contains("reading manifest"), "{unread}");
    let small = ChrootConfig {
        tmpfs_size: MIN_TMPFS_SIZE - 1,
        ..config(&[], &[])
    };
    assert!(refusal(&small).contains("below minimum"));
}

#[test]
#[cfg_attr(miri, ignore = "requires Linux openat2")]
fn a_root_is_opened_without_following_symlinks_and_then_checked() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let scratch = scratch();
    let dir = scratch.path().join("dir");
    std::fs::create_dir(&dir).unwrap();
    symlink(&dir, scratch.path().join("link")).unwrap();
    std::fs::write(scratch.path().join("file"), b"").unwrap();
    let refusal = |path: &Path| open_and_check_root(path).unwrap_err().to_string();

    assert!(refusal(&scratch.path().join("link")).contains("not a directory"));
    assert!(refusal(&scratch.path().join("file")).contains("not a directory"));
    assert!(open_and_check_root(&scratch.path().join("missing")).is_err());
    let ancestor = scratch.path().join("ancestor");
    std::os::unix::fs::symlink("/proc", &ancestor).unwrap();
    assert!(open_and_check_root(&ancestor.join("sys")).is_err());

    let chmod = |mode| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode));
    chmod(0o777).unwrap();
    assert!(refusal(&dir).contains("not group/other-writable"));
    chmod(0o755).unwrap();
    let root_owned = rustix::process::geteuid().is_root();
    assert_eq!(open_and_check_root(&dir).is_ok(), root_owned);
}

/// `enter` refuses before `chroot` when another thread could keep the old
/// root. A parked thread guarantees a second thread whatever the harness does.
#[test]
#[cfg_attr(miri, ignore = "requires Linux openat2")]
fn entering_a_root_is_refused_from_a_multi_threaded_process() {
    // A system directory that passes the root check, so the thread check is
    // what refuses. Containers may map some of them to another owner.
    let Some(root) = ["/proc", "/usr", "/etc", "/sys", "/dev"]
        .into_iter()
        .map(Path::new)
        .find(|dir| open_and_check_root(dir).is_ok())
    else {
        eprintln!("skipped: no root-owned system directory");
        return;
    };
    let (stop, parked) = std::sync::mpsc::channel::<()>();
    let thread = std::thread::spawn(move || parked.recv());
    let refused = enter(root).unwrap_err().to_string();
    drop(stop);
    thread.join().unwrap().unwrap_err();
    assert!(refused.contains("single-threaded"), "{refused}");
}

#[test]
#[cfg_attr(miri, ignore = "requires Linux procfs")]
fn an_open_directory_descriptor_blocks_the_root_switch() {
    let scratch = scratch();
    let held = std::fs::File::open(scratch.path()).unwrap();
    let refused = check_inherited_fds(Path::new("/run/demo"))
        .unwrap_err()
        .to_string();
    drop(held);
    assert!(refused.contains("is a directory"), "{refused}");
}

#[test]
fn privileged_rootfs_build() {
    use rustix::thread::CapabilitySet;
    if crate::fixture::privileged(CapabilitySet::SYS_ADMIN) {
        crate::fixture::run("chroot::tests::rootfs_fixture");
    }
}

/// Build a rootfs in a private mount namespace (this thread's only) and
/// check each grant's mount flags, the read-only rootfs, and the refusals
/// that need a real mount table.
#[test]
#[ignore = "changes this thread's mount namespace; run by privileged_rootfs_build"]
fn rootfs_fixture() {
    use rustix::fs::{StatVfsMountFlags as F, statvfs};
    use rustix::mount::{MountFlags, MountPropagationFlags, mount, mount_change};
    use std::os::unix::fs::symlink;

    crate::sys::unshare_init(false).unwrap();
    mount_change(
        "/",
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    )
    .unwrap();
    let scratch = scratch();
    let src = scratch.path().join("src");
    for dir in ["ro", "rx", "rw"] {
        std::fs::create_dir_all(src.join(dir)).unwrap();
    }
    std::fs::write(src.join("ro/data"), b"ro").unwrap();
    std::fs::write(src.join("file"), b"file").unwrap();
    let grants = [
        (src.join("ro"), Access::ReadOnly),
        (src.join("rx"), Access::ReadExecute),
        (src.join("rw"), Access::ReadWrite),
        (src.join("file"), Access::ReadOnly),
        (PathBuf::from("/dev/null"), Access::ReadWrite),
    ];
    let plan = MountPlan::new(
        grants.iter().map(|(path, access)| MountEntry {
            path: abs(path),
            access: *access,
        }),
        DEFAULT_TMPFS_SIZE,
    )
    .unwrap();
    let root = abs(scratch.path().join("root"));
    let rootfs = build_rootfs(&root, &plan).unwrap();
    check_root(root.as_path(), rootfs.as_fd()).unwrap();

    let flags = |path: &Path| {
        statvfs(path).unwrap().f_flag & (F::RDONLY | F::NOSUID | F::NODEV | F::NOEXEC)
    };
    assert_eq!(
        flags(root.as_path()),
        F::RDONLY | F::NOSUID | F::NODEV | F::NOEXEC
    );
    for (path, access) in &grants {
        let attrs = bind_mount_attrs(*access, abs(path).is_dev_entry());
        let expected = [
            (MountAttrFlags::MOUNT_ATTR_RDONLY, F::RDONLY),
            (MountAttrFlags::MOUNT_ATTR_NOSUID, F::NOSUID),
            (MountAttrFlags::MOUNT_ATTR_NODEV, F::NODEV),
            (MountAttrFlags::MOUNT_ATTR_NOEXEC, F::NOEXEC),
        ]
        .into_iter()
        .filter(|(attr, _)| attrs.contains(*attr))
        .fold(F::empty(), |all, (_, flag)| all | flag);
        let inside = abs(path).join_under(&root);
        assert_eq!(flags(&inside), expected, "{}", path.display());
    }
    let inside = |path: &str| abs(src.join(path)).join_under(&root);
    assert_eq!(std::fs::read(inside("ro/data")).unwrap(), b"ro");
    assert_eq!(std::fs::read(inside("file")).unwrap(), b"file");
    std::fs::write(inside("rw/new"), b"through").unwrap();
    assert_eq!(std::fs::read(src.join("rw/new")).unwrap(), b"through");
    for denied in [
        inside("ro/new"),
        inside("rx/new"),
        root.as_path().join("new"),
    ] {
        let error = std::fs::write(&denied, b"").unwrap_err();
        assert_eq!(
            error.raw_os_error(),
            Some(libc::EROFS),
            "{}",
            denied.display()
        );
    }
    drop(rootfs);
    unmount(root.as_path(), UnmountFlags::DETACH).unwrap();

    // A symlinked root is refused. A shared parent is isolated before mounting.
    symlink(&src, scratch.path().join("link")).unwrap();
    let refused = build_rootfs(&abs(scratch.path().join("link")), &plan).unwrap_err();
    assert!(
        refused.to_string().contains("no symlink in its path"),
        "{refused}"
    );
    let shared = scratch.path().join("shared");
    std::fs::create_dir(&shared).unwrap();
    mount(c"tmpfs", &shared, c"tmpfs", MountFlags::empty(), None).unwrap();
    mount_change(&shared, MountPropagationFlags::SHARED).unwrap();
    let original = std::fs::read_link("/proc/thread-self/ns/mnt").unwrap();
    let nested = abs(shared.join("root"));
    let tree = build_rootfs(&nested, &plan).unwrap();
    assert_ne!(
        original,
        std::fs::read_link("/proc/thread-self/ns/mnt").unwrap()
    );
    assert!(flags(nested.as_path()).contains(F::RDONLY));
    drop(tree);
    unmount(nested.as_path(), UnmountFlags::DETACH).unwrap();
    unmount(&shared, UnmountFlags::DETACH).unwrap();
}
