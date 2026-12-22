// SPDX-License-Identifier: Apache-2.0

//! Read-only `tmpfs` rootfs with W^X bind mounts and `pivot_root`/`chroot` entry.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Component, Path, PathBuf};

use rustix::fs::{CWD, FileType, Mode, OFlags, ResolveFlags, fstat, mkdirat, openat2};
use rustix::io::Errno;
use rustix::mount::{MountAttrFlags, OpenTreeFlags, UnmountFlags, open_tree, unmount};
use rustix::process::{chdir, chroot, fchdir, pivot_root};

use crate::error::{Error, Result};
use crate::landlock::Access;
use crate::mounts::{self, Filesystem, NO_LINKS};
use crate::sys;

/// Default `tmpfs` rootfs size cap (1 MiB, allocated lazily by the kernel).
pub const DEFAULT_TMPFS_SIZE: u64 = 1024 * 1024;

/// Minimum allowed `tmpfs` rootfs size (one 4 KiB page).
pub const MIN_TMPFS_SIZE: u64 = 4096;

/// Copy-only fault classification for byte-level [`NonRootAbsPath`] validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PathFault {
    NotAbsolute,
    IsRoot,
    ContainsNul,
    ContainsTraversal,
}

/// Validate raw path bytes for use as a rootfs base or bind-mount target:
/// must start with `/`, contain no NUL bytes, contain no `.` or `..` segments,
/// and have at least one non-empty path component (so `/` itself is rejected).
pub(crate) fn validate_non_root_abs_bytes(bytes: &[u8]) -> std::result::Result<(), PathFault> {
    if bytes.first() != Some(&b'/') {
        return Err(PathFault::NotAbsolute);
    }
    if bytes.contains(&0) {
        return Err(PathFault::ContainsNul);
    }
    let mut has_component = false;
    for segment in bytes[1..].split(|&b| b == b'/') {
        if segment.is_empty() {
            continue;
        }
        if segment == b"." || segment == b".." {
            return Err(PathFault::ContainsTraversal);
        }
        has_component = true;
    }
    if has_component {
        Ok(())
    } else {
        Err(PathFault::IsRoot)
    }
}

/// Reason a path cannot be used as a rootfs base or bind-mount target.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PathError {
    /// The path is relative.
    #[error("path must be absolute: {}", .0.display())]
    NotAbsolute(PathBuf),
    /// The path is `/`.
    #[error("path must not be '/'")]
    IsRoot,
    /// The path contains a NUL byte.
    #[error("path contains NUL byte: {}", .0.display())]
    ContainsNul(PathBuf),
    /// The path contains `.` or `..`.
    #[error("path must not contain '.' or '..': {}", .0.display())]
    ContainsTraversal(PathBuf),
}

/// Validated non-root absolute path with no `.` or `..` traversal components.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NonRootAbsPath(PathBuf);

impl NonRootAbsPath {
    /// Parse and normalize a non-root absolute path free of `.` / `..` / NUL.
    ///
    /// # Errors
    ///
    /// Returns [`PathError`] if `path` is relative, `/`, contains a NUL byte, or
    /// contains `.` or `..` segments.
    pub fn parse(path: impl Into<PathBuf>) -> std::result::Result<Self, PathError> {
        let path = path.into();
        if let Err(fault) = validate_non_root_abs_bytes(path.as_os_str().as_encoded_bytes()) {
            return Err(match fault {
                PathFault::NotAbsolute => PathError::NotAbsolute(path),
                PathFault::IsRoot => PathError::IsRoot,
                PathFault::ContainsNul => PathError::ContainsNul(path),
                PathFault::ContainsTraversal => PathError::ContainsTraversal(path),
            });
        }
        let mut normalized = PathBuf::new();
        for comp in path.components() {
            match comp {
                Component::RootDir => normalized.push("/"),
                Component::Normal(part) => normalized.push(part),
                _ => return Err(PathError::ContainsTraversal(path)),
            }
        }
        Ok(Self(normalized))
    }

    /// Borrow the underlying validated path.
    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    /// Whether this path refers to an entry beneath `/dev` (which may require
    /// device node access inside the mount permission group, unlike general mounts).
    #[must_use]
    pub fn is_dev_entry(&self) -> bool {
        self.0.starts_with("/dev") && self.0 != Path::new("/dev")
    }

    /// Mirror `self` underneath `root` without allowing traversal outside `root`.
    #[must_use]
    pub fn join_under(&self, root: &Self) -> PathBuf {
        let mut dst = root.0.clone();
        for comp in self.0.components() {
            if let Component::Normal(part) = comp {
                dst.push(part);
            }
        }
        dst
    }
}

impl fmt::Display for NonRootAbsPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.display().fmt(f)
    }
}

impl AsRef<Path> for NonRootAbsPath {
    fn as_ref(&self) -> &Path {
        self.as_path()
    }
}

/// One validated host path to bind-mount into the permission group with `access`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountEntry {
    /// Host path, mounted at the same place beneath the new root.
    pub path: NonRootAbsPath,
    /// Access the mount allows.
    pub access: Access,
}

/// A newline-delimited path manifest file to mount with `access`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    /// File that lists one absolute path per line.
    pub path: PathBuf,
    /// Access granted to every path in the file.
    pub access: Access,
}

/// Declarative configuration for building and entering a chroot mount permission group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChrootConfig {
    /// Directory that becomes the service's root.
    pub root: NonRootAbsPath,
    /// Paths to mount.
    pub mounts: Vec<MountEntry>,
    /// Files that list more paths to mount.
    pub manifests: Vec<Manifest>,
    /// Size of the `tmpfs` at the new root, in bytes.
    pub tmpfs_size: u64,
}

impl crate::Restriction for ChrootConfig {
    fn apply(&self) -> Result<()> {
        run(self)
    }
}

const fn access_name(access: Access) -> &'static str {
    match access {
        Access::ReadOnly => "ro",
        Access::ReadExecute => "rx",
        Access::ReadWrite => "rw",
    }
}

/// Why a mount plan could not be constructed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PlanError {
    /// The same path is requested with different access.
    #[error(
        "path {path} requested with conflicting access ({} vs {})",
        access_name(*first),
        access_name(*second)
    )]
    ConflictingAccess {
        /// The path requested twice.
        path: NonRootAbsPath,
        /// Access of the first request.
        first: Access,
        /// Access of the second request.
        second: Access,
    },
    /// The `tmpfs` size, in bytes, is too small.
    #[error("tmpfs size {0} bytes is below minimum {MIN_TMPFS_SIZE}")]
    TmpfsSizeTooSmall(u64),
    /// A manifest lists a path that cannot be mounted.
    #[error("manifest {} line {line}: {source}", file.display())]
    ManifestPath {
        /// The manifest.
        file: PathBuf,
        /// Line number in the manifest.
        line: usize,
        /// What is wrong with the path.
        #[source]
        source: PathError,
    },
}

/// Parse a newline-delimited manifest of non-root absolute paths, skipping blank lines and
/// `#` comments.
///
/// # Errors
///
/// Returns `(line_number, PathError)` (1-based) on the first invalid entry.
pub fn parse_path_list(
    content: &str,
) -> std::result::Result<Vec<NonRootAbsPath>, (usize, PathError)> {
    let mut paths = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let path = NonRootAbsPath::parse(trimmed).map_err(|e| (idx + 1, e))?;
        paths.push(path);
    }
    Ok(paths)
}

/// Canonical, deduplicated mount schedule ordered parent-before-child.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountPlan {
    entries: BTreeMap<NonRootAbsPath, Access>,
    tmpfs_size: u64,
}

impl MountPlan {
    /// Build a deduplicated, parent-before-child mount plan, rejecting
    /// conflicting access grants on the same path or undersized `tmpfs_size`.
    ///
    /// # Errors
    ///
    /// Returns [`PlanError::TmpfsSizeTooSmall`] or [`PlanError::ConflictingAccess`].
    pub fn new(
        entries: impl IntoIterator<Item = MountEntry>,
        tmpfs_size: u64,
    ) -> std::result::Result<Self, PlanError> {
        if tmpfs_size < MIN_TMPFS_SIZE {
            return Err(PlanError::TmpfsSizeTooSmall(tmpfs_size));
        }
        let mut map = BTreeMap::new();
        for entry in entries {
            if let Some(&existing) = map.get(&entry.path) {
                if existing != entry.access {
                    return Err(PlanError::ConflictingAccess {
                        path: entry.path,
                        first: existing,
                        second: entry.access,
                    });
                }
            } else {
                map.insert(entry.path, entry.access);
            }
        }
        Ok(Self {
            entries: map,
            tmpfs_size,
        })
    }

    /// Whether the plan has zero bind mounts (enter-only mode).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Configured `tmpfs` size cap in bytes.
    #[must_use]
    pub fn tmpfs_size(&self) -> u64 {
        self.tmpfs_size
    }

    /// Iterate over mounts in deterministic parent-before-child order.
    pub fn entries(&self) -> impl Iterator<Item = (&NonRootAbsPath, Access)> {
        self.entries.iter().map(|(path, &access)| (path, access))
    }
}

/// Read all manifest files in `config` and compile a validated [`MountPlan`].
///
/// # Errors
///
/// Returns [`Error::Chroot`] if any manifest cannot be read, contains an
/// invalid path, specifies conflicting access levels for a path, or uses an
/// invalid `tmpfs` size.
pub fn load_plan(config: &ChrootConfig) -> Result<MountPlan> {
    let mut entries = config.mounts.clone();
    for manifest in &config.manifests {
        let content = std::fs::read_to_string(&manifest.path)
            .map_err(|e| Error::chroot(&manifest.path, format!("reading manifest: {e}")))?;
        let paths = parse_path_list(&content).map_err(|(line, source)| {
            Error::chroot(
                &manifest.path,
                PlanError::ManifestPath {
                    file: manifest.path.clone(),
                    line,
                    source,
                }
                .to_string(),
            )
        })?;
        entries.extend(paths.into_iter().map(|path| MountEntry {
            path,
            access: manifest.access,
        }));
    }
    MountPlan::new(entries, config.tmpfs_size)
        .map_err(|err| Error::chroot(config.root.as_path(), err.to_string()))
}

/// Load the mount plan for `config`, construct the distinct mount permission
/// group if any mounts are configured, and enter `config.root`.
///
/// # Errors
///
/// Returns [`Error::Chroot`] if planning, mounting, grafting, ownership/fd
/// checks, or `chroot` fails.
pub fn run(config: &ChrootConfig) -> Result<()> {
    let plan = load_plan(config)?;
    build_and_enter(&config.root, &plan)
}

/// Build the distinct mount permission group at `root` (when `plan` is non-empty)
/// and enter it via `pivot_root(".", ".")` (falling back to `chroot` on
/// initramfs/`rootfs`), or enter an existing rootfs via [`enter`] when `plan` is empty.
///
/// # Errors
///
/// [`Error::Chroot`] if mounting, grafting, namespace/ownership/fd checks,
/// or `pivot_root`/`chroot` fails.
pub fn build_and_enter(root: &NonRootAbsPath, plan: &MountPlan) -> Result<()> {
    if plan.is_empty() {
        return enter(root.as_path());
    }
    let root_path = root.as_path();
    check_single_threaded(root_path)?;
    // The calling process is single-threaded. Set the creation mask once,
    // so making a directory never requires chmod on a subsequent lookup.
    let previous = rustix::process::umask(Mode::from_raw_mode(0o022));
    let built = build_rootfs(root, plan);
    rustix::process::umask(previous);
    let rootfs = built?;
    // Enter the tmpfs this process built, through its descriptor: the path is
    // never looked up again.
    check_root(root_path, rootfs.as_fd())?;
    fchdir(&rootfs).map_err(|e| Error::chroot(root_path, format!("fchdir: {e}")))?;
    drop(rootfs);
    check_inherited_fds(root_path)?;
    enter_mounted_cwd(root_path)
}

/// Pin `root` via `openat2` (`NOFOLLOW | DIRECTORY`), validate its ownership and
/// permissions via `fstat` on that exact descriptor (zero TOCTOU), ensure the
/// process is single-threaded, move CWD to `root_fd`, drop `root_fd`, and
/// verify no inherited directory descriptors remain.
fn pin_validated_root(root: &Path) -> Result<()> {
    let root_fd = open_and_check_root(root)?;
    check_single_threaded(root)?;
    fchdir(&root_fd).map_err(|e| Error::chroot(root, format!("fchdir {}: {e}", root.display())))?;
    drop(root_fd);
    check_inherited_fds(root)
}

/// Switch root into the pinned mounted CWD using `pivot_root(".", ".")`
/// and `unmount(".", DETACH)` when possible, falling back to `chroot(".")`
/// when the underlying old root is initramfs/`rootfs` (`EINVAL`).
fn enter_mounted_cwd(root: &Path) -> Result<()> {
    match pivot_root(".", ".") {
        Ok(()) => {
            unmount(".", UnmountFlags::DETACH)
                .map_err(|e| Error::chroot(root, format!("unmounting old root: {e}")))?;
            chdir("/").map_err(|e| Error::chroot(root, format!("chdir /: {e}")))
        }
        Err(Errno::INVAL) => {
            chroot(".").map_err(|e| Error::chroot(root, format!("chroot: {e}")))?;
            chdir("/").map_err(|e| Error::chroot(root, format!("chdir /: {e}")))
        }
        Err(e) => Err(Error::chroot(root, format!("pivot_root: {e}"))),
    }
}

/// Check `root`, verify the caller is single-threaded with no open directory fds,
/// chroot into `root`, and change to `/`.
///
/// # Errors
///
/// [`Error::Chroot`] if `root` is not a valid root-owned directory writable only
/// by root, the caller has multiple threads, an inherited fd is a directory, or
/// chroot/chdir fails.
pub fn enter(root: &Path) -> Result<()> {
    let root = NonRootAbsPath::parse(root).map_err(|e| Error::chroot(root, e.to_string()))?;
    let root_path = root.as_path();
    pin_validated_root(root_path)?;
    chroot(".").map_err(|e| Error::chroot(root_path, format!("chroot: {e}")))?;
    chdir("/").map_err(|e| Error::chroot(root_path, format!("chdir /: {e}")))
}

/// The mount attributes for a permission-group bind mount.
///
/// Enforces W^X at the mount layer: `ReadExecute` is `ro,nosuid`, `ReadOnly` is
/// `ro,nosuid,noexec`, and `ReadWrite` is `nosuid,noexec`. Paths outside `/dev`
/// also receive `nodev`. These are applied as the complete set: any of the four
/// the source mount had and this omits is cleared.
#[must_use]
pub(crate) fn bind_mount_attrs(access: Access, is_dev: bool) -> MountAttrFlags {
    let mut attrs = MountAttrFlags::MOUNT_ATTR_NOSUID;
    attrs |= match access {
        Access::ReadOnly => MountAttrFlags::MOUNT_ATTR_RDONLY | MountAttrFlags::MOUNT_ATTR_NOEXEC,
        Access::ReadExecute => MountAttrFlags::MOUNT_ATTR_RDONLY,
        Access::ReadWrite => MountAttrFlags::MOUNT_ATTR_NOEXEC,
    };
    if !is_dev {
        attrs |= MountAttrFlags::MOUNT_ATTR_NODEV;
    }
    attrs
}

/// The `Normal` components of an absolute path validated as [`NonRootAbsPath`].
fn names(path: &Path) -> impl Iterator<Item = &OsStr> {
    path.components().filter_map(|c| match c {
        Component::Normal(name) => Some(name),
        _ => None,
    })
}

/// Open the directory `name` in `parent`, creating it with mode `0755`
/// if it is missing. A symlink is refused: as the last
/// component it fails `O_DIRECTORY` (`ENOTDIR`), as any earlier one
/// `RESOLVE_NO_SYMLINKS` (`ELOOP`).
fn open_or_create_dir(parent: BorrowedFd<'_>, name: &OsStr) -> rustix::io::Result<OwnedFd> {
    let open = || {
        openat2(
            parent,
            name,
            OFlags::DIRECTORY | OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            NO_LINKS | ResolveFlags::BENEATH,
        )
    };
    match open() {
        Err(Errno::NOENT) => match mkdirat(parent, name, Mode::from_raw_mode(0o755)) {
            Ok(()) | Err(Errno::EXIST) => open(),
            Err(e) => Err(e),
        },
        other => other,
    }
}

/// Open the non-directory `name` in `parent` as a mount point, creating an
/// empty file if it is missing. A symlink is refused (`ELOOP`).
fn open_or_create_file(parent: BorrowedFd<'_>, name: &OsStr) -> rustix::io::Result<OwnedFd> {
    // O_PATH without O_NOFOLLOW, so RESOLVE_NO_SYMLINKS refuses a symlink.
    let open = || {
        openat2(
            parent,
            name,
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
            NO_LINKS | ResolveFlags::BENEATH,
        )
    };
    match open() {
        Err(Errno::NOENT) => match openat2(
            parent,
            name,
            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o644),
            NO_LINKS | ResolveFlags::BENEATH,
        ) {
            Ok(file) => Ok(file),
            Err(Errno::EXIST) => open(),
            Err(e) => Err(e),
        },
        other => other,
    }
}

/// The type of the file `fd` refers to; a symlink is refused as `ELOOP`.
fn file_type(fd: BorrowedFd<'_>) -> rustix::io::Result<FileType> {
    match FileType::from_raw_mode(fstat(fd)?.st_mode) {
        FileType::Symlink => Err(Errno::LOOP),
        other => Ok(other),
    }
}

/// Open (creating as needed) every directory of `path` beneath `base`.
fn open_dirs_beneath(base: BorrowedFd<'_>, path: &Path) -> rustix::io::Result<OwnedFd> {
    let mut dir = openat2(
        base,
        ".",
        OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
        NO_LINKS,
    )?;
    for name in names(path) {
        dir = open_or_create_dir(dir.as_fd(), name)?;
    }
    Ok(dir)
}

/// Mount `src` at the same path beneath `rootfs` with [`bind_mount_attrs`].
///
/// Each object is opened once and then used only through its descriptor: the
/// source (no symlinks anywhere in its path), the mount point (looked up one
/// directory at a time from `rootfs`, no symlinks), and a detached,
/// non-recursive clone of the source. The clone gets its final attributes
/// before it is attached, so it never appears with weaker ones, and renaming
/// or replacing any path meanwhile cannot change what is mounted.
fn graft(rootfs: BorrowedFd<'_>, root: &Path, src: &NonRootAbsPath, access: Access) -> Result<()> {
    let src_path = src.as_path();
    let fail = |what: String| Error::chroot(root, what);
    let source = mounts::pin(src_path).map_err(|e| match e {
        Errno::NOENT => fail(format!(
            "{} does not exist: {}",
            src_path.display(),
            io::Error::from(e)
        )),
        Errno::LOOP => fail(format!("{} contains a symlink", src_path.display())),
        e => fail(format!("opening {}: {e}", src_path.display())),
    })?;
    let is_dir = file_type(source.as_fd())
        .map_err(|e| match e {
            Errno::LOOP => fail(format!("{} contains a symlink", src_path.display())),
            e => fail(format!("stat {}: {e}", src_path.display())),
        })?
        .is_dir();

    let mount_point = |e: Errno| {
        let reason = match e {
            Errno::LOOP => "contains a symlink".to_owned(),
            Errno::NOTDIR => "a path component is a symlink or not a directory".to_owned(),
            e => e.to_string(),
        };
        fail(format!("mount point for {}: {reason}", src_path.display()))
    };
    let target = match src_path.parent().zip(src_path.file_name()) {
        Some((parent, leaf)) => {
            let dir = open_dirs_beneath(rootfs, parent).map_err(mount_point)?;
            if is_dir {
                open_or_create_dir(dir.as_fd(), leaf)
            } else {
                open_or_create_file(dir.as_fd(), leaf)
            }
            .map_err(mount_point)?
        }
        None => return Err(fail(format!("{} has no file name", src_path.display()))),
    };
    let target_is_dir = file_type(target.as_fd()).map_err(mount_point)?.is_dir();
    if target_is_dir != is_dir {
        return Err(fail(format!(
            "mount point for {} exists and is a {}",
            src_path.display(),
            if target_is_dir { "directory" } else { "file" }
        )));
    }

    let tree = open_tree(
        &source,
        "",
        OpenTreeFlags::OPEN_TREE_CLONE
            | OpenTreeFlags::OPEN_TREE_CLOEXEC
            | OpenTreeFlags::AT_EMPTY_PATH,
    )
    .map_err(|e| fail(format!("cloning {}: {e}", src_path.display())))?;
    sys::set_mount_attrs(tree.as_fd(), bind_mount_attrs(access, src.is_dev_entry())).map_err(
        |e| {
            fail(format!(
                "setting attributes for {}: {e}",
                src_path.display()
            ))
        },
    )?;
    mounts::attach(tree, target).map_err(|e| fail(format!("mounting {}: {e}", src_path.display())))
}

/// Build on a private mount table. A new mount covers any previous one
/// without detaching a path supplied by the caller.
fn build_rootfs(root: &NonRootAbsPath, plan: &MountPlan) -> Result<OwnedFd> {
    let root_path = root.as_path();
    let fail = |what: String| Error::chroot(root_path, what);
    sys::unshare_mounts().map_err(|e| fail(format!("isolating root mounts: {e}")))?;
    let base = openat2(
        CWD,
        "/",
        OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
        NO_LINKS,
    )
    .map_err(|e| fail(format!("opening /: {e}")))?;
    let mount_point = open_dirs_beneath(base.as_fd(), root_path).map_err(|e| match e {
        Errno::LOOP | Errno::NOTDIR => {
            fail("root must be a directory with no symlink in its path".to_owned())
        }
        e => fail(format!("creating root: {e}")),
    })?;
    drop(base);

    let tmpfs = Filesystem::Root {
        size: plan.tmpfs_size(),
    }
    .create()
    .map_err(|e| fail(format!("creating tmpfs: {e}")))?;
    mounts::attach(&tmpfs, mount_point).map_err(|e| fail(format!("mounting tmpfs: {e}")))?;

    for (path, access) in plan.entries() {
        graft(tmpfs.as_fd(), root_path, path, access)?;
    }

    sys::set_mount_attrs(
        tmpfs.as_fd(),
        MountAttrFlags::MOUNT_ATTR_RDONLY
            | MountAttrFlags::MOUNT_ATTR_NOSUID
            | MountAttrFlags::MOUNT_ATTR_NODEV
            | MountAttrFlags::MOUNT_ATTR_NOEXEC,
    )
    .map_err(|e| fail(format!("making rootfs read-only: {e}")))?;
    Ok(tmpfs)
}

/// Why a directory is not a safe chroot root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RootFault {
    NotADirectory,
    /// Not owned by root, or writable by group or others.
    Shared {
        uid: u32,
        mode: u32,
    },
}

impl fmt::Display for RootFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotADirectory => f.write_str("not a directory"),
            Self::Shared { uid, mode } => write!(
                f,
                "must be owned by root and not group/other-writable (uid {uid}, mode {:o})",
                mode & 0o7777
            ),
        }
    }
}

/// The chroot check's decision: a root directory must be a directory, owned by
/// root, and writable by no one else (no group or other write bit). Pure, so it
/// is tested on its own.
fn root_fault(is_dir: bool, uid: u32, mode: u32) -> Option<RootFault> {
    if !is_dir {
        Some(RootFault::NotADirectory)
    } else if uid != 0 || mode & 0o022 != 0 {
        Some(RootFault::Shared { uid, mode })
    } else {
        None
    }
}

fn open_and_check_root(root: &Path) -> Result<OwnedFd> {
    let fd = openat2(
        CWD,
        root,
        OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        NO_LINKS,
    )
    .map_err(|e| match e {
        Errno::LOOP | Errno::NOTDIR => Error::chroot(root, RootFault::NotADirectory.to_string()),
        other => Error::chroot(root, other.to_string()),
    })?;
    check_root(root, fd.as_fd())?;
    Ok(fd)
}

/// Check the directory `fd` refers to with [`root_fault`].
fn check_root(root: &Path, fd: BorrowedFd<'_>) -> Result<()> {
    let stat = fstat(fd).map_err(|e| Error::chroot(root, e.to_string()))?;
    let is_dir = FileType::from_raw_mode(stat.st_mode).is_dir();
    match root_fault(is_dir, stat.st_uid, stat.st_mode) {
        None => Ok(()),
        Some(fault) => Err(Error::chroot(root, fault.to_string())),
    }
}

fn check_single_threaded(root: &Path) -> Result<()> {
    sys::single_threaded().map_err(|e| Error::chroot(root, e.to_string()))
}

fn check_inherited_fds(root: &Path) -> Result<()> {
    let fd_dir = Path::new("/proc/self/fd");
    // Collect first: the handle used for listing is itself a directory fd, and its
    // number stops resolving once the listing is closed.
    let fds = std::fs::read_dir(fd_dir)
        .and_then(|entries| {
            entries
                .map(|e| e.map(|e| e.file_name()))
                .collect::<std::result::Result<Vec<OsString>, _>>()
        })
        .map_err(|e| Error::chroot(root, format!("listing {}: {e}", fd_dir.display())))?;

    for fd in fds {
        let path = fd_dir.join(&fd);
        match std::fs::metadata(&path) {
            Ok(meta) if meta.is_dir() => {
                let target = std::fs::read_link(&path).unwrap_or_default();
                return Err(Error::chroot(
                    root,
                    format!(
                        "inherited fd {} is a directory ({}); refusing to chroot",
                        fd.to_string_lossy(),
                        target.display()
                    ),
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // Expected for the closed read_dir handle collected above.
            }
            Err(e) => {
                return Err(Error::chroot(
                    root,
                    format!("inspecting inherited fd {}: {e}", fd.to_string_lossy()),
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
