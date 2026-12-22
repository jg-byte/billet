// SPDX-License-Identifier: Apache-2.0

//! Resolve once, configure detached mounts, and attach them by descriptor.

use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
use rustix::io::{Errno, Result};
use rustix::mount::{
    FsMountFlags, FsOpenFlags, MountAttrFlags, MoveMountFlags, fsconfig_create,
    fsconfig_set_string, fsmount, fsopen, move_mount,
};

pub(crate) const NO_LINKS: ResolveFlags =
    ResolveFlags::NO_SYMLINKS.union(ResolveFlags::NO_MAGICLINKS);

/// With `O_PATH`, adding `O_NOFOLLOW` would open a trailing symlink itself.
pub(crate) fn pin(path: &Path) -> Result<std::fs::File> {
    loop {
        match openat2(
            CWD,
            path,
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
            NO_LINKS,
        ) {
            Err(Errno::INTR) => {}
            result => return result.map(Into::into),
        }
    }
}

/// Each filesystem has a fixed security policy. Only the size of a built
/// root is configurable. Its final read-only flag is applied after grafting.
pub(crate) enum Filesystem {
    Proc,
    Temporary,
    Root { size: u64 },
}

impl Filesystem {
    pub(crate) fn create(self) -> Result<OwnedFd> {
        let kind = match self {
            Self::Proc => "proc",
            Self::Temporary | Self::Root { .. } => "tmpfs",
        };
        let fs = fsopen(kind, FsOpenFlags::FSOPEN_CLOEXEC)?;
        let mut attrs = MountAttrFlags::MOUNT_ATTR_NOSUID | MountAttrFlags::MOUNT_ATTR_NODEV;
        match self {
            Self::Proc => attrs |= MountAttrFlags::MOUNT_ATTR_NOEXEC,
            Self::Temporary => fsconfig_set_string(&fs, "mode", "1777")?,
            Self::Root { size } => {
                fsconfig_set_string(&fs, "source", "billet")?;
                fsconfig_set_string(&fs, "mode", "0755")?;
                fsconfig_set_string(&fs, "size", size.to_string())?;
                attrs |= MountAttrFlags::MOUNT_ATTR_NOEXEC;
            }
        }
        fsconfig_create(&fs)?;
        fsmount(&fs, FsMountFlags::FSMOUNT_CLOEXEC, attrs)
    }
}

pub(crate) fn attach(tree: impl AsFd, target: impl AsFd) -> Result<()> {
    move_mount(
        tree,
        "",
        target,
        "",
        MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
    )
}

#[cfg(test)]
mod tests;
