// SPDX-License-Identifier: Apache-2.0

//! Landlock: deny-by-default filesystem rights, a TCP port allowlist, and scopes.

use std::os::fd::AsFd;
use std::path::PathBuf;

use crate::error::{Error, Result};
use crate::{Restriction, sys};

// Linux UAPI, include/uapi/linux/landlock.h. ABI 4 handles bits 0..=14,
// including all the creation rights we intentionally never grant.
const EXECUTE: u64 = 1;
const WRITE_FILE: u64 = 1 << 1;
const READ_FILE: u64 = 1 << 2;
const READ_DIR: u64 = 1 << 3;
const REMOVE_DIR: u64 = 1 << 4;
const REMOVE_FILE: u64 = 1 << 5;
const MAKE_DIR: u64 = 1 << 7;
const MAKE_REG: u64 = 1 << 8;
const MAKE_SOCK: u64 = 1 << 9;
const REFER: u64 = 1 << 13;
const TRUNCATE: u64 = 1 << 14;
const IOCTL_DEV: u64 = 1 << 15;
const RESOLVE_UNIX: u64 = 1 << 16;
const BIND_TCP: u64 = 1;
const CONNECT_TCP: u64 = 2;
const BIND_UDP: u64 = 4;
const CONNECT_SEND_UDP: u64 = 8;
const ABSTRACT_UNIX_SOCKET: u64 = 1;
const SIGNAL: u64 = 2;

/// Query the running kernel without creating or enforcing any rules.
///
/// # Errors
/// Returns the kernel error if Landlock is missing or disabled.
pub fn kernel_abi() -> std::io::Result<i64> {
    sys::landlock_version()
}

/// Select only features the running kernel advertises. Never retry failed
/// enforcement with weaker rights.
fn select_abi(version: i64, allow_abi4: bool) -> Option<i64> {
    match version {
        6.. => Some(6),
        4 | 5 if allow_abi4 => Some(version),
        _ => None,
    }
}

/// The rights granted beneath one path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// `"ro"`: read files and list directories.
    ReadOnly,
    /// `"rx"`: read plus execute, for code.
    ReadExecute,
    /// `"rw"`: read, write, and create or remove entries in directories.
    ReadWrite,
}

impl Access {
    fn rights(self, is_dir: bool) -> u64 {
        let mut rights = READ_FILE;
        if is_dir {
            rights |= READ_DIR;
        }
        match self {
            Self::ReadOnly => rights,
            Self::ReadExecute => rights | EXECUTE,
            Self::ReadWrite if is_dir => {
                rights
                    | WRITE_FILE
                    | TRUNCATE
                    | MAKE_REG
                    | MAKE_DIR
                    | MAKE_SOCK
                    | REMOVE_FILE
                    | REMOVE_DIR
                    | REFER
            }
            Self::ReadWrite => rights | WRITE_FILE | TRUNCATE,
        }
    }
}

/// One path and the rights granted beneath it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    /// File or directory the grant covers.
    pub path: PathBuf,
    /// Access allowed there.
    pub access: Access,
    /// Also allow device `ioctl` calls.
    pub ioctl: bool,
}

impl Grant {
    fn rights(&self, is_dir: bool, abi: i64) -> u64 {
        let base = self.access.rights(is_dir);
        if self.ioctl && abi >= 5 {
            base | IOCTL_DEV
        } else {
            base
        }
    }

    fn add(&self, ruleset: &sys::Ruleset, abi: i64) -> Result<()> {
        let path_error = |source| Error::LandlockPath {
            path: self.path.clone(),
            source,
        };
        // One O_PATH descriptor serves both the type check and the rule, so the
        // path cannot be swapped between them.
        let file = crate::mounts::pin(&self.path).map_err(|e| path_error(e.into()))?;
        let is_dir = file.metadata().map_err(path_error)?.is_dir();
        ruleset
            .path(file.as_fd(), self.rights(is_dir, abi))
            .map_err(path_error)
    }
}

/// The Landlock layer: filesystem grants, TCP port allowlists, and scopes.
#[derive(Clone, Copy, Debug)]
pub struct Policy<'a> {
    /// Accept Landlock ABI 4, which lacks scopes, instead of requiring ABI 6.
    pub allow_abi4: bool,
    /// Capabilities that may be used, as a bit mask. `None` leaves them
    /// unrestricted; otherwise needs ABI 12.
    pub allowed_capabilities: Option<u64>,
    /// Namespace types that may be used, as `CLONE_NEW*` flags. `None` leaves
    /// them unrestricted; otherwise needs ABI 12.
    pub allowed_namespaces: Option<u64>,
    /// Unix socket paths that may be connected to. `None` leaves them
    /// unrestricted; otherwise needs ABI 9.
    pub resolve_unix: Option<&'a [PathBuf]>,
    /// UDP ports that may be bound. `None` leaves them unrestricted; otherwise
    /// needs ABI 10.
    pub bind_udp: Option<&'a [u16]>,
    /// UDP ports that may be sent to. `None` leaves them unrestricted;
    /// otherwise needs ABI 10.
    pub connect_send_udp: Option<&'a [u16]>,
    /// Paths the service may use. All others are denied.
    pub grants: &'a [Grant],
    /// TCP ports that may be bound. All others are denied.
    pub bind_tcp: &'a [u16],
    /// TCP ports that may be connected to. All others are denied.
    pub connect_tcp: &'a [u16],
}

impl Restriction for Policy<'_> {
    /// Restrict the calling thread (and its future exec). Also sets
    /// `no_new_privs`, which seccomp needs, and fails if it did not take.
    ///
    /// Errors: [`Error::LandlockPath`] if a granted path cannot be opened,
    /// [`Error::Landlock`] if the kernel lacks ABI v4 access rights or v6 scopes, and
    /// [`Error::LandlockPartial`] if the policy is not fully enforced.
    fn apply(&self) -> Result<()> {
        let version = kernel_abi().map_err(|e| Error::LandlockPartial(e.to_string()))?;
        let abi = select_abi(version, self.allow_abi4)
            .ok_or_else(|| Error::LandlockPartial(format!("unsupported ABI {version}")))?;
        if abi < 6 {
            eprintln!(
                "billet: using Landlock ABI {version} without scopes{}",
                if abi == 4 {
                    " or device ioctl restrictions"
                } else {
                    ""
                }
            );
        }
        let udp = self.bind_udp.is_some() || self.connect_send_udp.is_some();
        let (fs, net, scopes) = handled_rights(abi, version, self.resolve_unix.is_some(), udp)?;
        let permissions = [
            (sys::Permission::Namespace, self.allowed_namespaces),
            (sys::Permission::Capability, self.allowed_capabilities),
        ];
        let handled = handled_permissions(version, &permissions)?;
        let ruleset =
            sys::Ruleset::create(version, fs, net, scopes, handled).map_err(Error::Landlock)?;
        for (kind, allowed) in permissions {
            if let Some(bits) = allowed {
                ruleset.permission(kind, bits).map_err(Error::Landlock)?;
            }
        }
        for grant in self.grants {
            grant.add(&ruleset, abi)?;
        }
        for path in self.resolve_unix.unwrap_or_default() {
            let fail = |source| Error::LandlockPath {
                path: path.clone(),
                source,
            };
            let file = crate::mounts::pin(path).map_err(|e| fail(e.into()))?;
            ruleset.path(file.as_fd(), RESOLVE_UNIX).map_err(fail)?;
        }
        for (ports, right) in [
            (self.bind_tcp, BIND_TCP),
            (self.connect_tcp, CONNECT_TCP),
            (self.bind_udp.unwrap_or_default(), BIND_UDP),
            (self.connect_send_udp.unwrap_or_default(), CONNECT_SEND_UDP),
        ] {
            for &port in ports {
                ruleset.port(port, right).map_err(Error::Landlock)?;
            }
        }
        ruleset.restrict(version).map_err(Error::Landlock)
    }
}

// A present but empty category is still handled. In that case the
// ruleset denies all members, and no individual rule needs to be added.
fn handled_permissions(
    version: i64,
    permissions: &[(sys::Permission, Option<u64>)],
) -> Result<u64> {
    let mut mask = 0;
    for &(kind, allowed) in permissions {
        if allowed.is_some() {
            mask |= kind.mask();
        }
    }
    if mask != 0 && version < 12 {
        return Err(Error::LandlockPartial(
            "namespace and capability controls require ABI 12".into(),
        ));
    }
    Ok(mask)
}

fn handled_rights(abi: i64, version: i64, unix: bool, udp: bool) -> Result<(u64, u64, u64)> {
    let mut fs = IOCTL_DEV - 1;
    if abi >= 5 {
        fs |= IOCTL_DEV;
    }
    if unix {
        if version < 9 {
            return Err(Error::LandlockPartial("resolveUnix requires ABI 9".into()));
        }
        fs |= RESOLVE_UNIX;
    }
    let mut net = BIND_TCP | CONNECT_TCP;
    if udp {
        if version < 10 {
            return Err(Error::LandlockPartial("UDP controls require ABI 10".into()));
        }
        net |= BIND_UDP | CONNECT_SEND_UDP;
    }
    let scopes = if abi >= 6 {
        ABSTRACT_UNIX_SOCKET | SIGNAL
    } else {
        0
    };
    Ok((fs, net, scopes))
}

#[cfg(test)]
mod tests;
