// SPDX-License-Identifier: Apache-2.0

//! Credential, capability, securebits, and `no_new_privs` setup.
//!
//! Replaces `util-linux` `setpriv` inside `billet` via `rustix::thread`,
//! allowing one process to drop UID/GID/supplementary groups, bound and set
//! Linux capabilities (including ambient capabilities across `execve`), lock
//! `securebits`, and arm `PR_SET_NO_NEW_PRIVS` immediately after building the
//! mount permission group and before applying Landlock and seccomp.

use rustix::io::Errno;
use rustix::process::{Gid, Uid};
use rustix::thread::{
    CapabilitiesSecureBits, CapabilitySet, CapabilitySets, capabilities, capabilities_secure_bits,
    clear_ambient_capability_set, configure_capability_in_ambient_set,
    remove_capability_from_bounding_set, set_capabilities, set_capabilities_secure_bits,
    set_keep_capabilities, set_no_new_privs, set_thread_groups, set_thread_res_gid,
    set_thread_res_uid,
};

use crate::Restriction;
use crate::error::{Error, Result};

/// Validate a raw Linux UID/GID (`u32::MAX` is reserved by `setresuid`/`setresgid`).
#[must_use]
pub const fn is_valid_id(id: u32) -> bool {
    id != u32::MAX
}

/// Parse a Linux capability name (case-insensitive, with optional `cap_` prefix).
#[must_use]
pub fn parse_capability(name: &str) -> Option<CapabilitySet> {
    let upper = name.to_ascii_uppercase();
    CapabilitySet::from_name(upper.strip_prefix("CAP_").unwrap_or(&upper))
}

/// Parse a Linux `securebits` flag name (case-insensitive, optional `secbit_` prefix).
#[must_use]
pub fn parse_securebit(name: &str) -> Option<CapabilitiesSecureBits> {
    let upper = name.to_ascii_uppercase();
    let short = upper.strip_prefix("SECBIT_").unwrap_or(&upper);
    // The kernel spells the first pair SECBIT_NOROOT and SECBIT_NOROOT_LOCKED.
    match short.strip_prefix("NOROOT") {
        Some(rest) => CapabilitiesSecureBits::from_name(&format!("NO_ROOT{rest}")),
        None => CapabilitiesSecureBits::from_name(short),
    }
}

/// Process credentials and capability bounds applied before `execve`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    /// User ID to switch to. `None` keeps the current one.
    pub uid: Option<u32>,
    /// Group ID to switch to. `None` keeps the current one.
    pub gid: Option<u32>,
    /// Drop all supplementary groups.
    pub clear_groups: bool,
    /// Capabilities the service may hold. All others are dropped.
    pub caps: CapabilitySet,
    /// Securebits added to the current ones.
    pub securebits: CapabilitiesSecureBits,
    /// Set `no_new_privs`.
    pub no_new_privs: bool,
}

fn failed(what: &str, err: impl std::fmt::Display) -> Error {
    Error::creds(format!("{what}: {err}"))
}

/// Refuse a spec that would leave the daemon with a root launcher's identity
/// without saying so. `root` is whether billet holds UID 0 (see
/// [`launched_as_root`]). A spec says so by setting both `creds.uid` and
/// `creds.gid`, or with `allowRoot`. Spec validation already requires
/// `allowRoot` for `creds.uid` 0, so `allowRoot` marks every root daemon.
///
/// # Errors
///
/// [`Error::Creds`] when `root` and the spec does neither.
pub fn require_identity(policy: Option<&Policy>, allow_root: bool, root: bool) -> Result<()> {
    let chosen = policy.is_some_and(|p| p.uid.is_some() && p.gid.is_some());
    if root && !chosen && !allow_root {
        return Err(Error::creds(
            "billet holds UID 0, so the spec must set creds.uid and creds.gid to the \
             daemon's account, or set allowRoot to run it as root",
        ));
    }
    Ok(())
}

/// Refuse `billet ns` as root unless `allow_root` confirms that the command
/// runs with billet's own identity.
///
/// # Errors
///
/// [`Error::Creds`] when `root` and not `allow_root`.
pub fn require_root_opt_in(allow_root: bool, root: bool) -> Result<()> {
    if root && !allow_root {
        return Err(Error::creds(
            "billet holds UID 0, so the command would run as root: pass --allow-root to \
             confirm, or use a spec whose creds choose the daemon's account",
        ));
    }
    Ok(())
}

/// Whether this process's real, effective or saved UID is 0.
#[must_use]
pub fn launched_as_root() -> bool {
    crate::sys::holds_root_uid()
}

/// The capabilities the namespace's PID 1 keeps once the daemon is running:
/// only `CAP_KILL`, to relay signals to a daemon under another UID.
pub const INIT_CAPS: CapabilitySet = CapabilitySet::KILL;

/// Reduce the calling PID 1 to [`INIT_CAPS`] after it has started the daemon:
/// effective and permitted hold at most `CAP_KILL`, inheritable and ambient
/// are empty, the bounding set is `CAP_KILL` when the caller can narrow it,
/// and `no_new_privs` is set. A permitted set cannot grow again, so the
/// reduction is irreversible.
///
/// The UIDs and GIDs stay as they are. Linux clears `PR_SET_PDEATHSIG` when
/// the effective or filesystem UID or GID changes, or when the permitted set
/// gains a capability, but not when it shrinks. So the death signal that
/// stops PID 1 with the outer launcher stays armed. Steps that need a
/// capability the caller lacks are skipped; nothing here can add one.
///
/// # Errors
///
/// [`Error::Creds`] if the kernel refuses a reduction.
pub fn reduce_init() -> Result<()> {
    let current = capabilities(None).map_err(|e| failed("reading current capabilities", e))?;
    if current.effective.contains(CapabilitySet::SETPCAP) {
        for (name, cap) in CapabilitySet::all().iter_names() {
            if !INIT_CAPS.contains(cap) {
                match remove_capability_from_bounding_set(cap) {
                    Ok(()) | Err(Errno::INVAL) => {}
                    Err(e) => {
                        return Err(failed(&format!("dropping CAP_{name} from bounding set"), e));
                    }
                }
            }
        }
    }
    if current.effective.contains(CapabilitySet::SETGID) {
        set_thread_groups(&[]).map_err(|e| failed("clearing supplementary groups", e))?;
    }
    clear_ambient_capability_set().map_err(|e| failed("clearing ambient capabilities", e))?;
    let kept = current.permitted & INIT_CAPS;
    set_capabilities(
        None,
        CapabilitySets {
            effective: kept,
            permitted: kept,
            inheritable: CapabilitySet::empty(),
        },
    )
    .map_err(|e| failed("reducing init capabilities", e))?;
    set_no_new_privs(true).map_err(|e| failed("enabling no_new_privs", e))
}

impl Restriction for Policy {
    /// Enforce UID/GID, bounding/inheritable/permitted/effective/ambient capabilities,
    /// securebits, and `no_new_privs` in strict `capabilities(7)` order.
    fn apply(&self) -> Result<()> {
        if self.uid.is_some_and(|u| !is_valid_id(u)) {
            return Err(Error::creds("invalid uid u32::MAX"));
        }
        if self.gid.is_some_and(|g| !is_valid_id(g)) {
            return Err(Error::creds("invalid gid u32::MAX"));
        }

        // 1. Tighten bounding set before dropping CAP_SETPCAP.
        // Ignore EINVAL for capability numbers above the running kernel's CAP_LAST_CAP.
        for (name, cap) in CapabilitySet::all().iter_names() {
            if !self.caps.contains(cap) {
                match remove_capability_from_bounding_set(cap) {
                    Ok(()) | Err(Errno::INVAL) => {}
                    Err(e) => {
                        return Err(failed(&format!("dropping CAP_{name} from bounding set"), e));
                    }
                }
            }
        }

        // 2. Drop supplementary groups and primary GID while privileged.
        if self.clear_groups {
            set_thread_groups(&[]).map_err(|e| failed("clearing supplementary groups", e))?;
        }
        if let Some(gid) = self.gid {
            let gid = Gid::from_raw(gid);
            set_thread_res_gid(gid, gid, gid).map_err(|e| failed("setting gid", e))?;
        }

        // 3. Retain permitted capabilities across setresuid(non-zero) when caps are needed,
        // and place requested capabilities into inheritable BEFORE losing CAP_SETPCAP.
        let keep_caps = self.uid.is_some() && !self.caps.is_empty();
        if keep_caps {
            set_keep_capabilities(true).map_err(|e| failed("enabling keep_caps", e))?;
        }
        let current = capabilities(None).map_err(|e| failed("reading current capabilities", e))?;
        set_capabilities(
            None,
            CapabilitySets {
                effective: current.effective,
                permitted: current.permitted,
                inheritable: self.caps,
            },
        )
        .map_err(|e| failed("setting inheritable capabilities", e))?;

        if !self.securebits.is_empty() {
            let cur_bits =
                capabilities_secure_bits().map_err(|e| failed("reading securebits", e))?;
            set_capabilities_secure_bits(cur_bits | self.securebits)
                .map_err(|e| failed("setting securebits", e))?;
        }

        // 4. Switch UID, then clamp permitted/effective/inheritable sets to `self.caps`.
        if let Some(uid) = self.uid {
            let uid = Uid::from_raw(uid);
            set_thread_res_uid(uid, uid, uid).map_err(|e| failed("setting uid", e))?;
        }
        set_capabilities(
            None,
            CapabilitySets {
                effective: self.caps,
                permitted: self.caps,
                inheritable: self.caps,
            },
        )
        .map_err(|e| failed("setting final capabilities", e))?;
        if keep_caps {
            set_keep_capabilities(false).map_err(|e| failed("clearing keep_caps", e))?;
        }

        // 5. Reset ambient set and raise only allowed caps so they survive execve.
        clear_ambient_capability_set().map_err(|e| failed("clearing ambient capabilities", e))?;
        for (name, cap) in CapabilitySet::all().iter_names() {
            if self.caps.contains(cap) {
                configure_capability_in_ambient_set(cap, true)
                    .map_err(|e| failed(&format!("raising ambient CAP_{name}"), e))?;
            }
        }

        if self.no_new_privs {
            set_no_new_privs(true).map_err(|e| failed("enabling no_new_privs", e))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
