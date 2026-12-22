// SPDX-License-Identifier: Apache-2.0

//! OCI runtime-spec `linux.seccomp` parsing and strict per-ABI resolution.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::BufReader;
use std::path::Path;

use serde::Deserialize;

use super::filter::{Abi, Action, Cond, Fault, Op, Resolved, Rule};
use super::{Arch, never_on};
use crate::error::{Error, Result};

/// OCI runtime-spec `linux.seccomp` profile.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LinuxSeccomp {
    /// `defaultAction`: action for syscalls that no rule matches.
    pub default_action: LinuxSeccompAction,
    /// `defaultErrnoRet`: error number for a default action of
    /// `SCMP_ACT_ERRNO`.
    #[serde(default)]
    pub default_errno_ret: Option<u32>,
    /// `architectures`: architectures the profile is for.
    #[serde(default)]
    pub architectures: Option<Vec<String>>,
    /// `flags`: filter flags. Billet refuses any.
    #[serde(default)]
    pub flags: Option<Vec<String>>,
    /// `listenerPath`: socket of a notification listener. Billet refuses it.
    #[serde(default)]
    pub listener_path: Option<String>,
    /// `listenerMetadata`: data for a notification listener. Billet refuses it.
    #[serde(default)]
    pub listener_metadata: Option<String>,
    /// `syscalls`: rules for named syscalls.
    #[serde(default)]
    pub syscalls: Option<Vec<LinuxSyscall>>,
}

/// One syscall rule entry in an OCI seccomp profile.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LinuxSyscall {
    /// `names`: syscalls the rule is for.
    pub names: Vec<String>,
    /// `action`: what to do when the rule matches.
    pub action: LinuxSeccompAction,
    /// `errnoRet`: error number, or the value given to a tracer.
    #[serde(default)]
    pub errno_ret: Option<u32>,
    /// `args`: argument comparisons that must all hold.
    #[serde(default)]
    pub args: Option<Vec<LinuxSeccompArg>>,
}

/// One argument comparison in an OCI seccomp syscall rule.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LinuxSeccompArg {
    /// `index`: the argument, from 0 to 5.
    pub index: usize,
    /// `value`: value to compare with, or the mask for `SCMP_CMP_MASKED_EQ`.
    pub value: u64,
    /// `valueTwo`: value the masked argument must equal, for
    /// `SCMP_CMP_MASKED_EQ`.
    #[serde(default)]
    pub value_two: Option<u64>,
    /// `op`: the comparison.
    pub op: LinuxSeccompOperator,
}

/// OCI seccomp action (`SCMP_ACT_*`).
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LinuxSeccompAction {
    /// `SCMP_ACT_KILL`: the same as `SCMP_ACT_KILL_THREAD`.
    ScmpActKill,
    /// `SCMP_ACT_KILL_PROCESS`: kill the process.
    ScmpActKillProcess,
    /// `SCMP_ACT_KILL_THREAD`: kill the calling thread.
    ScmpActKillThread,
    /// `SCMP_ACT_TRAP`: send the thread `SIGSYS`.
    ScmpActTrap,
    /// `SCMP_ACT_ERRNO`: fail the call with an error number.
    ScmpActErrno,
    /// `SCMP_ACT_TRACE`: hand the call to a tracer.
    ScmpActTrace,
    /// `SCMP_ACT_ALLOW`: let the call run.
    ScmpActAllow,
    /// `SCMP_ACT_LOG`: let the call run and log it.
    ScmpActLog,
    /// `SCMP_ACT_NOTIFY`: ask a listener. Billet refuses it.
    ScmpActNotify,
}

/// OCI seccomp argument comparison operator (`SCMP_CMP_*`).
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LinuxSeccompOperator {
    /// `SCMP_CMP_NE`: not equal.
    ScmpCmpNe,
    /// `SCMP_CMP_LT`: less than.
    ScmpCmpLt,
    /// `SCMP_CMP_LE`: less than or equal.
    ScmpCmpLe,
    /// `SCMP_CMP_EQ`: equal.
    ScmpCmpEq,
    /// `SCMP_CMP_GE`: greater than or equal.
    ScmpCmpGe,
    /// `SCMP_CMP_GT`: greater than.
    ScmpCmpGt,
    /// `SCMP_CMP_MASKED_EQ`: equal after applying a mask.
    ScmpCmpMaskedEq,
}

/// The largest errno the kernel returns (`MAX_ERRNO`).
const MAX_ERRNO: u32 = 4095;
/// Maximum 16-bit data payload carried by `SECCOMP_RET_TRACE`.
const MAX_TRACE_DATA: u32 = 65_535;

/// A profile resolved and checked for one ABI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    /// The profile in numeric form.
    pub resolved: Resolved,
    /// The name each resolved syscall number came from, for reports.
    pub names: BTreeMap<i32, String>,
}

impl Checked {
    /// The names of the syscalls some rule permits (allows, logs or traces),
    /// sorted.
    #[must_use]
    pub fn permitted(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self
            .resolved
            .rules
            .iter()
            .filter(|(action, _)| action.permits())
            .filter_map(|(_, rule)| self.names.get(&rule.nr).map(String::as_str))
            .collect();
        names.sort_unstable();
        names.dedup();
        names
    }
}

/// Load the profile at `path` and resolve it for `abi`.
///
/// # Errors
///
/// [`Error::SeccompProfile`] if the file cannot be read or parsed, or the profile
/// cannot be enforced exactly as written (see [`resolve`]).
pub fn load(path: &Path, abi: Abi) -> Result<Checked> {
    let fail = |reason: String| Error::SeccompProfile {
        path: path.to_owned(),
        reason,
    };
    let file = File::open(path).map_err(|e| fail(e.to_string()))?;
    let profile: LinuxSeccomp =
        serde_json::from_reader(BufReader::new(file)).map_err(|e| fail(e.to_string()))?;
    resolve(&profile, abi).map_err(fail)
}

/// Resolve `profile` for `abi`: syscall names to numbers, OCI actions and
/// operators to ours, then [`Resolved::check`] using [`never_on`]`(abi.arch)`.
///
/// # Errors
///
/// Returns a human-readable reason if `profile` fails [`resolve_with_never`].
pub fn resolve(profile: &LinuxSeccomp, abi: Abi) -> std::result::Result<Checked, String> {
    resolve_with_never(profile, abi, &never_on(abi.arch))
}

/// Resolve `profile` for `abi` with an explicit forbidden-syscall list `never`.
///
/// # Errors
///
/// A reason, if the profile:
/// * is not for `abi`'s architecture, or uses filter flags or `SCMP_ACT_NOTIFY`
///   (a listener), which billet does not support;
/// * names a syscall no supported architecture has (a typo); one that only the
///   other architecture has is skipped, so a shared profile can list both;
/// * has a malformed argument (index over 5, `MASKED_EQ` without `valueTwo`, a
///   non-zero `valueTwo` elsewhere), an errno over `MAX_ERRNO`, or trace data
///   over `u16::MAX`;
/// * fails [`Resolved::check`]: allows by default, gives a syscall two different non-allow
///   actions, or permits a syscall in `never`.
pub fn resolve_with_never(
    profile: &LinuxSeccomp,
    abi: Abi,
    never: &[i32],
) -> std::result::Result<Checked, String> {
    check_architectures(profile, abi)?;
    if profile
        .flags
        .as_ref()
        .is_some_and(|flags| !flags.is_empty())
    {
        return Err("filter flags are not supported".to_owned());
    }
    if profile.listener_path.is_some() || profile.listener_metadata.is_some() {
        return Err("SCMP_ACT_NOTIFY listeners are not supported".to_owned());
    }

    let default = action(profile.default_action, profile.default_errno_ret)
        .map_err(|e| format!("defaultAction: {e}"))?;
    let mut rules = Vec::new();
    let mut names = BTreeMap::new();
    for (index, entry) in profile.syscalls.iter().flatten().enumerate() {
        let context = |e: String| format!("syscalls[{index}]: {e}");
        if entry.names.is_empty() {
            return Err(context("no syscall names".to_owned()));
        }
        let action = action(entry.action, entry.errno_ret).map_err(|e| context(e.to_string()))?;
        let conds = entry
            .args
            .iter()
            .flatten()
            .map(cond)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(context)?;
        for name in &entry.names {
            match abi.arch.resolve(name) {
                Some(nr) => {
                    names.insert(nr, name.clone());
                    rules.push((
                        action,
                        Rule {
                            nr,
                            conds: conds.clone(),
                        },
                    ));
                }
                None if Arch::ALL.iter().any(|other| other.resolve(name).is_some()) => {}
                None => return Err(context(format!("unknown syscall {name:?}"))),
            }
        }
    }

    let resolved = Resolved { default, rules };
    let name = |nr: i32| names.get(&nr).cloned().unwrap_or_else(|| nr.to_string());
    resolved.check(never).map_err(|fault| match fault {
        Fault::AllowByDefault => {
            format!("defaultAction {default:?} makes a denylist, billet needs an allowlist")
        }
        Fault::ConflictingActions(nr) => {
            format!("{} has two different non-allow actions", name(nr))
        }
        Fault::Forbidden(nr) => format!("{} may never be permitted", name(nr)),
    })?;
    Ok(Checked { resolved, names })
}

fn check_architectures(profile: &LinuxSeccomp, abi: Abi) -> std::result::Result<(), String> {
    let ours = match abi.arch {
        Arch::Aarch64 => "SCMP_ARCH_AARCH64",
        Arch::X86_64 => "SCMP_ARCH_X86_64",
    };
    match &profile.architectures {
        Some(list)
            if !list.is_empty() && !list.iter().any(|a| a == "SCMP_ARCH_NATIVE" || a == ours) =>
        {
            Err(format!("profile is not for {}", abi.arch.name()))
        }
        _ => Ok(()),
    }
}

/// Structured translation error (no `format!` allocation on the logic path).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TranslateError {
    ErrnoOverMax(u32),
    TraceDataOverMax(u32),
    UnexpectedErrnoRet(&'static str),
    NotifyUnsupported,
    ArgIndexOverMax(usize),
    MaskedEqNeedsValueTwo,
    UnexpectedValueTwo(LinuxSeccompOperator),
}

impl std::fmt::Display for TranslateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::ErrnoOverMax(v) => write!(f, "errno {v} is over {MAX_ERRNO}"),
            Self::TraceDataOverMax(v) => write!(f, "trace data {v} is over {MAX_TRACE_DATA}"),
            Self::UnexpectedErrnoRet(name) => write!(f, "errnoRet given for {name}"),
            Self::NotifyUnsupported => f.write_str("SCMP_ACT_NOTIFY is not supported"),
            Self::ArgIndexOverMax(i) => write!(f, "argument index {i} is over 5"),
            Self::MaskedEqNeedsValueTwo => f.write_str("SCMP_CMP_MASKED_EQ needs valueTwo"),
            Self::UnexpectedValueTwo(op) => {
                write!(
                    f,
                    "valueTwo is only meaningful for SCMP_CMP_MASKED_EQ, not {op:?}"
                )
            }
        }
    }
}

fn errno(value: u32) -> std::result::Result<u32, TranslateError> {
    if value <= MAX_ERRNO {
        Ok(value)
    } else {
        Err(TranslateError::ErrnoOverMax(value))
    }
}

fn trace_data(value: u32) -> std::result::Result<u32, TranslateError> {
    if value <= MAX_TRACE_DATA {
        Ok(value)
    } else {
        Err(TranslateError::TraceDataOverMax(value))
    }
}

/// An OCI action and its `errnoRet`, as ours. `SCMP_ACT_KILL` is libseccomp's
/// legacy name for killing the thread.
fn action(
    action: LinuxSeccompAction,
    ret: Option<u32>,
) -> std::result::Result<Action, TranslateError> {
    use LinuxSeccompAction as A;
    let unused = |name: &'static str| match ret {
        None => Ok(()),
        Some(_) => Err(TranslateError::UnexpectedErrnoRet(name)),
    };
    Ok(match action {
        A::ScmpActErrno => Action::Errno(errno(ret.unwrap_or(libc::EPERM.unsigned_abs()))?),
        A::ScmpActTrace => Action::Trace(trace_data(ret.unwrap_or(0))?),
        A::ScmpActKill | A::ScmpActKillThread => {
            unused("a kill action")?;
            Action::KillThread
        }
        A::ScmpActKillProcess => {
            unused("SCMP_ACT_KILL_PROCESS")?;
            Action::KillProcess
        }
        A::ScmpActTrap => {
            unused("SCMP_ACT_TRAP")?;
            Action::Trap
        }
        A::ScmpActLog => {
            unused("SCMP_ACT_LOG")?;
            Action::Log
        }
        A::ScmpActAllow => {
            unused("SCMP_ACT_ALLOW")?;
            Action::Allow
        }
        A::ScmpActNotify => return Err(TranslateError::NotifyUnsupported),
    })
}

fn cond_parts(
    raw_index: usize,
    raw_op: LinuxSeccompOperator,
    raw_value: u64,
    value_two: Option<u64>,
) -> std::result::Result<Cond, TranslateError> {
    use LinuxSeccompOperator as O;
    let index = u8::try_from(raw_index)
        .ok()
        .filter(|&i| i < 6)
        .ok_or(TranslateError::ArgIndexOverMax(raw_index))?;
    let (op, value) = match raw_op {
        O::ScmpCmpMaskedEq => {
            let expected = value_two.ok_or(TranslateError::MaskedEqNeedsValueTwo)?;
            (Op::MaskedEq { mask: raw_value }, expected)
        }
        other => {
            if value_two.is_some_and(|v| v != 0) {
                return Err(TranslateError::UnexpectedValueTwo(other));
            }
            let op = match other {
                O::ScmpCmpNe => Op::Ne,
                O::ScmpCmpLt => Op::Lt,
                O::ScmpCmpLe => Op::Le,
                O::ScmpCmpEq => Op::Eq,
                O::ScmpCmpGe => Op::Ge,
                O::ScmpCmpGt => Op::Gt,
                O::ScmpCmpMaskedEq => unreachable!("handled above"),
            };
            (op, raw_value)
        }
    };
    Ok(Cond {
        arg: index,
        op,
        value,
    })
}

/// An OCI argument comparison as ours. `MASKED_EQ` takes the mask in `value` and the
/// expected value in `valueTwo`, as libseccomp does.
fn cond(arg: &LinuxSeccompArg) -> std::result::Result<Cond, String> {
    cond_parts(arg.index, arg.op, arg.value, arg.value_two).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests;
