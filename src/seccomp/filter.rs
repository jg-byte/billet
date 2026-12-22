// SPDX-License-Identifier: Apache-2.0

//! From a resolved OCI seccomp profile to seccompiler filters: our translation.
//!
//! A profile is resolved (see `profile`) into numeric [`Resolved`] form. [`plan`]
//! turns that into [`Spec`]s, one seccompiler filter each, so that the kernel's
//! combination of them means exactly what the profile means; `Spec::to_bpf` is the
//! only place seccompiler is called. Kani checks `filter_groups` for bounded
//! profiles that [`check`] accepts; unit tests check [`plan`] and [`check`]
//! exhaustively for smaller ones. We rely on seccompiler and the kernel for BPF
//! emission and enforcement.

use std::collections::BTreeMap;

use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch, apply_filter,
};

use super::Arch;
use crate::Restriction;
use crate::error::{Error, Result};

/// The syscall ABI filters are built for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Abi {
    /// Architecture whose syscall numbers and calling convention apply.
    pub arch: Arch,
    target: TargetArch,
}

impl Abi {
    /// 64-bit ARM.
    pub const AARCH64: Self = Self {
        arch: Arch::Aarch64,
        target: TargetArch::aarch64,
    };
    /// 64-bit x86.
    pub const X86_64: Self = Self {
        arch: Arch::X86_64,
        target: TargetArch::x86_64,
    };

    /// The ABI for `arch`.
    #[must_use]
    pub fn of(arch: Arch) -> Self {
        match arch {
            Arch::Aarch64 => Self::AARCH64,
            Arch::X86_64 => Self::X86_64,
        }
    }
}

/// The ABI of the build target: what [`Filters::compile`] installs.
#[cfg(target_arch = "aarch64")]
pub const NATIVE: Abi = Abi::AARCH64;
/// The ABI of the build target: what [`Filters::compile`] installs.
#[cfg(target_arch = "x86_64")]
pub const NATIVE: Abi = Abi::X86_64;
#[cfg(not(all(
    target_pointer_width = "64",
    any(target_arch = "aarch64", target_arch = "x86_64")
)))]
compile_error!("billet is 64-bit only: build for x86_64 or aarch64");

/// An argument comparison, as OCI's `SCMP_CMP_*` operators define them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// `arg != value`
    Ne,
    /// `arg < value`
    Lt,
    /// `arg <= value`
    Le,
    /// `arg == value`
    Eq,
    /// `arg >= value`
    Ge,
    /// `arg > value`
    Gt,
    /// `arg & mask == value`
    MaskedEq {
        /// Bits of the argument to compare.
        mask: u64,
    },
}

/// A condition on one syscall argument. Comparisons are 64-bit, as libseccomp's
/// are: to compare only the low 32 bits of an `int` argument, a profile uses
/// `MaskedEq` with mask `0xFFFF_FFFF`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cond {
    /// The argument index, 0 to 5.
    pub arg: u8,
    /// The comparison.
    pub op: Op,
    /// The value compared with.
    pub value: u64,
}

impl Cond {
    /// Whether the condition holds for `args`. Used at runtime to order filters
    /// for installation, and by the tests as the specification.
    fn holds(self, args: &[u64; 6]) -> bool {
        let a = args[usize::from(self.arg)];
        match self.op {
            Op::Ne => a != self.value,
            Op::Lt => a < self.value,
            Op::Le => a <= self.value,
            Op::Eq => a == self.value,
            Op::Ge => a >= self.value,
            Op::Gt => a > self.value,
            Op::MaskedEq { mask } => a & mask == self.value,
        }
    }

    fn to_seccompiler(self) -> Result<SeccompCondition> {
        let op = match self.op {
            Op::Ne => SeccompCmpOp::Ne,
            Op::Lt => SeccompCmpOp::Lt,
            Op::Le => SeccompCmpOp::Le,
            Op::Eq => SeccompCmpOp::Eq,
            Op::Ge => SeccompCmpOp::Ge,
            Op::Gt => SeccompCmpOp::Gt,
            Op::MaskedEq { mask } => SeccompCmpOp::MaskedEq(mask),
        };
        Ok(SeccompCondition::new(
            self.arg,
            SeccompCmpArgLen::Qword,
            op,
            self.value,
        )?)
    }
}

/// What a filter does with a syscall, as OCI's `SCMP_ACT_*` actions define them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Let the call run.
    Allow,
    /// Kill the process.
    KillProcess,
    /// Kill the calling thread.
    KillThread,
    /// Send the thread `SIGSYS`.
    Trap,
    /// Fail the call with this error number.
    Errno(u32),
    /// Hand the call to a tracer, with this value.
    Trace(u32),
    /// Let the call run and log it.
    Log,
}

impl Action {
    /// Whether the syscall runs (allowed, logged, or traced).
    #[must_use]
    pub fn permits(self) -> bool {
        matches!(self, Self::Allow | Self::Log | Self::Trace(_))
    }

    /// The kernel's precedence when several filters answer (seccomp(2)): the
    /// highest wins. Only the tests and proofs use it, to state the combined result.
    #[cfg(any(test, kani))]
    fn precedence(self) -> u8 {
        match self {
            Self::KillProcess => 6,
            Self::KillThread => 5,
            Self::Trap => 4,
            Self::Errno(_) => 3,
            Self::Trace(_) => 2,
            Self::Log => 1,
            Self::Allow => 0,
        }
    }
}

impl From<Action> for SeccompAction {
    fn from(action: Action) -> Self {
        match action {
            Action::Allow => Self::Allow,
            Action::KillProcess => Self::KillProcess,
            Action::KillThread => Self::KillThread,
            Action::Trap => Self::Trap,
            Action::Errno(errno) => Self::Errno(errno),
            Action::Trace(data) => Self::Trace(data),
            Action::Log => Self::Log,
        }
    }
}

/// One rule: syscall `nr` matches when every condition holds (a rule without
/// conditions always matches).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    /// The syscall number.
    pub nr: i32,
    /// Conditions that must all hold.
    pub conds: Vec<Cond>,
}

impl Rule {
    #[cfg(any(test, kani))]
    fn matches(&self, nr: i32, args: &[u64; 6]) -> bool {
        self.nr == nr && self.conds.iter().all(|c| c.holds(args))
    }
}

/// What [`check`] needs to know about a rule: the syscall it is for. [`plan`]
/// needs nothing at all: it only groups rules by action, so it is generic over the
/// rule type, and its proof holds whatever a rule's conditions are.
pub trait Keyed {
    /// The syscall number the rule is for.
    fn nr(&self) -> i32;
}

impl Keyed for Rule {
    fn nr(&self) -> i32 {
        self.nr
    }
}

/// A profile resolved for one ABI: names turned into numbers, one rule per name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    /// What an unmatched syscall gets.
    pub default: Action,
    /// Each rule with its entry's action, in profile order.
    pub rules: Vec<(Action, Rule)>,
}

impl Resolved {
    /// What the profile means for syscall `nr` with `args`; see [`meaning`].
    #[cfg(any(test, kani))]
    #[must_use]
    pub fn meaning(&self, nr: i32, args: &[u64; 6]) -> Action {
        meaning(self.default, &self.rules, |rule| rule.matches(nr, args))
    }

    /// [`check`] this profile.
    ///
    /// # Errors
    ///
    /// The first [`Fault`] found.
    pub fn check(&self, never: &[i32]) -> std::result::Result<(), Fault> {
        check(self.default, &self.rules, never)
    }
}

/// What a profile means (libseccomp's semantics) when exactly the rules `matches`
/// accepts match the syscall at hand: the most restrictive matching rule's action,
/// or `default` if none matches. The reference for the planner's tests and proof.
#[cfg(any(test, kani))]
fn meaning<R>(default: Action, rules: &[(Action, R)], matches: impl Fn(&R) -> bool) -> Action {
    rules
        .iter()
        .filter(|(_, rule)| matches(rule))
        .map(|&(action, _)| action)
        .max_by_key(|action| action.precedence())
        .unwrap_or(default)
}

/// Why a resolved profile is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// `defaultAction` may permit an unlisted syscall (allow, log or trace).
    AllowByDefault,
    /// The syscall has two different non-allow actions, whose combination would be
    /// ambiguous.
    ConflictingActions(i32),
    /// The syscall is in [`super::NEVER`] and a rule permits it.
    Forbidden(i32),
}

/// Our policy on top of OCI's: refuse a profile that allows by default, gives one
/// syscall two different non-allow actions, or permits a syscall in `never`.
///
/// # Errors
///
/// The first [`Fault`] found.
pub fn check<R: Keyed>(
    default: Action,
    rules: &[(Action, R)],
    never: &[i32],
) -> std::result::Result<(), Fault> {
    if default.permits() {
        return Err(Fault::AllowByDefault);
    }
    let restricting = |action: Action| action != Action::Allow;
    for (index, (action, rule)) in rules.iter().enumerate() {
        if action.permits() && never.contains(&rule.nr()) {
            return Err(Fault::Forbidden(rule.nr()));
        }
        let conflicts = rules[..index].iter().any(|(earlier, other)| {
            other.nr() == rule.nr()
                && restricting(*earlier)
                && restricting(*action)
                && earlier != action
        });
        if conflicts {
            return Err(Fault::ConflictingActions(rule.nr()));
        }
    }
    Ok(())
}

/// One seccompiler filter: a syscall that one of `rules` matches takes `on_match`;
/// every other syscall takes `otherwise`. (seccompiler's documented semantics; a
/// wrong-architecture syscall is killed by the arch check it prepends.)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spec<'r, R = Rule> {
    /// Rules this filter matches.
    pub rules: Vec<&'r R>,
    /// Action for a syscall that a rule matches.
    pub on_match: Action,
    /// Action for every other syscall.
    pub otherwise: Action,
}

impl<R> Spec<'_, R> {
    /// What this filter does when exactly the rules `matches` accepts match.
    #[cfg(test)]
    fn decide_with(&self, matches: impl Fn(&R) -> bool) -> Action {
        if self.rules.iter().any(|rule| matches(rule)) {
            self.on_match
        } else {
            self.otherwise
        }
    }
}

const PR_SET_NO_NEW_PRIVS: u64 = 38;
const SECCOMP_SET_MODE_FILTER: u64 = 1;

const fn permits_for_install(action: Action) -> bool {
    matches!(action, Action::Allow | Action::Log)
}

impl Spec<'_, Rule> {
    /// Whether this filter lets subsequent `seccompiler::apply_filter` calls
    /// (`prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` and
    /// `seccomp(SECCOMP_SET_MODE_FILTER, 0, bpf_prog_ptr)`) succeed when already
    /// installed.
    fn permits_install(&self, prctl_nr: Option<i32>, seccomp_nr: Option<i32>) -> bool {
        let prctl_args = [PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0];
        let prctl_ok = prctl_nr.is_none_or(|nr| {
            let matched = self
                .rules
                .iter()
                .any(|rule| rule.nr == nr && rule.conds.iter().all(|c| c.holds(&prctl_args)));
            permits_for_install(if matched {
                self.on_match
            } else {
                self.otherwise
            })
        });
        let seccomp_args = [SECCOMP_SET_MODE_FILTER, 0, 0, 0, 0, 0];
        let seccomp_ok = seccomp_nr.is_none_or(|nr| {
            match (
                permits_for_install(self.on_match),
                permits_for_install(self.otherwise),
            ) {
                (true, true) => true,
                (false, false) => false,
                (true, false) => self.rules.iter().any(|rule| {
                    rule.nr == nr
                        && rule
                            .conds
                            .iter()
                            .all(|c| c.arg != 2 && c.holds(&seccomp_args))
                }),
                (false, true) => !self.rules.iter().any(|rule| {
                    rule.nr == nr
                        && rule
                            .conds
                            .iter()
                            .all(|c| c.arg == 2 || c.holds(&seccomp_args))
                }),
            }
        });
        prctl_ok && seccomp_ok
    }

    /// Hand the filter to seccompiler: the only place it is called. seccompiler
    /// keys rules by syscall, and an empty rule list means "always matches".
    fn to_bpf(&self, abi: Abi) -> Result<BpfProgram> {
        let mut rules: BTreeMap<i64, Option<Vec<SeccompRule>>> = BTreeMap::new();
        for &rule in &self.rules {
            let entry = rules
                .entry(rule.nr.into())
                .or_insert_with(|| Some(Vec::new()));
            if rule.conds.is_empty() {
                *entry = None; // always matches, whatever other rules say
            } else if let Some(list) = entry {
                let conditions = rule
                    .conds
                    .iter()
                    .map(|c| c.to_seccompiler())
                    .collect::<Result<_>>()?;
                list.push(SeccompRule::new(conditions)?);
            }
        }
        let rules = rules
            .into_iter()
            .map(|(nr, list)| (nr, list.unwrap_or_default()))
            .collect();
        let filter = SeccompFilter::new(
            rules,
            self.otherwise.into(),
            self.on_match.into(),
            abi.target,
        )?;
        Ok(filter.try_into()?)
    }
}

/// A filter selects every rule with its action. The base filter (Allow)
/// selects every rule so only unmatched calls receive the default.
#[derive(Clone, Copy)]
struct FilterGroup {
    on_match: Action,
    otherwise: Action,
}

impl FilterGroup {
    fn rules<R>(self, rules: &[(Action, R)]) -> impl Iterator<Item = &R> {
        rules.iter().filter_map(move |(action, rule)| {
            (self.on_match == Action::Allow || *action == self.on_match).then_some(rule)
        })
    }
}

/// One group per distinct non-allow action followed by the base group.
fn filter_groups<R>(default: Action, rules: &[(Action, R)]) -> impl Iterator<Item = FilterGroup> {
    rules
        .iter()
        .enumerate()
        .filter_map(|(index, &(action, _))| {
            let first = rules[..index].iter().all(|&(earlier, _)| earlier != action);
            (action != Action::Allow && first).then_some(FilterGroup {
                on_match: action,
                otherwise: Action::Allow,
            })
        })
        .chain(std::iter::once(FilterGroup {
            on_match: Action::Allow,
            otherwise: default,
        }))
}

/// Materialize the filter groups for installation ordering and compilation.
#[must_use]
pub fn plan<R>(default: Action, rules: &[(Action, R)]) -> Vec<Spec<'_, R>> {
    filter_groups(default, rules)
        .map(|group| Spec {
            rules: group.rules(rules).collect(),
            on_match: group.on_match,
            otherwise: group.otherwise,
        })
        .collect()
}

/// Order planned filters so no filter installed early blocks subsequent
/// `prctl(PR_SET_NO_NEW_PRIVS)` or `seccomp(SECCOMP_SET_MODE_FILTER)` calls.
///
/// At most one filter may block filter installation (placed last); if two or
/// more filters would do so, fail closed before installing anything.
///
/// # Errors
///
/// [`Error::SeccompPlan`] if more than one filter would block `prctl` or
/// `seccomp` during multi-filter installation.
pub fn order_for_install(specs: Vec<Spec<'_, Rule>>, abi: Abi) -> Result<Vec<Spec<'_, Rule>>> {
    if specs.len() <= 1 {
        return Ok(specs);
    }
    let prctl_nr = abi.arch.resolve("prctl");
    let seccomp_nr = abi.arch.resolve("seccomp");
    let (mut install_safe, terminal): (Vec<_>, Vec<_>) = specs
        .into_iter()
        .partition(|spec| spec.permits_install(prctl_nr, seccomp_nr));
    if terminal.len() > 1 {
        return Err(Error::SeccompPlan(
            "multiple filters would block prctl(PR_SET_NO_NEW_PRIVS) or seccomp(SECCOMP_SET_MODE_FILTER) during installation".into(),
        ));
    }
    install_safe.extend(terminal);
    Ok(install_safe)
}

/// The kernel's documented rule for several filters (seccomp(2)): the action with
/// the highest precedence wins. We rely on it; the tests use this to state what
/// built filters do together.
#[cfg(test)]
fn combined_with<R>(specs: &[Spec<'_, R>], matches: impl Fn(&R) -> bool + Copy) -> Action {
    specs
        .iter()
        .map(|spec| spec.decide_with(matches))
        .max_by_key(|action| action.precedence())
        .expect("plan always yields the base filter")
}

/// Compiled filters, ready to install. Built before any restriction is applied, so
/// a bad profile leaves the process untouched.
#[derive(Debug)]
pub struct Filters(Vec<BpfProgram>);

impl Filters {
    /// Compile `resolved` (already [`Resolved::check`]ed) for the build target.
    ///
    /// # Errors
    ///
    /// [`Error::SeccompCompile`] if seccompiler rejects a filter.
    pub fn compile(resolved: &Resolved) -> Result<Self> {
        Self::compile_for(resolved, NATIVE)
    }

    pub(crate) fn compile_for(resolved: &Resolved, abi: Abi) -> Result<Self> {
        order_for_install(plan(resolved.default, &resolved.rules), abi)?
            .iter()
            .map(|spec| spec.to_bpf(abi))
            .collect::<Result<_>>()
            .map(Self)
    }
}

impl Restriction for Filters {
    /// Install every filter on the calling thread. They are inherited across execve
    /// and cannot be removed (`no_new_privs` is already set).
    fn apply(&self) -> Result<()> {
        self.0
            .iter()
            .try_for_each(|program| apply_filter(program).map_err(Error::SeccompInstall))
    }
}

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;
