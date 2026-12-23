// SPDX-License-Identifier: Apache-2.0

//! Kani proof harness for the `filter` module.

use super::*;

/// Profiles of up to this many rules: enough for several actions, several
/// rules per syscall, and conflicts among them. Exhaustive unit tests cover
/// fewer rules through [`plan`] itself.
const MAX_RULES: usize = 4;

/// A rule reduced to what `filter_groups` and `check` can see.
#[derive(Clone, Copy)]
struct Id {
    index: usize,
    nr: i32,
}

impl Keyed for Id {
    fn nr(&self) -> i32 {
        self.nr
    }
}

/// Any action, with one of five payloads: one per rule plus the default.
fn any_action() -> Action {
    let payload = u32::from(kani::any_where(|v: &u8| *v < 5));
    match kani::any_where(|tag: &u8| *tag < 7) {
        0 => Action::Allow,
        1 => Action::KillProcess,
        2 => Action::KillThread,
        3 => Action::Trap,
        4 => Action::Errno(payload),
        5 => Action::Trace(payload),
        _ => Action::Log,
    }
}

/// For every profile `check` accepts with up to [`MAX_RULES`] rules over three
/// syscalls, and every syscall and choice of matching rules, the filters
/// `filter_groups` selects combine to the profile's meaning, and a permitted
/// syscall always has a matching rule that permits it.
///
/// Argument matches are symbolic booleans, and the kernel is assumed to apply
/// the most restrictive action. Building the filters, ordering them for
/// installation and compiling them to BPF are left to unit tests.
#[kani::proof]
#[kani::unwind(6)]
fn filter_groups_preserve_the_profile_s_meaning() {
    let all: [(Action, Id); MAX_RULES] = std::array::from_fn(|index| {
        let nr = kani::any_where(|nr: &i32| (0..3).contains(nr));
        (any_action(), Id { index, nr })
    });
    let len = kani::any_where(|len: &usize| *len <= MAX_RULES);
    let rules = &all[..len];
    let default = any_action();
    kani::assume(check(default, rules, &[]).is_ok());

    let syscall = kani::any_where(|nr: &i32| (0..3).contains(nr));
    let args_match: [bool; MAX_RULES] = kani::any();
    let matches = |rule: &Id| rule.nr == syscall && args_match[rule.index];

    let meant = meaning(default, rules, matches);
    let combined = filter_groups(default, rules)
        .map(|group| {
            if group.rules(rules).any(matches) {
                group.on_match
            } else {
                group.otherwise
            }
        })
        .max_by_key(|action| action.precedence());
    assert_eq!(combined, Some(meant));
    let explicitly_permitted = rules
        .iter()
        .any(|(action, rule)| action.permits() && matches(rule));
    assert!(!meant.permits() || explicitly_permitted);
    kani::cover!(len == 0);
    kani::cover!(len == MAX_RULES && meant.permits());
    kani::cover!(len == MAX_RULES && meant != default && !meant.permits());
}
