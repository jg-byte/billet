// SPDX-License-Identifier: Apache-2.0

use super::*;

fn always(nr: i32) -> Rule {
    Rule {
        nr,
        conds: Vec::new(),
    }
}

fn when(nr: i32, conds: &[Cond]) -> Rule {
    Rule {
        nr,
        conds: conds.to_vec(),
    }
}

fn masked(arg: u8, mask: u64, value: u64) -> Cond {
    Cond {
        arg,
        op: Op::MaskedEq { mask },
        value,
    }
}

fn args(list: &[u64]) -> [u64; 6] {
    let mut all = [0; 6];
    all[..list.len()].copy_from_slice(list);
    all
}

/// A typical allowlist profile: an allowlist, a conditional kill on an
/// allowed syscall, an unconditional errno, and a conditional errno.
fn example() -> Resolved {
    Resolved {
        default: Action::KillProcess,
        rules: vec![
            (Action::Allow, always(1)),
            (Action::Allow, always(2)),
            (Action::KillProcess, when(2, &[masked(2, 4, 4)])),
            (Action::Errno(38), always(3)),
            (
                Action::Errno(97),
                when(
                    4,
                    &[Cond {
                        arg: 0,
                        op: Op::Ne,
                        value: 2,
                    }],
                ),
            ),
        ],
    }
}

#[test]
fn the_example_means_what_it_says() {
    let r = example();
    assert_eq!(r.meaning(1, &args(&[])), Action::Allow);
    assert_eq!(r.meaning(2, &args(&[0, 0, 3])), Action::Allow);
    assert_eq!(r.meaning(2, &args(&[0, 0, 7])), Action::KillProcess);
    assert_eq!(r.meaning(3, &args(&[])), Action::Errno(38));
    assert_eq!(r.meaning(4, &args(&[2])), Action::KillProcess); // unmatched: default
    assert_eq!(r.meaning(4, &args(&[10])), Action::Errno(97));
    assert_eq!(r.meaning(99, &args(&[])), Action::KillProcess);
}

#[test]
fn the_plan_means_the_same() {
    let r = example();
    let specs = plan(r.default, &r.rules);
    for nr in 0..6 {
        for a in [args(&[]), args(&[2]), args(&[10, 0, 4]), args(&[0, 0, 7])] {
            let combined = combined_with(&specs, |rule: &Rule| rule.matches(nr, &a));
            assert_eq!(combined, r.meaning(nr, &a), "{nr} {a:?}");
        }
    }
}

#[test]
fn plan_has_one_default_filter() {
    let r = example();
    let specs = plan(r.default, &r.rules);
    let (base, rest) = specs.split_last().unwrap();
    assert_eq!((base.on_match, base.otherwise), (Action::Allow, r.default));
    assert_eq!(base.rules.len(), r.rules.len());
    assert!(rest.iter().all(|spec| spec.otherwise == Action::Allow));
}

#[test]
fn every_planned_filter_compiles_for_every_abi() {
    // The adapter is our only use of seccompiler: every filter must be accepted.
    for arch in Arch::ALL {
        let example = example();
        for spec in plan(example.default, &example.rules) {
            spec.to_bpf(Abi::of(arch))
                .unwrap_or_else(|e| panic!("{arch:?}: {e}"));
        }
    }
}

#[test]
fn check_refuses_bad_profiles() {
    let mut r = example();
    assert_eq!(r.check(&[]), Ok(()));
    assert_eq!(r.check(&[1]), Err(Fault::Forbidden(1)));
    assert_eq!(r.check(&[3]), Ok(()), "an errno rule does not permit");
    r.rules.push((Action::Errno(1), always(3)));
    assert_eq!(r.check(&[]), Err(Fault::ConflictingActions(3)));
    r.default = Action::Allow;
    assert_eq!(r.check(&[]), Err(Fault::AllowByDefault));
}

#[test]
fn order_for_install_defers_seccomp_restricting_filter_when_prctl_allowed() {
    let prctl = Arch::Aarch64.resolve("prctl").unwrap();
    let seccomp = Arch::Aarch64.resolve("seccomp").unwrap();
    let resolved = Resolved {
        default: Action::KillProcess,
        rules: vec![
            (Action::Allow, always(prctl)),
            (Action::Errno(1), always(seccomp)),
        ],
    };
    let ordered = order_for_install(plan(resolved.default, &resolved.rules), Abi::AARCH64)
        .expect("base filter installs first cleanly when prctl is allowed");
    assert_eq!(ordered.len(), 2);
    assert_eq!(ordered[0].otherwise, Action::KillProcess);
    assert_eq!(ordered[1].on_match, Action::Errno(1));
    Filters::compile_for(&resolved, Abi::AARCH64).unwrap();
}

#[test]
fn order_for_install_rejects_self_lockout_across_multiple_filters() {
    let seccomp = Arch::Aarch64.resolve("seccomp").unwrap();
    let resolved = Resolved {
        default: Action::KillProcess,
        rules: vec![(Action::Errno(1), always(seccomp))],
    };
    let err = Filters::compile_for(&resolved, Abi::AARCH64).unwrap_err();
    assert!(matches!(err, Error::SeccompPlan(_)), "{err:?}");
}

#[test]
fn single_filter_blocking_prctl_and_seccomp_compiles_cleanly() {
    let read = Arch::Aarch64.resolve("read").unwrap();
    let resolved = Resolved {
        default: Action::KillProcess,
        rules: vec![(Action::Allow, always(read))],
    };
    Filters::compile_for(&resolved, Abi::AARCH64).unwrap();
}

#[test]
fn installed_plans_preserve_decisions_across_rule_orders() {
    // Exercise concrete conditions, full-size profiles, and installation
    // ordering, all outside the planner proof's small symbolic input.
    for arch in Arch::ALL {
        let abi = Abi::of(arch);
        let read = arch.resolve("read").unwrap();
        let write = arch.resolve("write").unwrap();
        let prctl = arch.resolve("prctl").unwrap();
        let seccomp = arch.resolve("seccomp").unwrap();
        let mut rules = vec![
            (Action::Allow, always(prctl)),
            (Action::Errno(1), always(seccomp)),
            (Action::Allow, always(write)),
        ];
        for fd in 0..32 {
            rules.push((Action::Allow, when(read, &[masked(0, u64::MAX, fd)])));
            if fd % 3 == 0 {
                rules.push((Action::Trap, when(write, &[masked(0, u64::MAX, fd)])));
            }
        }
        let mut profile = Resolved {
            default: Action::KillProcess,
            rules,
        };
        for _ in 0..profile.rules.len() {
            profile.rules.rotate_left(1);
            profile.check(&[]).unwrap();
            let ordered = order_for_install(plan(profile.default, &profile.rules), abi).unwrap();
            for fd in (0..=33).chain([1 << 32, u64::MAX]) {
                let args = args(&[fd]);
                let decide = |nr| combined_with(&ordered, |rule| rule.matches(nr, &args));
                let read_action = if fd < 32 {
                    Action::Allow
                } else {
                    Action::KillProcess
                };
                let write_action = if fd < 32 && fd % 3 == 0 {
                    Action::Trap
                } else {
                    Action::Allow
                };
                assert_eq!(decide(read), read_action, "{arch:?} read({fd})");
                assert_eq!(decide(write), write_action, "{arch:?} write({fd})");
                assert_eq!(decide(seccomp), Action::Errno(1));
                assert_eq!(decide(-1), Action::KillProcess);
            }
        }
    }
}

/// A rule reduced to its syscall and its position, which decides whether it
/// matches.
#[derive(Clone, Copy, Debug)]
struct Id {
    index: usize,
    nr: i32,
}

impl Keyed for Id {
    fn nr(&self) -> i32 {
        self.nr
    }
}

/// Every action, with two payloads for those that carry one.
const ACTIONS: [Action; 9] = [
    Action::Allow,
    Action::KillProcess,
    Action::KillThread,
    Action::Trap,
    Action::Errno(0),
    Action::Errno(1),
    Action::Trace(0),
    Action::Trace(1),
    Action::Log,
];

/// Every profile of up to three rules over syscalls 0 and 1.
fn small_profiles() -> Vec<Vec<(Action, Id)>> {
    let mut all = vec![Vec::new()];
    let mut last = all.clone();
    for index in 0..3 {
        last = last
            .iter()
            .flat_map(|rules| {
                ACTIONS.into_iter().flat_map(move |action| {
                    (0..2).map(move |nr| [rules.as_slice(), &[(action, Id { index, nr })]].concat())
                })
            })
            .collect();
        all.extend(last.iter().cloned());
    }
    all
}

/// `check` refuses exactly the profiles its policy names, whatever the rule
/// order, and the fault it reports is a real one.
#[test]
#[cfg_attr(miri, ignore = "exhaustive enumeration is slow under Miri")]
fn check_follows_its_policy_for_every_small_profile() {
    for rules in small_profiles() {
        for never in [&[][..], &[0], &[0, 1]] {
            for default in ACTIONS {
                let forbidden = |nr| {
                    never.contains(&nr) && rules.iter().any(|(a, r)| a.permits() && r.nr == nr)
                };
                let conflicting = |nr| {
                    rules.iter().any(|(a, r)| {
                        rules.iter().any(|(b, s)| {
                            r.nr == nr
                                && s.nr == nr
                                && *a != Action::Allow
                                && *b != Action::Allow
                                && a != b
                        })
                    })
                };
                let refused =
                    default.permits() || (0..2).any(|nr| forbidden(nr) || conflicting(nr));
                let result = check(default, &rules, never);
                assert_eq!(result.is_err(), refused, "{default:?} {rules:?} {never:?}");
                match result {
                    Ok(()) => {}
                    Err(Fault::AllowByDefault) => assert!(default.permits()),
                    Err(Fault::Forbidden(nr)) => assert!(forbidden(nr), "{rules:?} {never:?}"),
                    Err(Fault::ConflictingActions(nr)) => assert!(conflicting(nr), "{rules:?}"),
                }
            }
        }
    }
}

/// For every profile `check` accepts, every syscall and every choice of
/// matching rules, the filters `plan` builds combine to the profile's
/// meaning, and only the last filter applies the default.
#[test]
#[cfg_attr(miri, ignore = "exhaustive enumeration is slow under Miri")]
fn plan_preserves_the_meaning_of_every_small_profile() {
    for rules in small_profiles() {
        for default in ACTIONS {
            if check(default, &rules, &[]).is_err() {
                continue;
            }
            let specs = plan(default, &rules);
            let (base, rest) = specs.split_last().unwrap();
            assert_eq!((base.on_match, base.otherwise), (Action::Allow, default));
            assert!(rest.iter().all(|spec| spec.otherwise == Action::Allow));
            for syscall in 0..2 {
                for chosen in 0..1_u8 << rules.len() {
                    let matches = |rule: &Id| rule.nr == syscall && chosen & (1 << rule.index) != 0;
                    assert_eq!(
                        combined_with(&specs, matches),
                        meaning(default, &rules, matches),
                        "{default:?} {rules:?} {syscall} {chosen:#b}"
                    );
                }
            }
        }
    }
}

#[test]
fn conditions_compare_all_64_bits_as_libseccomp_does() {
    let below_at_above = |op| {
        [4, 5, 6].map(|a| {
            Cond {
                arg: 1,
                op,
                value: 5,
            }
            .holds(&args(&[5, a]))
        })
    };
    assert_eq!(below_at_above(Op::Ne), [true, false, true]);
    assert_eq!(below_at_above(Op::Lt), [true, false, false]);
    assert_eq!(below_at_above(Op::Le), [true, true, false]);
    assert_eq!(below_at_above(Op::Eq), [false, true, false]);
    assert_eq!(below_at_above(Op::Ge), [false, true, true]);
    assert_eq!(below_at_above(Op::Gt), [false, false, true]);

    let high = 1 << 32;
    let eq = |value, a| {
        Cond {
            arg: 0,
            op: Op::Eq,
            value,
        }
        .holds(&args(&[a]))
    };
    assert!(!eq(0, high), "the high half counts");
    assert!(eq(u64::MAX, u64::MAX));
    assert!(masked(0, 0xFFFF_FFFF, 0).holds(&args(&[high])));
    assert!(!masked(0, 0xFFFF_FFFF, 0).holds(&args(&[high | 1])));
    assert!(masked(5, 0b100, 0b100).holds(&args(&[0, 0, 0, 0, 0, 0b110])));
}

/// A filter is safe to install before others only if its conditions let
/// `prctl(PR_SET_NO_NEW_PRIVS)` and `seccomp(SECCOMP_SET_MODE_FILTER)`
/// through. The filter pointer, `seccomp`'s third argument, is unknown, so a
/// condition on it can go either way.
#[test]
fn install_safety_treats_the_filter_pointer_as_unknown() {
    let prctl = Arch::Aarch64.resolve("prctl");
    let seccomp = Arch::Aarch64.resolve("seccomp");
    let (p, s) = (prctl.unwrap(), seccomp.unwrap());
    let eq = |arg, value| Cond {
        arg,
        op: Op::Eq,
        value,
    };
    let safe = |rules: &[Rule], on_match, otherwise| {
        Spec {
            rules: rules.iter().collect(),
            on_match,
            otherwise,
        }
        .permits_install(prctl, seccomp)
    };
    let base = |rules: &[Rule]| safe(rules, Action::Allow, Action::KillProcess);
    let errno = |rules: &[Rule]| safe(rules, Action::Errno(1), Action::Allow);

    // A base filter must allow both calls, whatever the pointer.
    assert!(base(&[always(p), always(s)]));
    assert!(base(&[
        when(p, &[eq(0, PR_SET_NO_NEW_PRIVS), eq(1, 1)]),
        when(s, &[eq(0, 1)])
    ]));
    assert!(!base(&[always(p)]));
    assert!(!base(&[always(s)]));
    assert!(!base(&[when(p, &[eq(0, 0)]), always(s)]));
    assert!(!base(&[always(p), when(s, &[eq(0, 0)])]));
    assert!(!base(&[always(p), when(s, &[eq(0, 1), eq(2, 0)])]));

    // A restricting filter must match neither call, whatever the pointer.
    assert!(errno(&[]));
    assert!(errno(&[when(p, &[eq(0, 0)]), when(s, &[eq(0, 0)])]));
    assert!(errno(&[when(s, &[eq(0, 1), eq(1, 1)])]));
    assert!(!errno(&[always(p)]));
    assert!(!errno(&[always(s)]));
    assert!(!errno(&[when(p, &[eq(0, PR_SET_NO_NEW_PRIVS)])]));
    assert!(!errno(&[when(s, &[eq(0, 1)])]));
    assert!(!errno(&[when(s, &[eq(2, 0)])]));
    assert!(!errno(&[when(s, &[eq(0, 1), eq(2, 12345)])]));

    // A filter that permits both outcomes never blocks installation.
    assert!(safe(&[always(s)], Action::Log, Action::Allow));
}
