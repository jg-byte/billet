// SPDX-License-Identifier: Apache-2.0

use std::cell::RefCell;

use super::*;

/// Records its name when applied; fails if asked to.
struct Fake<'a> {
    name: &'static str,
    fail: bool,
    log: &'a RefCell<Vec<&'static str>>,
}

impl Restriction for Fake<'_> {
    fn apply(&self) -> Result<()> {
        self.log.borrow_mut().push(self.name);
        if self.fail {
            Err(Error::chroot("/fake", self.name))
        } else {
            Ok(())
        }
    }
}

fn fake<'a>(name: &'static str, fail: bool, log: &'a RefCell<Vec<&'static str>>) -> Fake<'a> {
    Fake { name, fail, log }
}

#[test]
fn every_pipeline_failure_returns_the_original_error_and_prevents_exec() {
    let stages = [
        "fds", "chroot", "creds", "harden", "landlock", "seccomp", "exec",
    ];
    for &failure in &stages {
        let log = RefCell::new(Vec::new());
        let layer = |name| fake(name, failure == name, &log);
        let error = run_pipeline(
            || layer("fds").apply(),
            Some(|| layer("chroot").apply()),
            Some(|| layer("creds").apply()),
            || layer("harden").apply(),
            Some(|| layer("landlock").apply()),
            Some(|| layer("seccomp").apply()),
            || layer("exec").apply().unwrap_err(),
        )
        .unwrap_err();
        let last = stages.iter().position(|&name| name == failure).unwrap();
        assert_eq!(log.borrow().as_slice(), &stages[..=last]);
        assert!(matches!(error, Error::Chroot { reason, .. } if reason == failure));
    }
}

#[test]
fn layers_apply_in_order() {
    let log = RefCell::new(Vec::new());
    let (a, b) = (fake("landlock", false, &log), fake("seccomp", false, &log));
    apply_all(&[&a, &b]).unwrap();
    assert_eq!(*log.borrow(), ["landlock", "seccomp"]);
}

#[test]
fn a_failing_layer_stops_the_pipeline() {
    let log = RefCell::new(Vec::new());
    let (a, b) = (fake("landlock", true, &log), fake("seccomp", false, &log));
    assert!(apply_all(&[&a, &b]).is_err());
    assert_eq!(*log.borrow(), ["landlock"]);
}

/// Every combination of requested optional stages and failing stages: each
/// requested stage runs in order, the first failure stops the pipeline and
/// is returned, and exec runs only when every earlier stage succeeded.
#[test]
fn exec_requires_all_requested_restrictions() {
    const FDS: u8 = 1;
    const CHROOT: u8 = 2;
    const CREDS: u8 = 4;
    const HARDEN: u8 = 8;
    const LANDLOCK: u8 = 16;
    const SECCOMP: u8 = 32;
    const EXEC: u8 = 64;
    let optional = CHROOT | CREDS | LANDLOCK | SECCOMP;
    for chosen in 0..=u8::MAX {
        if chosen & !optional != 0 {
            continue;
        }
        let required = chosen | FDS | HARDEN | EXEC;
        for failures in 0..EXEC {
            if failures & !required != 0 {
                continue;
            }
            let called = std::cell::Cell::new(0);
            let step = |bit: u8| {
                assert_ne!(required & bit, 0);
                assert_eq!(
                    called.get(),
                    required & (bit - 1),
                    "{required:#b} {failures:#b}"
                );
                called.set(called.get() | bit);
                if failures & bit != 0 {
                    Err(bit)
                } else {
                    Ok(())
                }
            };
            let result = run_pipeline(
                || step(FDS),
                (required & CHROOT != 0).then_some(|| step(CHROOT)),
                (required & CREDS != 0).then_some(|| step(CREDS)),
                || step(HARDEN),
                (required & LANDLOCK != 0).then_some(|| step(LANDLOCK)),
                (required & SECCOMP != 0).then_some(|| step(SECCOMP)),
                || {
                    step(EXEC).unwrap();
                    EXEC // exec returns only on failure
                },
            );
            let called = called.get();
            assert_eq!(called & EXEC != 0, failures == 0);
            let first = 1u8 << (failures | EXEC).trailing_zeros();
            assert_eq!(result.unwrap_err(), first);
            assert_eq!(called, required & (first | (first - 1)));
        }
    }
}
