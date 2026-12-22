// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn every_forbidden_syscall_exists_somewhere() {
    // A typo here would silently forbid nothing.
    for name in NEVER {
        assert!(
            Arch::ALL.iter().any(|a| a.resolve(name).is_some()),
            "{name}"
        );
    }
}

#[test]
fn resolution_differs_by_architecture() {
    assert_eq!(Arch::Aarch64.resolve("openat"), Some(56));
    assert_eq!(Arch::X86_64.resolve("openat"), Some(257));
    assert_eq!(Arch::Aarch64.resolve("open"), None); // x86_64-only legacy
    assert_eq!(Arch::X86_64.resolve("no_such_syscall"), None);
}

#[test]
fn never_list_is_non_empty_and_distinct_per_arch() {
    for arch in Arch::ALL {
        let nrs = never_on(arch);
        assert_ne!(nrs, [] as [i32; 0]);
        for i in 0..nrs.len() {
            assert!(nrs[i] >= 0);
            for j in (i + 1)..nrs.len() {
                assert_ne!(nrs[i], nrs[j], "duplicate syscall nr on {}", arch.name());
            }
        }
    }
}
