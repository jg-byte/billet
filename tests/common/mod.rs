// SPDX-License-Identifier: Apache-2.0

pub mod output;

pub fn skipped(reason: std::fmt::Arguments<'_>) {
    assert!(
        std::env::var_os("BILLET_REQUIRE_PRIVILEGED_TESTS").is_none(),
        "required kernel test could not run: {reason}"
    );
    eprintln!("skipped: {reason}");
}

pub fn has_caps(required: rustix::thread::CapabilitySet) -> bool {
    rustix::thread::capabilities(None).is_ok_and(|sets| sets.effective.contains(required))
}
