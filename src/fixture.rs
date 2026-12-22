// SPDX-License-Identifier: Apache-2.0

//! Run tests that change process-wide state (credentials, descriptors,
//! signal dispositions, mounts, Landlock) in their own process, so the
//! result never depends on which other tests share the process.

use rustix::thread::CapabilitySet;

#[path = "../tests/common/output.rs"]
mod output;

pub(crate) use output::show;

/// Run the ignored test `name` (its path from the crate root, such as
/// `sys::tests::descriptor_fixture`) alone in a fresh copy of this test
/// binary, and assert that it ran and passed.
pub(crate) fn run(name: &str) {
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", name, "--test-threads=1"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("1 passed"),
        "{name}: {}",
        show(&out)
    );
}

/// Whether this process holds every capability in `needed`. A test that
/// needs them is skipped without them, unless `BILLET_REQUIRE_PRIVILEGED_TESTS`
/// is set (as the kernel VM runner sets it), in which case it fails.
pub(crate) fn privileged(needed: CapabilitySet) -> bool {
    let held = rustix::thread::capabilities(None).is_ok_and(|sets| sets.effective.contains(needed));
    if !held {
        let needed: Vec<_> = needed
            .iter_names()
            .map(|(name, _)| format!("CAP_{name}"))
            .collect();
        let needed = needed.join(" and ");
        assert!(
            std::env::var_os("BILLET_REQUIRE_PRIVILEGED_TESTS").is_none(),
            "required privileged test could not run: needs {needed}"
        );
        eprintln!("skipped: needs {needed}");
    }
    held
}
