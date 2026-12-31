# SPDX-License-Identifier: Apache-2.0
"""Choose additional checks from both sides of a pull request diff."""

import os
import subprocess


def checks(paths):
    jobs = set()
    for path in paths:
        if path.endswith(".rs") or path.startswith((".github/workflows/", ".github/actions/")):
            jobs.add("codeql")
        if path in {"Cargo.toml", "Cargo.lock"}:
            jobs.update(["codeql", "deny", "nix"])
        if path in {"deny.toml", "about.toml", ".github/workflows/deny.yml"}:
            jobs.add("deny")
        if path.startswith(("nix/", ".github/actions/static/", ".github/actions/rootless/")) or path in {
            "flake.nix", "flake.lock", "LICENSE", "about.toml", "rust-toolchain.toml",
            "scripts/ci-nix.sh", "scripts/notices.py", "scripts/test-notices.py",
            ".github/workflows/nix.yml", ".github/workflows/release.yml",
        }:
            jobs.add("nix")
        if path.startswith(("scripts/kani", "scripts/Containerfile.")) or path in {
            ".github/workflows/full.yml", "src/seccomp/filter/proofs.rs",
        }:
            jobs.add("kani")
    return jobs


if __name__ == "__main__":
    # Disabling rename detection reports both removed and added paths.
    changed = subprocess.check_output([
        "git", "diff", "--name-only", "--no-renames", "-z", "HEAD^", "HEAD",
    ])
    for job in sorted(checks(os.fsdecode(path) for path in changed.split(b"\0") if path)):
        print(f"{job}=true")
