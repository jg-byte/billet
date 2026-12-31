# SPDX-License-Identifier: Apache-2.0

import unittest

from pr_checks import checks


class PullRequestChecks(unittest.TestCase):
    def test_scope(self):
        cases = {
            "README.md": set(),
            "src/main.rs": {"codeql"},
            "Cargo.lock": {"nix", "deny", "codeql"},
            "about.toml": {"nix", "deny"},
            "LICENSE": {"nix"},
            "scripts/notices.py": {"nix"},
            ".github/workflows/nix.yml": {"nix", "codeql"},
            ".github/workflows/full.yml": {"kani", "codeql"},
            "scripts/kani.sh": {"kani"},
            ".github/workflows/release.yml": {"nix", "codeql"},
            "src/seccomp/filter/proofs.rs": {"kani", "codeql"},
        }
        for path, expected in cases.items():
            with self.subTest(path=path):
                self.assertEqual(checks([path]), expected)
        self.assertEqual(checks(cases), {"nix", "deny", "codeql", "kani"})


if __name__ == "__main__":
    unittest.main()
