# SPDX-License-Identifier: Apache-2.0

from pathlib import Path
import tempfile
import unittest

import notices


class LicenseCoverage(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        package = {"name": "sample", "version": "1.0.0", "manifest_path": root / "Cargo.toml"}
        self.source = root / "LICENSE"
        self.source.write_text("original")
        self.grant = {
            "id": "MIT", "text": "original", "source_path": self.source,
            "used_by": [{"crate": package}],
        }
        self.entry = {"package": package, "license": "MIT"}
        self.report = {"licenses": [self.grant], "crates": [self.entry]}
        self.expected = {("sample", "1.0.0")}

    def test_extra_copyright(self):
        self.source.with_name("COPYRIGHT").write_text("holder")
        files = notices.crate_files(self.report, self.expected)
        self.assertEqual(files["crates/sample-1.0.0/COPYRIGHT"], b"holder")

    def test_missing_package(self):
        self.expected.add(("other", "1.0.0"))
        with self.assertRaisesRegex(ValueError, "coverage"):
            notices.crate_files(self.report, self.expected)

    def test_substituted_text(self):
        self.grant["source_path"] = None
        with self.assertRaisesRegex(ValueError, "no source"):
            notices.crate_files(self.report, self.expected)

    def test_damaged_license(self):
        for content in ("", "altered"):
            self.source.write_text(content)
            with self.assertRaises(ValueError):
                notices.crate_files(self.report, self.expected)

    def test_additional_unicode_terms(self):
        self.entry["license"] = "(MIT OR Apache-2.0) AND Unicode-3.0"
        with self.assertRaisesRegex(ValueError, "missing Unicode"):
            notices.crate_files(self.report, self.expected)


if __name__ == "__main__":
    unittest.main()
