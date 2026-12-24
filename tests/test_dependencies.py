import json
import os
import tempfile
import unittest

from attest.checks.dependencies import _fixed_in, _severity, collect_packages


class ManifestTests(unittest.TestCase):
    def test_requirements_pinned(self):
        root = tempfile.mkdtemp()
        with open(os.path.join(root, "requirements.txt"), "w", encoding="utf-8") as fh:
            fh.write("requests==2.31.0\nflask>=2.0\n")
        packages, unresolved = collect_packages(root)
        self.assertEqual([(p["name"], p["version"]) for p in packages], [("requests", "2.31.0")])
        self.assertTrue(any("flask" in u for u in unresolved))

    def test_package_lock(self):
        root = tempfile.mkdtemp()
        with open(os.path.join(root, "package-lock.json"), "w", encoding="utf-8") as fh:
            json.dump({"lockfileVersion": 3, "packages": {
                "": {"name": "root", "version": "1.0.0"},
                "node_modules/lodash": {"version": "4.17.20"},
            }}, fh)
        packages, _ = collect_packages(root)
        self.assertIn(("lodash", "4.17.20"), [(p["name"], p["version"]) for p in packages])

    def test_no_manifest(self):
        packages, unresolved = collect_packages(tempfile.mkdtemp())
        self.assertEqual(packages, [])
        self.assertEqual(unresolved, [])


if __name__ == "__main__":
    unittest.main()


class AdvisoryRecordTests(unittest.TestCase):
    def test_fixed_version_is_read_from_the_record(self):
        record = {"affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "3.25.0"}]}]}]}
        self.assertEqual(_fixed_in(record), ["3.25.0"])

    def test_batch_record_without_ranges_yields_nothing(self):
        self.assertEqual(_fixed_in({"id": "GHSA-x"}), [])

    def test_severity_from_database_specific(self):
        self.assertEqual(_severity({"database_specific": {"severity": "HIGH"}}), "high")
        self.assertEqual(_severity({"database_specific": {"severity": "MODERATE"}}), "medium")

    def test_severity_from_cvss_score(self):
        self.assertEqual(_severity({"severity": [{"score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/9.8"}]}), "critical")
