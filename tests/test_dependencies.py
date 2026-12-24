import json
import os
import tempfile
import unittest

from attest.checks.dependencies import collect_packages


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
