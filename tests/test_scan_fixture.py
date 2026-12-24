"""End to end on a throwaway repository: no network, no third-party packages."""

import os
import subprocess
import tempfile
import unittest

from attest.runner import run_scan

MIT = """MIT License

Permission is hereby granted, free of charge, to any person obtaining a copy.
"""


def make_repo(with_secret=True):
    root = tempfile.mkdtemp(prefix="attest-fixture-")
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=root, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=root, check=True)
    with open(os.path.join(root, "README.md"), "w", encoding="utf-8") as fh:
        fh.write("# Fixture\n\nA test project.\n")
    with open(os.path.join(root, "LICENSE"), "w", encoding="utf-8") as fh:
        fh.write(MIT)
    with open(os.path.join(root, ".gitignore"), "w", encoding="utf-8") as fh:
        fh.write(".env\nnode_modules/\n")
    if with_secret:
        with open(os.path.join(root, "config.py"), "w", encoding="utf-8") as fh:
            fh.write('AWS_ACCESS_KEY_ID = "AKIA3Q7XK2M5P9R4T6V8"\n')
    subprocess.run(["git", "add", "-A"], cwd=root, check=True)
    subprocess.run(["git", "commit", "-qm", "init"], cwd=root, check=True)
    return root


class ScanFixtureTests(unittest.TestCase):
    def test_secret_is_reported_with_a_line(self):
        report = run_scan(repo=make_repo(), only=["secrets"])
        check = report.checks[0]
        self.assertEqual(check.verdict, "fail")
        self.assertTrue(check.findings)
        self.assertIn("config.py", check.findings[0].evidence[0].location)

    def test_clean_repo_passes_secrets(self):
        report = run_scan(repo=make_repo(with_secret=False), only=["secrets"])
        self.assertEqual(report.checks[0].verdict, "pass")

    def test_missing_input_is_not_measured(self):
        report = run_scan(repo=make_repo(), only=["tls"])
        self.assertEqual(report.checks[0].verdict, "not_measured")
        self.assertFalse(report.checks[0].measured)
        self.assertEqual(report.overall()["verdict"], "not_measured")

    def test_licence_check_reads_the_file(self):
        report = run_scan(repo=make_repo(with_secret=False), only=["licences"])
        self.assertIn("MIT", report.checks[0].summary)

    def test_repo_standard_lists_missing_items(self):
        report = run_scan(repo=make_repo(with_secret=False), only=["repo_standard"])
        titles = [f.title for f in report.checks[0].findings]
        self.assertTrue(any("CHANGELOG" in t for t in titles))
        self.assertFalse(any(t.startswith("Missing README") for t in titles))

    def test_unknown_check_id_is_an_error_not_a_pass(self):
        report = run_scan(repo=make_repo(), only=["nope"])
        self.assertEqual(report.checks[0].verdict, "error")


if __name__ == "__main__":
    unittest.main()


class DependencyEdgeTests(unittest.TestCase):
    def test_stdlib_only_project_reports_nothing_to_check(self):
        import os, tempfile
        root = tempfile.mkdtemp()
        with open(os.path.join(root, "pyproject.toml"), "w", encoding="utf-8") as fh:
            fh.write('[project]\nname = "x"\nversion = "1.0"\n')
        report = run_scan(repo=root, only=["dependencies"])
        self.assertEqual(report.checks[0].verdict, "pass")
        self.assertTrue(report.checks[0].measured)
