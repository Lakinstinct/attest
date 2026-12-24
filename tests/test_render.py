import unittest

from attest.model import CheckResult, Evidence, Finding
from attest.render.html import render_html
from attest.render.text import render_text
from attest.runner import run_scan


class RenderTests(unittest.TestCase):
    def _report(self):
        finding = Finding(check_id="secrets", title="AWS access key id", severity="critical",
                          detail="A committed value matches the rule.",
                          evidence=[Evidence("line", "app.py:3", 'aws_key = "AKIA... (len=20)')])
        check = CheckResult(id="secrets", title="Committed secrets and keys", verdict="fail",
                            measured=True, summary="1 finding", findings=[finding])
        report = run_scan(repo=None, url=None, only=[])
        report.checks = [check]
        return report.to_dict()

    def test_html_has_the_verdict_and_the_evidence(self):
        page = render_html(self._report())
        self.assertIn("FAIL", page)
        self.assertIn("app.py:3", page)
        self.assertIn("data-theme", page)

    def test_text_lists_the_check(self):
        out = render_text(self._report())
        self.assertIn("Committed secrets and keys", out)
        self.assertIn("FAIL", out)

    def test_html_is_self_contained(self):
        page = render_html(self._report())
        self.assertNotIn("http://", page.split("<style>")[0])
        self.assertNotIn("<link rel=\"stylesheet\"", page)


if __name__ == "__main__":
    unittest.main()
