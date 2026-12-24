import unittest

from attest.model import (ERROR, FAIL, NOT_MEASURED, PASS, WARN, CheckResult,
                          Evidence, Finding, Report)


def _check(verdict, measured=True, findings=None):
    return CheckResult(id="x", title="X", verdict=verdict, measured=measured,
                       summary="", findings=findings or [])


class ModelTests(unittest.TestCase):
    def _report(self, checks):
        return Report(targets={}, checks=checks, tool_version="1.00", schema="attest.report/1")

    def test_clean_report_passes(self):
        r = self._report([_check(PASS), _check(PASS)])
        self.assertEqual(r.overall()["verdict"], PASS)

    def test_unmeasured_check_makes_the_scan_incomplete(self):
        r = self._report([_check(PASS), _check(NOT_MEASURED, measured=False)])
        self.assertEqual(r.overall()["verdict"], NOT_MEASURED)
        self.assertIn("incomplete", r.overall()["headline"])

    def test_fail_beats_everything(self):
        r = self._report([_check(FAIL), _check(NOT_MEASURED, measured=False)])
        self.assertEqual(r.overall()["verdict"], FAIL)

    def test_error_is_incomplete(self):
        r = self._report([_check(ERROR, measured=False)])
        self.assertEqual(r.overall()["verdict"], ERROR)

    def test_finding_without_evidence_raises(self):
        bad = Finding(check_id="x", title="Unproven", severity="high", detail="", evidence=[])
        with self.assertRaises(ValueError):
            bad.to_dict()

    def test_finding_with_evidence_serialises(self):
        good = Finding(check_id="x", title="Proven", severity="high", detail="d",
                       evidence=[Evidence("file", "a.py:1", "x")])
        self.assertEqual(good.to_dict()["evidence"][0]["location"], "a.py:1")

    def test_exit_code_incomplete(self):
        r = self._report([_check(NOT_MEASURED, measured=False)])
        self.assertEqual(r.exit_code(), 2)


if __name__ == "__main__":
    unittest.main()
