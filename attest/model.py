"""Core data model.

Every finding must carry at least one Evidence object. The report renderer
refuses to render a finding without evidence, so an unobserved claim cannot
reach the page.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

PASS = "pass"
WARN = "warn"
FAIL = "fail"
NOT_MEASURED = "not_measured"
ERROR = "error"

VERDICTS = (PASS, WARN, FAIL, NOT_MEASURED, ERROR)
SEVERITIES = ("critical", "high", "medium", "low", "info")

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


@dataclass
class Evidence:
    """One observed fact. `location` is where it was seen (file:line, URL, TLS field).

    `excerpt` is the observed text with any secret value redacted.
    """

    kind: str  # file | line | http | tls | command | metadata
    location: str
    excerpt: str = ""
    detail: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {"kind": self.kind, "location": self.location}
        if self.excerpt:
            out["excerpt"] = self.excerpt
        if self.detail:
            out["detail"] = self.detail
        return out


@dataclass
class Finding:
    check_id: str
    title: str
    severity: str
    detail: str
    evidence: List[Evidence] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        if not self.evidence:
            raise ValueError(
                "finding %r has no evidence; unobserved findings are not reportable"
                % self.title
            )
        return {
            "check": self.check_id,
            "title": self.title,
            "severity": self.severity,
            "detail": self.detail,
            "evidence": [e.to_dict() for e in self.evidence],
        }


@dataclass
class CheckResult:
    id: str
    title: str
    verdict: str
    measured: bool
    summary: str
    tool: str = ""
    findings: List[Finding] = field(default_factory=list)
    evidence: List[Evidence] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    duration_ms: int = 0

    def worst_severity(self) -> str:
        if not self.findings:
            return "info"
        return max((f.severity for f in self.findings), key=lambda s: SEVERITY_RANK.get(s, 0))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "verdict": self.verdict,
            "measured": self.measured,
            "summary": self.summary,
            "tool": self.tool,
            "duration_ms": self.duration_ms,
            "worst_severity": self.worst_severity(),
            "findings": [f.to_dict() for f in self.findings],
            "evidence": [e.to_dict() for e in self.evidence],
            "notes": self.notes,
        }


@dataclass
class Report:
    targets: Dict[str, Any]
    checks: List[CheckResult]
    tool_version: str
    schema: str
    generated_at: str = field(default_factory=now_iso)
    started_at: str = field(default_factory=now_iso)
    duration_ms: int = 0
    command: str = ""
    environment: Dict[str, Any] = field(default_factory=dict)

    def counts(self) -> Dict[str, int]:
        c = {v: 0 for v in VERDICTS}
        for chk in self.checks:
            c[chk.verdict] = c.get(chk.verdict, 0) + 1
        return c

    def overall(self) -> Dict[str, Any]:
        counts = self.counts()
        measured = sum(1 for c in self.checks if c.measured)
        unmeasured = [c.id for c in self.checks if not c.measured]
        if counts[FAIL]:
            verdict = FAIL
            headline = "%d of %d checks failed" % (counts[FAIL], len(self.checks))
        elif counts[ERROR]:
            verdict = ERROR
            headline = "%d check(s) could not run" % counts[ERROR]
        elif unmeasured:
            verdict = NOT_MEASURED
            headline = "incomplete: %d of %d checks were not measured" % (
                len(unmeasured),
                len(self.checks),
            )
        elif counts[WARN]:
            verdict = WARN
            headline = "no failures, %d warning(s)" % counts[WARN]
        else:
            verdict = PASS
            headline = "all %d checks measured and clean" % measured
        return {
            "verdict": verdict,
            "headline": headline,
            "measured": measured,
            "not_measured": unmeasured,
            "counts": counts,
            "findings": sum(len(c.findings) for c in self.checks),
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema": self.schema,
            "tool": {"name": "attest", "version": self.tool_version},
            "generated_at": self.generated_at,
            "started_at": self.started_at,
            "duration_ms": self.duration_ms,
            "targets": self.targets,
            "command": self.command,
            "environment": self.environment,
            "overall": self.overall(),
            "checks": [c.to_dict() for c in self.checks],
        }

    def exit_code(self, fail_on: str = "high") -> int:
        """0 clean, 1 findings at or above fail_on, 2 incomplete."""
        rank = SEVERITY_RANK.get(fail_on, 3)
        for chk in self.checks:
            if chk.verdict == FAIL:
                if any(SEVERITY_RANK.get(f.severity, 0) >= rank for f in chk.findings):
                    return 1
        if self.overall()["verdict"] in (NOT_MEASURED, ERROR):
            return 2
        if self.counts()[FAIL]:
            return 1
        return 0
