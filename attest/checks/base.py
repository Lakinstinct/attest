"""Base class for checks: holds the target context and the result helpers."""

import time
from typing import Any, Dict, List, Optional

from ..model import (ERROR, FAIL, NOT_MEASURED, PASS, WARN, CheckResult, Evidence,
                     Finding)


class Check:
    id = "base"
    title = "Base check"
    needs = ()  # subset of {"repo", "url", "supabase"}

    def __init__(self, ctx: Dict[str, Any]):
        self.ctx = ctx
        self.repo: Optional[str] = ctx.get("repo_path")
        self.url: Optional[str] = ctx.get("url")
        self._findings: List[Finding] = []
        self._evidence: List[Evidence] = []
        self._notes: List[str] = []
        self.tool = ""

    # -- helpers ---------------------------------------------------------
    def add(self, title: str, severity: str, detail: str, evidence: List[Evidence]) -> None:
        self._findings.append(
            Finding(check_id=self.id, title=title, severity=severity, detail=detail, evidence=evidence)
        )

    def observe(self, kind: str, location: str, excerpt: str = "", **detail: Any) -> Evidence:
        ev = Evidence(kind=kind, location=location, excerpt=excerpt, detail=detail)
        self._evidence.append(ev)
        return ev

    def note(self, text: str) -> None:
        self._notes.append(text)

    # -- contract --------------------------------------------------------
    def run(self) -> CheckResult:  # pragma: no cover - overridden
        raise NotImplementedError

    def result(self, verdict: str, summary: str, measured: bool = True,
               duration_ms: int = 0) -> CheckResult:
        return CheckResult(
            id=self.id,
            title=self.title,
            verdict=verdict,
            measured=measured,
            summary=summary,
            tool=self.tool,
            findings=self._findings,
            evidence=self._evidence,
            notes=self._notes,
            duration_ms=duration_ms,
        )

    def not_measured(self, reason: str) -> CheckResult:
        self.note(reason)
        return self.result(NOT_MEASURED, reason, measured=False)

    def verdict_from_findings(self, fail_at: str = "high") -> str:
        from ..model import SEVERITY_RANK

        rank = SEVERITY_RANK.get(fail_at, 3)
        if any(SEVERITY_RANK.get(f.severity, 0) >= rank for f in self._findings):
            return FAIL
        if self._findings:
            return WARN
        return PASS

    @staticmethod
    def timer() -> float:
        return time.time()
