"""Terminal report."""

from typing import Dict, Any

MARK = {
    "pass": "PASS",
    "warn": "WARN",
    "fail": "FAIL",
    "not_measured": "NOT MEASURED",
    "error": "ERROR",
}


def render_text(report: Dict[str, Any]) -> str:
    lines = []
    overall = report["overall"]
    targets = report["targets"]
    lines.append("attest %s  %s" % (report["tool"]["version"], report["generated_at"]))
    if targets.get("repo", {}).get("input"):
        lines.append("repo: %s" % targets["repo"]["input"])
    if targets.get("url"):
        lines.append("url:  %s" % targets["url"])
    lines.append("")
    lines.append("VERDICT: %s - %s" % (overall["verdict"].upper().replace("_", " "), overall["headline"]))
    lines.append("")
    width = max(len(c["title"]) for c in report["checks"]) if report["checks"] else 10
    for check in report["checks"]:
        mark = MARK.get(check["verdict"], check["verdict"])
        lines.append("  %-*s  %-12s  %s" % (width, check["title"], mark, check["summary"]))
        for finding in check["findings"]:
            lines.append("      [%s] %s" % (finding["severity"], finding["title"]))
            for ev in finding["evidence"]:
                lines.append("          %s: %s" % (ev["location"], ev.get("excerpt", "")[:160]))
        for note in check.get("notes", []):
            lines.append("      note: %s" % note)
    lines.append("")
    counts = overall["counts"]
    lines.append("checks: %d pass, %d warn, %d fail, %d not measured, %d error"
                 % (counts["pass"], counts["warn"], counts["fail"], counts["not_measured"], counts["error"]))
    if overall["not_measured"]:
        lines.append("not measured: %s" % ", ".join(overall["not_measured"]))
    lines.append("No verdict above was inferred: every finding lists the observation behind it.")
    return "\n".join(lines)
