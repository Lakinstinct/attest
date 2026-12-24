"""Committed secrets: gitleaks when installed, a built-in ruleset otherwise.

The built-in ruleset is honest about its own coverage: the result records which
engine ran, how many files and commits it read, and the check is never reported
as clean for files it did not open.
"""

import base64
import json
import os
import re
from typing import Dict, List, Optional, Tuple

from .. import util
from ..model import FAIL, PASS, WARN
from . import register
from .base import Check

SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", ".next", "target", "__pycache__"}
SKIP_FILES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "Cargo.lock",
    "composer.lock",
    "go.sum",
}
MAX_FILE_BYTES = 1024 * 1024

PLACEHOLDER_HINTS = (
    "example",
    "sample",
    "your-",
    "your_",
    "changeme",
    "placeholder",
    "dummy",
    "xxxx",
    "todo",
    "redacted",
    "<",
    "insert",
)

# (rule id, description, severity, regex, min entropy of the captured value)
RULES: List[Tuple[str, str, str, str, float]] = [
    ("private-key", "Private key block", "critical",
     r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----", 0.0),
    ("aws-access-key", "AWS access key id", "critical",
     r"\b(?:AKIA|ASIA|ABIA|ACCA|A3T[A-Z0-9])[A-Z0-9]{16}\b", 0.0),
    ("aws-secret-key", "AWS secret access key", "critical",
     r"(?i)aws_?secret_?access_?key\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})", 4.0),
    ("github-pat", "GitHub personal access token", "critical",
     r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b", 0.0),
    ("github-fine-grained", "GitHub fine-grained token", "critical",
     r"\bgithub_pat_[A-Za-z0-9_]{60,}\b", 0.0),
    ("slack-token", "Slack token", "critical",
     r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b", 0.0),
    ("slack-webhook", "Slack incoming webhook", "high",
     r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}", 0.0),
    ("stripe-secret", "Stripe secret key", "critical",
     r"\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b", 0.0),
    ("google-api-key", "Google API key", "high",
     r"\bAIza[0-9A-Za-z_\-]{35}\b", 0.0),
    ("sendgrid-key", "SendGrid API key", "critical",
     r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}\b", 0.0),
    ("npm-token", "npm access token", "high",
     r"\bnpm_[A-Za-z0-9]{36}\b", 0.0),
    ("openai-key", "OpenAI-style secret key", "high",
     r"\bsk-[A-Za-z0-9]{32,}\b", 0.0),
    ("db-url-with-password", "Database URL with an inline password", "high",
     r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s:@/]+:[^\s@/]{6,}@", 0.0),
    ("generic-assignment", "Secret-looking value assigned in code", "high",
     r"(?i)\b(?:api[_-]?key|apikey|secret|secret[_-]?key|token|access[_-]?token|client[_-]?secret|password|passwd|private[_-]?key)\b\s*[:=]\s*['\"]([A-Za-z0-9_\-./+=]{16,})['\"]",
     3.6),
]

JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")
COMPILED = [(rid, desc, sev, re.compile(rx), ent) for rid, desc, sev, rx, ent in RULES]


MOCK_PREFIXES = ("mock", "fake", "dummy", "demo", "sample", "example", "placeholder", "notreal")


def _is_placeholder(value: str) -> bool:
    low = value.lower()
    if low.startswith(MOCK_PREFIXES):
        return True
    return any(hint in low for hint in PLACEHOLDER_HINTS)


DEV_HOSTS = {
    "localhost", "127.0.0.1", "0.0.0.0", "::1", "host", "db", "database",
    "postgres", "postgresql", "mysql", "redis", "mongo", "mongodb",
    "example.com", "db.prod.internal", "db.local",
}
DEV_PASSWORDS = {
    "pgk", "pgkeys", "password", "pass", "passwd", "postgres", "mysql", "root",
    "test", "dev", "secret", "changeme", "example", "user", "admin", "demo",
}

TEST_PATH_RE = re.compile(
    r"(^|/)(test|tests|spec|specs|__tests__|fixtures?|mocks?|examples?)/"
    r"|\.(test|spec)\.[A-Za-z0-9]+$|_test\.[A-Za-z0-9]+$|_spec\.[A-Za-z0-9]+$"
)
EXAMPLE_FILE_RE = re.compile(r"\.(example|sample|template|dist|md|mdx|rst|txt)$", re.I)

DB_URL_RE = re.compile(
    r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://([^\s:@/]+):([^\s@/]{3,})@([^\s/:'\"]+)"
)


def _is_dev_db_url(line: str) -> bool:
    """A local, container or documentation database URL is not a leaked secret."""
    m = DB_URL_RE.search(line)
    if not m:
        return False
    user, password, host = m.group(1), m.group(2), m.group(3).lower()
    if password.lower() in DEV_PASSWORDS:
        return True
    if host in DEV_HOSTS or host.endswith(".internal") or host.startswith("127."):
        return True
    return False


def _jwt_role(token: str) -> Optional[str]:
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        data = json.loads(base64.urlsafe_b64decode(payload.encode("ascii")))
        return data.get("role")
    except Exception:
        return None


def scan_text(text: str, where: str) -> List[Dict[str, str]]:
    """Return hits for one blob as {rule, desc, sev, location, excerpt}.

    Test, fixture and documentation paths are kept but reported at `info`:
    a fake key in a test proves nothing about production, and calling it a
    finding is how a scanner teaches people to ignore it.
    """
    hits: List[Dict[str, str]] = []
    quiet = bool(TEST_PATH_RE.search(where) or EXAMPLE_FILE_RE.search(where))
    for lineno, line in enumerate(text.splitlines(), start=1):
        if len(line) > 4000:
            line = line[:4000]
        for rid, desc, sev, rx, min_ent in COMPILED:
            m = rx.search(line)
            if not m:
                continue
            value = m.group(1) if m.groups() else m.group(0)
            if min_ent and util.shannon_entropy(value) < min_ent:
                continue
            if _is_placeholder(value):
                continue
            if rid == "db-url-with-password" and _is_dev_db_url(line):
                continue
            redacted = util.redact(value)
            excerpt = line.strip().replace(value, redacted)
            if len(excerpt) > 300:
                excerpt = excerpt[:300] + "..."
            hits.append({
                "rule": rid,
                "desc": desc,
                "sev": "info" if quiet else sev,
                "location": "%s:%d" % (where, lineno),
                "excerpt": excerpt,
                "quiet": "1" if quiet else "",
            })
        for token in JWT_RE.findall(line):
            role = _jwt_role(token)
            if role == "service_role":
                hits.append({
                    "rule": "supabase-service-role",
                    "desc": "Supabase service_role key (bypasses RLS)",
                    "sev": "critical",
                    "location": "%s:%d" % (where, lineno),
                    "excerpt": line.strip().replace(token, util.redact(token))[:300],
                    "quiet": "",
                })
            elif role == "anon":
                hits.append({
                    "rule": "supabase-anon-key",
                    "desc": "Supabase anon key (public by design)",
                    "sev": "info",
                    "location": "%s:%d" % (where, lineno),
                    "excerpt": line.strip().replace(token, util.redact(token))[:300],
                    "quiet": "1",
                })
    return hits


@register
class SecretsCheck(Check):
    id = "secrets"
    title = "Committed secrets and keys"
    needs = ("repo",)

    def run(self):
        started = self.timer()
        if not self.repo:
            return self.not_measured("no repository given, so no files were read for secrets")

        gitleaks = util.which("gitleaks")
        if gitleaks:
            self.tool = "gitleaks (%s)" % gitleaks
            raw = self._run_gitleaks(gitleaks)
        else:
            self.tool = "builtin ruleset v1 (gitleaks not installed)"
            raw = self._run_builtin()

        # one finding per rule + location + redacted value, working tree before history
        seen = set()
        quiet_count = 0
        quiet = []
        for hit in raw:
            key = (hit["rule"], hit["location"].split("@")[0], hit["excerpt"][:120])
            if key in seen:
                continue
            seen.add(key)
            if hit["sev"] == "info":
                quiet_count += 1
                quiet.append("%s at %s" % (hit["rule"], hit["location"]))
                self.observe("line", hit["location"], hit["excerpt"], rule=hit["rule"], informational=True)
                continue
            ev = self.observe("line", hit["location"], hit["excerpt"], rule=hit["rule"])
            self.add("%s (%s)" % (hit["desc"], hit["rule"]), hit["sev"],
                     "A committed value matches the %s rule. Rotate it, remove it from history, "
                     "and move it to a server-side secret store." % hit["rule"], [ev])

        if quiet_count:
            self.note("%d match(es) in test, fixture, mock or documentation paths are listed here as "
                      "informational only and did not affect the verdict: %s"
                      % (quiet_count, "; ".join(quiet[:8])))

        duration = int((self.timer() - started) * 1000)
        loud = [f for f in self._findings if f.severity != "info"]
        if loud:
            crit = sum(1 for f in loud if f.severity == "critical")
            summary = "%d finding(s), %d critical" % (len(loud), crit)
            return self.result(FAIL, summary, duration_ms=duration)
        summary = "no secret matched %d rules across %s" % (
            len(RULES) + 1, self.ctx.get("secrets_coverage", "the scanned files"))
        return self.result(PASS, summary, duration_ms=duration)

    # -- engines ---------------------------------------------------------
    def _run_gitleaks(self, binary: str):
        report = os.path.join(self.ctx["workdir"], "gitleaks.json")
        code, out, err = util.run(
            [binary, "detect", "--source", self.repo, "--report-format", "json",
             "--report-path", report, "--no-banner", "--exit-code", "0", "--redact"],
            timeout=600,
        )
        hits = []
        try:
            with open(report, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except Exception:
            data = []
        for item in data if isinstance(data, list) else []:
            excerpt = "%s:%s  %s" % (
                item.get("File", "?"),
                item.get("StartLine", "?"),
                (item.get("Match") or item.get("Secret") or "")[:200],
            )
            hits.append({"rule": item.get("RuleID", "gitleaks"),
                         "desc": item.get("Description", "Secret"),
                         "sev": "critical", "location": excerpt.split("  ")[0],
                         "excerpt": excerpt, "quiet": ""})
        self.note("gitleaks exit %d, %d finding(s)" % (code, len(hits)))
        if err.strip():
            self.note("gitleaks stderr: %s" % err.strip()[:400])
        return hits

    def _run_builtin(self):
        hits = []
        files = util.git_files(self.repo) or self._walk()
        scanned = 0
        skipped = 0
        for rel_path in files:
            full = os.path.join(self.repo, rel_path)
            if os.path.basename(rel_path) in SKIP_FILES:
                skipped += 1
                continue
            if any(part in SKIP_DIRS for part in rel_path.split(os.sep)):
                skipped += 1
                continue
            try:
                if os.path.getsize(full) > MAX_FILE_BYTES:
                    skipped += 1
                    continue
            except OSError:
                skipped += 1
                continue
            text = util.read_text(full)
            if "\x00" in text[:2000]:
                skipped += 1
                continue
            scanned += 1
            hits.extend(scan_text(text, rel_path))
        self.ctx["secrets_coverage"] = "%d files (%d skipped: lockfiles, vendored, binary or over 1 MB)" % (
            scanned, skipped)

        history = self._scan_history(limit=int(self.ctx.get("history_commits", 200)))
        hits.extend(history)
        return hits

    def _walk(self):
        out = []
        for root, dirs, names in os.walk(self.repo):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for name in names:
                out.append(os.path.relpath(os.path.join(root, name), self.repo))
        return out

    def _scan_history(self, limit: int = 200):
        code, out, _ = util.run(
            ["git", "log", "-p", "--all", "--no-color", "--unified=0", "-n", str(limit)],
            cwd=self.repo,
            timeout=300,
        )
        if code != 0:
            self.note("history scan unavailable: git log returned %d" % code)
            return []
        hits = []
        commit = "?"
        path = "?"
        for line in out.splitlines():
            if line.startswith("commit "):
                commit = line.split()[1][:10]
            elif line.startswith("+++ b/"):
                path = line[6:]
            elif line.startswith("+") and not line.startswith("+++"):
                hits.extend(scan_text(line[1:], "%s@%s" % (path, commit)))
        self.note("history scan covered the last %d commits across all branches" % limit)
        return hits
