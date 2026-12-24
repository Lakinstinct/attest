"""The per-build security pass, as measurable items.

Each item states what it read. An item whose input is missing is listed as not
run, and the check cannot report a clean pass while an item is unrun.
"""

import json
import os
import re
from typing import List

from .. import util
from ..model import PASS, WARN
from . import register
from .base import Check

ENV_PATTERNS = re.compile(r"(^|/)\.env$|(^|/)\.env\.(local|production|development|prod)$")
ENV_TEMPLATE = re.compile(r"\.(example|sample|template|dist|defaults)$")
SECRET_SHAPES = [
    (r"\bsk_(?:live|test)_[A-Za-z0-9]{16,}", "Stripe secret key"),
    (r"\bgh[pousr]_[A-Za-z0-9]{36,}", "GitHub token"),
    (r"\bAIza[0-9A-Za-z_\-]{35}\b", "Google API key"),
    (r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}\b", "SendGrid key"),
    (r"\beyJ[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}", "JWT"),
]


@register
class BuildPassCheck(Check):
    id = "build_pass"
    title = "Per-build security pass"
    needs = ("repo",)

    def run(self):
        started = self.timer()
        if not self.repo:
            return self.not_measured("no repository given, so the build pass had nothing to read")
        self.tool = "filesystem + git + HTTP (builtin)"
        ran: List[str] = []
        unrun: List[str] = []

        files = util.git_files(self.repo)

        # 1. environment files must not be committed
        committed_env = [f for f in files if ENV_PATTERNS.search(f) and not ENV_TEMPLATE.search(f)]
        ran.append("env files committed")
        if committed_env:
            valued = []
            for f in committed_env[:10]:
                body = util.read_text(os.path.join(self.repo, f), 20000)
                if re.search(r"(?m)^[A-Z0-9_]{3,}=\s*[^\s#]{6,}", body):
                    valued.append(f)
            if valued:
                self.add("Environment file committed with values", "critical",
                         "A .env file is tracked and carries real-looking values, so they are in the "
                         "repository and its history.",
                         [self.observe("file", f, "tracked environment file with values") for f in valued[:5]])
            else:
                self.observe("file", ", ".join(committed_env[:5]),
                             "tracked environment file(s) with no non-placeholder value")
        else:
            self.observe("command", "git ls-files", "no tracked .env file among %d files" % len(files))

        # 2. gitignore must cover env files
        gitignore = os.path.join(self.repo, ".gitignore")
        if os.path.isfile(gitignore):
            text = util.read_text(gitignore)
            ran.append("gitignore covers env")
            if not re.search(r"(?m)^\s*\.env", text):
                self.add(".gitignore does not cover .env", "medium",
                         "Nothing stops a local .env from being committed on the next add.",
                         [self.observe("file", ".gitignore", "no .env rule in %d lines" % len(text.splitlines()))])
            else:
                self.observe("file", ".gitignore", ".env rule present")
        else:
            unrun.append("gitignore covers env")

        # 3. secrets in the built bundle
        build_dir = self.ctx.get("build_dir")
        if build_dir and os.path.isdir(build_dir):
            ran.append("built bundle secret scan")
            scanned = 0
            for root, dirs, names in os.walk(build_dir):
                dirs[:] = [d for d in dirs if d not in (".git", "node_modules")]
                for name in names:
                    if not name.endswith((".js", ".mjs", ".css", ".html", ".map")):
                        continue
                    path = os.path.join(root, name)
                    if os.path.getsize(path) > 8 * 1024 * 1024:
                        continue
                    text = util.read_text(path, 8 * 1024 * 1024)
                    scanned += 1
                    for pattern, label in SECRET_SHAPES:
                        for m in re.finditer(pattern, text):
                            value = m.group(0)
                            self.add("%s in the client bundle" % label, "critical",
                                     "A shipped asset contains a secret-shaped value, so it is public.",
                                     [self.observe("file", util.rel(path, build_dir),
                                                   util.redact(value), bytes=len(text))])
            self.note("%d built asset(s) scanned in %s" % (scanned, build_dir))
        else:
            unrun.append("built bundle secret scan (no --build-dir given)")

        # 4. a released state is tagged
        tags = util.git_tags(self.repo)
        ran.append("release tagged")
        if tags:
            self.observe("command", "git tag --list", ", ".join(tags[:10]))
        else:
            self.observe("command", "git tag --list", "(empty; the repository standard check reports this)")

        # 5. CI runs the tests
        workflows = os.path.join(self.repo, ".github", "workflows")
        if os.path.isdir(workflows):
            ran.append("CI runs tests")
            names = [n for n in os.listdir(workflows) if n.endswith((".yml", ".yaml"))]
            body = "\n".join(util.read_text(os.path.join(workflows, n)) for n in names)
            self.observe("file", ".github/workflows", "%d workflow(s): %s" % (len(names), ", ".join(names)))
            if not re.search(r"(pytest|npm test|yarn test|go test|cargo test|unittest|vitest|jest)", body):
                self.add("CI does not run a test suite", "medium",
                         "The workflow exists but no test command was found in it.",
                         [self.observe("file", ".github/workflows", "no test command matched")])
        else:
            unrun.append("CI runs tests (no workflow directory)")

        # 6. request id on the live service
        if self.url:
            ran.append("request id header")
            resp = util.http_get(self.url, follow=True)
            if resp["error"]:
                unrun.append("request id header (request failed)")
            else:
                rid = resp["headers"].get("x-request-id") or resp["headers"].get("cf-ray")
                if rid:
                    self.observe("http", resp["final_url"], "request id header present: %s" % rid[:80])
                else:
                    self.add("No request id on responses", "low",
                             "A failing call cannot be traced end to end without a request id.",
                             [self.observe("http", resp["final_url"],
                                           "no x-request-id header; headers: %s"
                                           % ", ".join(sorted(resp["headers"]))[:300])])
        else:
            unrun.append("request id header (no URL given)")

        for item in unrun:
            self.note("not run: %s" % item)

        duration = int((self.timer() - started) * 1000)
        verdict = self.verdict_from_findings("high")
        summary = "%d item(s) run, %d not run, %d finding(s)" % (len(ran), len(unrun), len(self._findings))
        result = self.result(verdict, summary, duration_ms=duration)
        if unrun and verdict == PASS:
            result.verdict = WARN
            result.summary = summary + "; a clean pass is not claimed while items are unrun"
        return result
