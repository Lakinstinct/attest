"""Repository standard: the hygiene every maintained public repo is held to."""

import os
import re
from typing import List

from .. import util
from ..model import PASS, WARN
from . import register
from .base import Check

REQUIRED = [
    ("README", ("README.md", "README.rst", "readme.md"), "high",
     "A reader cannot tell what the project is or how to run it."),
    ("CHANGELOG", ("CHANGELOG.md", "CHANGELOG", "CHANGES.md", "HISTORY.md"), "medium",
     "Releases cannot be followed without a changelog."),
    ("CONTRIBUTING", ("CONTRIBUTING.md", "CONTRIBUTING", "docs/CONTRIBUTING.md"), "low",
     "No contribution route is documented."),
    ("SECURITY", ("SECURITY.md", ".github/SECURITY.md"), "medium",
     "No private channel is published for reporting a vulnerability."),
    ("CODE_OF_CONDUCT", ("CODE_OF_CONDUCT.md", ".github/CODE_OF_CONDUCT.md"), "info",
     "No code of conduct is published."),
    ("ISSUE_TEMPLATE", (".github/ISSUE_TEMPLATE", ".github/ISSUE_TEMPLATE.md"), "low",
     "Issues arrive without structure."),
    ("PULL_REQUEST_TEMPLATE", (".github/PULL_REQUEST_TEMPLATE.md", "PULL_REQUEST_TEMPLATE.md"), "low",
     "Pull requests arrive without a checklist."),
    ("CI workflow", (".github/workflows", ".gitlab-ci.yml", ".circleci"), "medium",
     "Nothing runs the tests on push, so a regression ships silently."),
    ("gitignore", (".gitignore",), "medium",
     "Nothing stops build output, dependencies or local secrets from being committed."),
]


@register
class RepoStandardCheck(Check):
    id = "repo_standard"
    title = "Repository standard"
    needs = ("repo",)

    def run(self):
        started = self.timer()
        if not self.repo:
            return self.not_measured("no repository given, so no repository layout was read")
        self.tool = "git + filesystem (builtin)"

        files = set(util.git_files(self.repo))
        present, missing = [], []
        for name, candidates, severity, why in REQUIRED:
            hit = next((c for c in candidates if c in files or os.path.exists(os.path.join(self.repo, c))), None)
            if hit:
                present.append("%s -> %s" % (name, hit))
            else:
                missing.append((name, severity, why, candidates))

        for name, severity, why, candidates in missing:
            ev = self.observe("metadata", "repository root",
                              "none of %s present; %d tracked files listed" % (", ".join(candidates), len(files)))
            self.add("Missing %s" % name, severity, why, [ev])

        self.note("present: " + "; ".join(present) if present else "no standard files present")

        # CI badge in the README
        readme = next((c for c in ("README.md", "README.rst", "readme.md")
                       if os.path.exists(os.path.join(self.repo, c))), None)
        if readme:
            text = util.read_text(os.path.join(self.repo, readme), 40000)
            if not re.search(r"(shields\.io|badge\.svg|github\.com/[^)\s]+/actions/workflows)", text):
                self.add("No CI badge in the README", "low",
                         "A maintained repo shows its build state at the top of the README.",
                         [self.observe("file", readme, "no shields.io or workflow badge found in %d bytes" % len(text))])

        # Pinned dependency versions
        unpinned: List[str] = []
        pkg = os.path.join(self.repo, "package.json")
        if os.path.isfile(pkg):
            import json

            try:
                data = json.loads(util.read_text(pkg))
            except Exception:
                data = {}
            for section in ("dependencies", "devDependencies"):
                for name, spec in (data.get(section) or {}).items():
                    if re.match(r"^[\^~]|^>|^\*$|^latest$", str(spec).strip()):
                        unpinned.append("%s@%s (%s)" % (name, spec, section))
        req = os.path.join(self.repo, "requirements.txt")
        if os.path.isfile(req):
            for line in util.read_text(req).splitlines():
                line = line.split("#")[0].strip()
                if line and not line.startswith("-") and "==" not in line:
                    unpinned.append(line[:80])
        if unpinned:
            self.add("Unpinned dependency versions", "medium",
                     "%d dependency spec(s) float instead of pinning an exact version, so two "
                     "installs can resolve differently." % len(unpinned),
                     [self.observe("file", "package.json/requirements.txt", "; ".join(unpinned[:10]),
                                   total=len(unpinned))])

        # Branch and pull-request discipline
        branch = util.git_branch(self.repo)
        merges = util.git_merge_commits(self.repo)
        tags = util.git_tags(self.repo)
        log = util.git_log(self.repo, 5)
        self.observe("command", "git rev-parse --abbrev-ref HEAD", branch or "(detached)",
                     branch=branch, merge_commits=merges, tags=len(tags))
        if not tags:
            self.add("No tagged release", "medium",
                     "Nothing marks a released state, so a deployed build cannot be traced back to a commit.",
                     [self.observe("command", "git tag --list", "(empty)", tags=0)])
        if merges == 0:
            self.add("No merge commits in history", "low",
                     "Work never landed through a reviewed branch, so there is no pull-request trail.",
                     [self.observe("command", "git log --merges --oneline -n 200", "(no merge commit in the last 200)",
                                   recent=log[:3])])
        if branch and branch not in ("main", "master") and branch:
            self.note("scanned on branch %r; a release branch should be merged to main" % branch)

        duration = int((self.timer() - started) * 1000)
        verdict = self.verdict_from_findings("high")
        summary = "%d of %d standard items present, %d finding(s)" % (
            len(present), len(REQUIRED), len(self._findings))
        return self.result(verdict, summary, duration_ms=duration)
