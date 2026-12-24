"""Licence state: what the repository declares, and whether dependency licences
conflict with it."""

import json
import os
import re
from typing import Dict, List, Optional, Tuple

from .. import util
from ..model import PASS, WARN
from . import register
from .base import Check

# Fingerprints are matched against the first 4 KB of the licence file.
FINGERPRINTS: List[Tuple[str, List[str]]] = [
    ("GPL-3.0", ["gnu general public license", "version 3, 29 june 2007"]),
    ("AGPL-3.0", ["gnu affero general public license", "version 3, 19 november 2007"]),
    ("LGPL-3.0", ["gnu lesser general public license", "version 3, 29 june 2007"]),
    ("GPL-2.0", ["gnu general public license", "version 2, june 1991"]),
    ("Apache-2.0", ["apache license", "version 2.0, january 2004"]),
    ("MIT", ["permission is hereby granted, free of charge"]),
    ("BSD-3-Clause", ["redistribution and use in source and binary forms", "neither the name of"]),
    ("BSD-2-Clause", ["redistribution and use in source and binary forms"]),
    ("MPL-2.0", ["mozilla public license version 2.0"]),
    ("Unlicense", ["this is free and unencumbered software released into the public domain"]),
    ("CC0-1.0", ["cc0 1.0 universal"]),
    ("PolyForm-Noncommercial-1.0.0", ["polyform noncommercial license"]),
    ("Elastic-2.0", ["elastic license 2.0"]),
    ("BSL-1.1", ["business source license"]),
]

COPYLEFT = {"GPL-3.0", "GPL-2.0", "AGPL-3.0", "LGPL-3.0", "MPL-2.0", "Elastic-2.0", "BSL-1.1"}
STRONG_COPYLEFT = {"GPL-3.0", "GPL-2.0", "AGPL-3.0"}
PERMISSIVE = {"MIT", "Apache-2.0", "BSD-3-Clause", "BSD-2-Clause", "ISC", "Unlicense", "CC0-1.0"}

LICENCE_FILES = ("LICENSE", "LICENSE.md", "LICENSE.txt", "LICENCE", "LICENCE.md", "COPYING", "COPYING.md")


def detect_repo_licence(repo: str) -> Tuple[Optional[str], Optional[str], str]:
    """Return (spdx id, file path, first matched line)."""
    for name in LICENCE_FILES:
        path = os.path.join(repo, name)
        if not os.path.isfile(path):
            continue
        head = util.read_text(path, 8000).lower()
        for spdx, needles in FINGERPRINTS:
            if all(n in head for n in needles):
                line = ""
                for raw in util.read_text(path, 8000).splitlines():
                    if raw.strip():
                        line = raw.strip()[:160]
                        break
                return spdx, name, line
        return "unknown", name, util.read_text(path, 200).splitlines()[0][:160] if util.read_text(path, 200) else ""
    return None, None, ""


def declared_licence(repo: str) -> Optional[str]:
    data = None
    pkg = os.path.join(repo, "package.json")
    if os.path.isfile(pkg):
        try:
            data = json.loads(util.read_text(pkg))
        except Exception:
            data = None
        if isinstance(data, dict) and data.get("license"):
            return str(data["license"])
    pyproject = os.path.join(repo, "pyproject.toml")
    if os.path.isfile(pyproject):
        m = re.search(r'^\s*license\s*=\s*"([^"]+)"', util.read_text(pyproject), re.M)
        if m:
            return m.group(1)
    return None


def dependency_licences(repo: str) -> List[Tuple[str, str, str]]:
    """(name, licence, source) from lockfiles that carry licence metadata."""
    out: List[Tuple[str, str, str]] = []
    lock = os.path.join(repo, "package-lock.json")
    if os.path.isfile(lock):
        try:
            data = json.loads(util.read_text(lock))
        except Exception:
            data = {}
        packages = data.get("packages") if isinstance(data, dict) else None
        if isinstance(packages, dict):
            for path, meta in packages.items():
                if not path or not isinstance(meta, dict):
                    continue
                name = meta.get("name") or path.split("node_modules/")[-1]
                licence = meta.get("license")
                if licence:
                    out.append((name, str(licence), "package-lock.json"))
    return out


@register
class LicenceCheck(Check):
    id = "licences"
    title = "Licence conflicts"
    needs = ("repo",)

    def run(self):
        started = self.timer()
        if not self.repo:
            return self.not_measured("no repository given, so no licence file was read")
        self.tool = "SPDX fingerprint match (builtin)"

        spdx, path, line = detect_repo_licence(self.repo)
        declared = declared_licence(self.repo)

        if not spdx:
            ev = self.observe("file", "LICENSE", "no LICENSE, LICENCE, COPYING or LICENSE.md at the repository root")
            self.add("No licence file", "high",
                     "Without a licence the code is all-rights-reserved by default, and nobody may reuse it.",
                     [ev])
            return self.result(WARN, "no licence file found", duration_ms=int((self.timer() - started) * 1000))

        ev = self.observe("file", path, line, spdx=spdx)
        self.note("repository licence detected: %s (%s)" % (spdx, path))
        if declared and declared.upper() not in spdx.upper() and spdx.upper() not in declared.upper():
            self.add("Declared licence does not match the licence file", "medium",
                     "package/pyproject declares %s while %s contains %s." % (declared, path, spdx),
                     [ev, self.observe("file", "package.json/pyproject.toml", "declared: %s" % declared)])

        deps = dependency_licences(self.repo)
        self.note("read licence metadata for %d dependency(ies) from lockfiles" % len(deps))
        conflicts = 0
        for name, licence, source in deps:
            base = licence.split(" OR ")[0].split(" AND ")[0].strip()
            if spdx in PERMISSIVE and base in STRONG_COPYLEFT:
                conflicts += 1
                self.add("Copyleft dependency in a permissive project", "high",
                         "%s is %s but the project is %s: shipping it makes the combined work "
                         "subject to %s terms." % (name, base, spdx, base),
                         [self.observe("metadata", "%s (%s)" % (name, source), "licence: %s" % licence)])
            elif base not in PERMISSIVE and base not in COPYLEFT:
                self.add("Dependency with an unrecognised licence", "low",
                         "%s declares %s, which needs a manual read before redistribution." % (name, licence),
                         [self.observe("metadata", "%s (%s)" % (name, source), "licence: %s" % licence)])

        duration = int((self.timer() - started) * 1000)
        verdict = self.verdict_from_findings("high")
        summary = "%s repository licence, %d dependency licence(s) read, %d conflict(s)" % (
            spdx, len(deps), conflicts)
        return self.result(verdict, summary, duration_ms=duration)
