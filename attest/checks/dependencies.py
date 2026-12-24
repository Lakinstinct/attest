"""Dependency vulnerabilities, via the free OSV.dev API (no key, no paid service).

Manifests are read from the repository, exact versions are resolved where a
lockfile or an exact pin exists, and each version is queried against OSV.
Ranges that cannot be resolved to an exact version are reported as not checked
rather than guessed at.
"""

import json
import os
import re
from typing import Dict, List, Tuple

from .. import util
from ..model import FAIL, PASS, WARN
from . import register
from .base import Check

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
CHUNK = 100

CVSS_FLOOR = [  # (min score, severity label)
    (9.0, "critical"),
    (7.0, "high"),
    (4.0, "medium"),
    (0.1, "low"),
]


def _pkg(name: str, version: str, ecosystem: str, source: str) -> Dict[str, str]:
    return {"name": name, "version": version, "ecosystem": ecosystem, "source": source}


def _read_json(path: str):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return None


def collect_packages(repo: str) -> Tuple[List[Dict[str, str]], List[str]]:
    """Return (packages, unresolved) from the manifests we understand."""
    packages: List[Dict[str, str]] = []
    unresolved: List[str] = []

    lock = os.path.join(repo, "package-lock.json")
    data = _read_json(lock)
    if isinstance(data, dict) and isinstance(data.get("packages"), dict):
        for path, meta in data["packages"].items():
            if not path or not isinstance(meta, dict):
                continue
            name = meta.get("name") or path.split("node_modules/")[-1]
            version = meta.get("version")
            if name and version:
                packages.append(_pkg(name, version, "npm", "package-lock.json"))
    elif isinstance(data, dict) and isinstance(data.get("dependencies"), dict):
        for name, meta in data["dependencies"].items():
            if isinstance(meta, dict) and meta.get("version"):
                packages.append(_pkg(name, meta["version"], "npm", "package-lock.json"))

    pkg_json = _read_json(os.path.join(repo, "package.json"))
    if isinstance(pkg_json, dict) and not packages:
        for section in ("dependencies", "devDependencies"):
            for name, spec in (pkg_json.get(section) or {}).items():
                version = util.parse_semverish(str(spec))
                if re.match(r"^\d+\.\d+\.\d+", version):
                    packages.append(_pkg(name, version, "npm", "package.json (%s)" % section))
                else:
                    unresolved.append("%s@%s (%s, range not resolvable without a lockfile)" % (name, spec, section))

    req = os.path.join(repo, "requirements.txt")
    if os.path.isfile(req):
        for line in util.read_text(req).splitlines():
            line = line.split("#")[0].strip()
            if not line or line.startswith("-"):
                continue
            m = re.match(r"^([A-Za-z0-9_.\-\[\]]+)\s*==\s*([0-9][^\s;]*)", line)
            if m:
                packages.append(_pkg(m.group(1).split("[")[0], m.group(2), "PyPI", "requirements.txt"))
            else:
                unresolved.append("%s (not pinned with ==)" % line[:80])

    pyproject = os.path.join(repo, "pyproject.toml")
    if os.path.isfile(pyproject):
        text = util.read_text(pyproject)
        for block in re.findall(r"dependencies\s*=\s*\[(.*?)\]", text, re.S):
            for spec in re.findall(r"['\"]([^'\"]+)['\"]", block):
                m = re.match(r"^([A-Za-z0-9_.\-]+)\s*==\s*([0-9][^\s;]*)", spec)
                if m:
                    packages.append(_pkg(m.group(1), m.group(2), "PyPI", "pyproject.toml"))
                else:
                    unresolved.append("%s (pyproject range)" % spec[:80])

    gomod = os.path.join(repo, "go.mod")
    if os.path.isfile(gomod):
        for line in util.read_text(gomod).splitlines():
            m = re.match(r"^\s*([\w./\-]+)\s+v([0-9][\w.\-+]*)", line)
            if m:
                packages.append(_pkg(m.group(1), m.group(2), "Go", "go.mod"))

    cargo = os.path.join(repo, "Cargo.lock")
    if os.path.isfile(cargo):
        text = util.read_text(cargo)
        for name, version in re.findall(r'name\s*=\s*"([^"]+)"\s*\nversion\s*=\s*"([^"]+)"', text):
            packages.append(_pkg(name, version, "crates.io", "Cargo.lock"))

    composer = _read_json(os.path.join(repo, "composer.lock"))
    if isinstance(composer, dict):
        for section in ("packages", "packages-dev"):
            for meta in composer.get(section) or []:
                if meta.get("name") and meta.get("version"):
                    packages.append(_pkg(meta["name"], meta["version"].lstrip("v"), "Packagist", "composer.lock"))

    # de-duplicate on (name, version, ecosystem)
    seen = set()
    unique = []
    for p in packages:
        key = (p["name"], p["version"], p["ecosystem"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(p)
    return unique, unresolved


def _severity(vuln: Dict) -> str:
    db = vuln.get("database_specific") or {}
    label = (db.get("severity") or "").lower()
    if label in ("critical", "high", "moderate", "medium", "low"):
        return "medium" if label == "moderate" else label
    for sev in vuln.get("severity") or []:
        score = sev.get("score") or ""
        m = re.search(r"(\d+\.\d+)$", score)
        if m:
            value = float(m.group(1))
            for floor, name in CVSS_FLOOR:
                if value >= floor:
                    return name
    return "medium"


def _fixed_in(vuln: Dict) -> List[str]:
    fixed = []
    for affected in vuln.get("affected") or []:
        for rng in affected.get("ranges") or []:
            for event in rng.get("events") or []:
                if event.get("fixed"):
                    fixed.append(event["fixed"])
    return sorted(set(fixed))


def _fetch_vuln(vuln_id: str) -> Dict:
    if not vuln_id:
        return {}
    resp = util.http_get("https://api.osv.dev/v1/vulns/%s" % vuln_id, timeout=20)
    if resp["error"] or resp["status"] != 200:
        return {}
    try:
        return json.loads(resp["body"])
    except Exception:
        return {}


@register
class DependencyCheck(Check):
    id = "dependencies"
    title = "Dependency vulnerabilities"
    needs = ("repo",)

    def run(self):
        started = self.timer()
        if not self.repo:
            return self.not_measured("no repository given, so no manifest was read")
        self.tool = "OSV.dev querybatch (open API, no key)"
        packages, unresolved = collect_packages(self.repo)
        if not packages:
            manifests = [n for n in ("package.json", "package-lock.json", "requirements.txt",
                                     "pyproject.toml", "go.mod", "Cargo.lock", "composer.lock")
                         if os.path.isfile(os.path.join(self.repo, n))]
            if manifests and not unresolved:
                return self.result(PASS, "no third-party dependency is declared (%s), so there is "
                                         "nothing to match against OSV" % ", ".join(manifests),
                                   duration_ms=int((self.timer() - started) * 1000))
            reason = "no manifest with resolvable exact versions was found"
            if unresolved:
                reason += "; %d range(s) could not be resolved without a lockfile" % len(unresolved)
            return self.not_measured(reason)

        self.note("queried %d package version(s) against OSV" % len(packages))
        for item in unresolved[:20]:
            self.note("not checked: %s" % item)

        vulns: List[Tuple[Dict, Dict]] = []
        for i in range(0, len(packages), CHUNK):
            chunk = packages[i:i + CHUNK]
            payload = {"queries": [
                {"package": {"name": p["name"], "ecosystem": p["ecosystem"]}, "version": p["version"]}
                for p in chunk
            ]}
            resp = util.http_post_json(OSV_BATCH, payload, timeout=60)
            if resp["error"]:
                return self.result("error", "OSV query failed: %s" % resp["error"],
                                   measured=False, duration_ms=int((self.timer() - started) * 1000))
            if resp["status"] != 200:
                return self.result("error", "OSV returned HTTP %s" % resp["status"],
                                   measured=False, duration_ms=int((self.timer() - started) * 1000))
            try:
                data = json.loads(resp["body"])
            except Exception as exc:
                return self.result("error", "OSV response was not JSON: %s" % exc,
                                   measured=False, duration_ms=int((self.timer() - started) * 1000))
            for pkg, result in zip(chunk, data.get("results") or []):
                for vuln in result.get("vulns") or []:
                    vulns.append((pkg, vuln))

        lookups = [0]
        enriched = []
        for pkg, vuln in vulns:
            if not _fixed_in(vuln) and lookups[0] < 40:
                lookups[0] += 1
                full = _fetch_vuln(vuln.get("id", ""))
                if full:
                    vuln = full
            enriched.append((pkg, vuln))
        vulns = enriched

        for pkg, vuln in vulns:
            sev = _severity(vuln)
            fixed = _fixed_in(vuln)
            aliases = ", ".join(vuln.get("aliases") or []) or "-"
            summary_text = (vuln.get("summary") or vuln.get("details") or "").strip()
            summary_text = " ".join(summary_text.split())[:240]
            ev = self.observe(
                "metadata",
                "%s %s@%s" % (pkg["ecosystem"], pkg["name"], pkg["version"]),
                "%s: %s" % (vuln.get("id"), summary_text or "(advisory record has no summary)"),
                advisory=vuln.get("id"),
                aliases=aliases,
                manifest=pkg["source"],
                fixed_in=fixed,
            )
            self.add(
                "%s in %s@%s" % (vuln.get("id"), pkg["name"], pkg["version"]),
                sev,
                "%s. Fixed in: %s." % ((summary_text or "Known vulnerability")[:300],
                                       ", ".join(fixed) if fixed else "no fixed version published"),
                [ev],
            )

        duration = int((self.timer() - started) * 1000)
        if not vulns:
            return self.result(PASS, "%d package version(s) checked, no advisory matched" % len(packages),
                               duration_ms=duration)
        verdict = self.verdict_from_findings("high")
        return self.result(verdict, "%d advisory match(es) across %d package version(s)"
                           % (len(vulns), len(packages)), duration_ms=duration)
