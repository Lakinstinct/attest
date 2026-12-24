"""Debug, admin and config routes left reachable on a live URL.

Every probe is a plain GET. A response only becomes a finding when its body
carries a signature that the root page does not, so an SPA that answers 200 to
every path is reported as exactly that instead of as an exposed admin panel.
"""

import hashlib
import json
import re
from typing import Dict, List, Tuple

from .. import util
from ..model import FAIL, PASS, WARN
from . import register
from .base import Check

# (path, signature regex, severity, description)
PROBES: List[Tuple[str, str, str, str]] = [
    ("/.git/config", r"\[core\]|repositoryformatversion", "critical",
     "Git repository metadata is downloadable, which leaks the full history."),
    ("/.env", r"(?m)^[A-Z0-9_]{3,}=.{6,}$", "critical",
     "An environment file is downloadable, which usually carries database and API credentials."),
    ("/.env.local", r"(?m)^[A-Z0-9_]{3,}=.{6,}$", "critical",
     "A local environment file is downloadable."),
    ("/server-status", r"Apache Server Status|Server uptime", "high",
     "Apache server-status is public and shows live requests."),
    ("/actuator/env", r'"activeProfiles"|"propertySources"', "critical",
     "Spring Actuator environment is public and prints configuration, including secrets."),
    ("/actuator/health", r'"status"\s*:\s*"UP"', "low",
     "Spring Actuator health endpoint is public."),
    ("/phpinfo.php", r"PHP Version|phpinfo\(\)", "high",
     "phpinfo output is public and describes the server build and paths."),
    ("/debug", r"debug|stack ?trace", "medium",
     "A debug page answers without authentication."),
    ("/console", r"console|stack ?trace", "medium",
     "A console page answers without authentication."),
    ("/swagger-ui.html", r"swagger-ui|Swagger UI", "medium",
     "API documentation is public and lists every endpoint."),
    ("/openapi.json", r'"openapi"\s*:', "medium",
     "An OpenAPI document is public and lists every endpoint."),
    ("/api-docs", r'"swagger"|"openapi"', "medium",
     "API documentation is public."),
    ("/graphql", r'"__schema"|"data"\s*:\s*\{\s*"__schema"', "high",
     "GraphQL introspection answers unauthenticated, exposing the whole schema."),
    ("/admin", r"(?i)<input[^>]+type=[\"']password", "low",
     "An admin login form is reachable at a predictable path."),
    ("/wp-admin/", r"(?i)wp-login|wordpress", "low",
     "A WordPress admin path answers."),
    ("/.well-known/security.txt", r"Contact:", "info",
     "security.txt is published (good practice, listed for completeness)."),
]

MAX_PROBES = 20


@register
class RoutesCheck(Check):
    id = "routes"
    title = "Debug and admin routes"
    needs = ("url",)

    def run(self):
        started = self.timer()
        if not self.url:
            return self.not_measured("no live URL given, so no route was probed")
        self.tool = "HTTP GET probes (builtin)"

        root = util.http_get(self.url, follow=True)
        if root["error"]:
            return self.result("error", "root request failed: %s" % root["error"], measured=False,
                               duration_ms=int((self.timer() - started) * 1000))
        root_hash = hashlib.sha256((root["body"] or "").encode("utf-8", "replace")).hexdigest()
        root_is_html = "text/html" in (root["headers"].get("content-type") or "")
        self.observe("http", root["final_url"], "HTTP %s, body sha256 %s" % (root["status"], root_hash[:16]))

        base = self.url.rstrip("/")
        probed = 0
        shell_hits = 0
        for path, signature, severity, why in PROBES[:MAX_PROBES]:
            url = base + path
            resp = util.http_get(url, follow=False, timeout=12)
            probed += 1
            status = resp["status"]
            body = resp["body"] or ""
            if resp["error"]:
                self.note("%s -> %s" % (path, resp["error"]))
                continue
            same_shell = hashlib.sha256(body.encode("utf-8", "replace")).hexdigest() == root_hash
            if same_shell and root_is_html:
                shell_hits += 1
                self.observe("http", url, "HTTP %s, served the app shell (identical body), not an exposed page" % status)
                continue
            match = re.search(signature, body)
            if status == 200 and match:
                self.add("Reachable: %s" % path, severity, why,
                         [self.observe("http", url, "HTTP %s, signature matched %r" % (status, match.group(0)[:80]),
                                       bytes=len(body))])
            elif status in (401, 403):
                self.observe("http", url, "HTTP %s (protected)" % status)
            elif status == 404:
                self.observe("http", url, "HTTP 404")
            else:
                self.observe("http", url, "HTTP %s, no signature match" % status)

        self.note("%d path(s) probed with plain GET, %d served the app shell" % (probed, shell_hits))
        duration = int((self.timer() - started) * 1000)
        verdict = self.verdict_from_findings("high")
        summary = "%d path(s) probed, %d finding(s)" % (probed, len(self._findings))
        return self.result(verdict, summary, duration_ms=duration)
