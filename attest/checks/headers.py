"""Security headers and CSP on a live URL, read from the response itself."""

import re

from .. import util
from ..model import FAIL, PASS, WARN
from . import register
from .base import Check

REQUIRED_HEADERS = [
    ("strict-transport-security", "medium", "HSTS is missing, so a first request can be downgraded to http."),
    ("x-content-type-options", "low", "MIME sniffing is not disabled."),
    ("referrer-policy", "low", "Full URLs leak to third parties through the referrer."),
    ("permissions-policy", "info", "Powerful browser features are not restricted."),
    ("cross-origin-opener-policy", "low", "No COOP, so cross-window isolation is not requested."),
]


@register
class HeadersCheck(Check):
    id = "headers"
    title = "Security headers and CSP"
    needs = ("url",)

    def run(self):
        started = self.timer()
        if not self.url:
            return self.not_measured("no live URL given, so no response headers were read")
        self.tool = "HTTP GET (builtin)"

        resp = util.http_get(self.url, follow=True)
        if resp["error"]:
            return self.result("error", "request failed: %s" % resp["error"], measured=False,
                               duration_ms=int((self.timer() - started) * 1000))
        status = resp["status"]
        headers = resp["headers"]
        self.observe("http", resp["final_url"], "HTTP %s" % status,
                     header_lines=resp["header_lines"][:40])
        self.note("%d response headers read from %s (HTTP %s)" % (len(headers), resp["final_url"], status))

        csp = headers.get("content-security-policy", "")
        if not csp:
            self.add("No Content-Security-Policy", "high",
                     "Without a CSP the browser will execute any script an injection manages to place on the page.",
                     [self.observe("http", resp["final_url"],
                                   "headers present: %s" % ", ".join(sorted(headers))[:400])])
        else:
            problems = []
            if "default-src" not in csp and "script-src" not in csp:
                problems.append("no default-src or script-src")
            if "'unsafe-inline'" in csp:
                problems.append("'unsafe-inline' in script context")
            if "'unsafe-eval'" in csp:
                problems.append("'unsafe-eval'")
            if re.search(r"(script-src|default-src)[^;]*\*", csp):
                problems.append("wildcard source")
            self.observe("http", resp["final_url"], "content-security-policy: %s" % csp[:600])
            if problems:
                self.add("Weak Content-Security-Policy", "medium",
                         "The policy is present but leaves gaps: %s." % ", ".join(problems),
                         [self.observe("http", resp["final_url"], csp[:600], problems=problems)])

        for name, severity, why in REQUIRED_HEADERS:
            value = headers.get(name)
            if not value:
                self.add("Missing %s" % name, severity, why,
                         [self.observe("http", resp["final_url"],
                                       "header absent; response carried: %s" % ", ".join(sorted(headers))[:300])])
            else:
                self.observe("http", resp["final_url"], "%s: %s" % (name, value[:300]))
                if name == "strict-transport-security":
                    m = re.search(r"max-age=(\d+)", value)
                    if not m or int(m.group(1)) < 15552000:
                        self.add("HSTS max-age too short", "low",
                                 "Set max-age to at least 15552000 (180 days) with includeSubDomains.",
                                 [self.observe("http", resp["final_url"], "strict-transport-security: %s" % value)])

        if not headers.get("x-frame-options") and "frame-ancestors" not in csp:
            self.add("Page can be framed", "medium",
                     "Neither X-Frame-Options nor frame-ancestors is set, so the app can be clickjacked.",
                     [self.observe("http", resp["final_url"], "no x-frame-options; csp frame-ancestors: %s"
                                   % ("present" if "frame-ancestors" in csp else "absent"))])

        for leak in ("server", "x-powered-by"):
            if headers.get(leak):
                self.add("Version disclosure via %s" % leak, "info",
                         "The response names the stack, which helps an attacker pick an exploit.",
                         [self.observe("http", resp["final_url"], "%s: %s" % (leak, headers[leak][:200]))])

        duration = int((self.timer() - started) * 1000)
        verdict = self.verdict_from_findings("high")
        summary = "HTTP %s, %d header(s) present, %d finding(s)" % (status, len(headers), len(self._findings))
        return self.result(verdict, summary, duration_ms=duration)
