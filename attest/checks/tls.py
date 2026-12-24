"""TLS and certificate state for a live host."""

import datetime
import ssl

from .. import util
from ..model import FAIL, PASS, WARN
from . import register
from .base import Check

WEAK_PROTOCOLS = {"TLSv1", "TLSv1.1", "SSLv3", "SSLv2"}


@register
class TlsCheck(Check):
    id = "tls"
    title = "TLS and certificate"
    needs = ("url",)

    def run(self):
        started = self.timer()
        if not self.url:
            return self.not_measured("no live URL given, so no TLS handshake was made")
        self.tool = "python ssl handshake (builtin)"
        host = util.host_of(self.url)
        probe = util.tls_probe(host)
        if not probe.get("ok"):
            return self.result("error", "handshake failed for %s: %s" % (host, probe.get("error")),
                               measured=False, duration_ms=int((self.timer() - started) * 1000))

        cert = probe.get("cert") or {}
        protocol = probe.get("protocol") or ""
        cipher = probe.get("cipher") or ""
        self.observe("tls", host, "%s, cipher %s" % (protocol, cipher),
                     issuer=dict(x[0] for x in cert.get("issuer", [])),
                     subject=dict(x[0] for x in cert.get("subject", [])),
                     not_after=cert.get("notAfter"),
                     sans=cert.get("subjectAltName", [])[:20])

        if protocol in WEAK_PROTOCOLS:
            self.add("Weak TLS protocol negotiated", "critical",
                     "The host negotiated %s, which is no longer considered safe." % protocol,
                     [self.observe("tls", host, "protocol: %s" % protocol)])

        not_after = cert.get("notAfter")
        if not_after:
            try:
                expires = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                days = (expires - datetime.datetime.utcnow()).days
                self.note("certificate expires %s (%d days)" % (not_after, days))
                if days < 0:
                    self.add("Certificate expired", "critical",
                             "The certificate expired %d days ago." % abs(days),
                             [self.observe("tls", host, "notAfter: %s" % not_after)])
                elif days < 14:
                    self.add("Certificate expires within 14 days", "high",
                             "Renewal is overdue now; browsers will hard-fail at expiry.",
                             [self.observe("tls", host, "notAfter: %s (%d days)" % (not_after, days))])
                elif days < 30:
                    self.add("Certificate expires within 30 days", "medium",
                             "Renew the certificate before it lapses.",
                             [self.observe("tls", host, "notAfter: %s (%d days)" % (not_after, days))])
            except Exception:
                self.note("could not parse notAfter: %r" % not_after)

        sans = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]
        if sans and not any(s == host or s.startswith("*.") and host.endswith(s[1:]) for s in sans):
            self.add("Certificate does not cover this host", "critical",
                     "None of the certificate names match %s." % host,
                     [self.observe("tls", host, "SANs: %s" % ", ".join(sans[:20]))])

        # http -> https redirect
        plain = util.http_get("http://" + host + "/", follow=False, timeout=10)
        if plain["status"] in (301, 302, 307, 308):
            location = plain["headers"].get("location", "")
            self.observe("http", "http://%s/" % host, "HTTP %s -> %s" % (plain["status"], location))
            if location.startswith("https://"):
                self.note("http redirects to https")
        elif plain["status"]:
            self.add("http is served without redirecting to https", "medium",
                     "A plain-http request returned %s instead of redirecting." % plain["status"],
                     [self.observe("http", "http://%s/" % host, "HTTP %s" % plain["status"])])

        duration = int((self.timer() - started) * 1000)
        verdict = self.verdict_from_findings("high")
        summary = "%s, cipher %s, %d finding(s)" % (protocol, cipher, len(self._findings))
        return self.result(verdict, summary, duration_ms=duration)
