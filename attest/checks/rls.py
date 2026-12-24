"""Supabase tables reachable with the public anon key.

A table that answers a plain anon-key SELECT with rows is readable by anyone
holding the key that ships in the browser bundle, which in practice is anyone.
That is the measurement; the check does not guess at policy contents.
"""

import base64
import json
import re
from typing import Dict, List, Optional

from .. import util
from ..model import FAIL, PASS, WARN
from . import register
from .base import Check

TABLE_SAFE = re.compile(r"^[A-Za-z0-9_]+$")


def _jwt_role(token: str) -> Optional[str]:
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload.encode("ascii"))).get("role")
    except Exception:
        return None


@register
class RlsCheck(Check):
    id = "rls"
    title = "Supabase row level security"
    needs = ("supabase",)

    def run(self):
        started = self.timer()
        base = (self.ctx.get("supabase_url") or "").rstrip("/")
        key = self.ctx.get("supabase_key") or ""
        if not base or not key:
            return self.not_measured(
                "no Supabase URL and anon key were supplied, so no table was queried "
                "(pass --supabase-url and --supabase-key, or set SUPABASE_URL and SUPABASE_ANON_KEY)"
            )
        self.tool = "PostgREST anon-key probe (builtin)"

        role = _jwt_role(key)
        self.note("key role: %s" % (role or "not a JWT / unknown"))
        if role == "service_role":
            self.note("the supplied key is service_role: every table will return rows by design, "
                      "so this run cannot measure RLS. Re-run with the anon key.")

        headers = {"apikey": key, "Authorization": "Bearer %s" % key}
        tables = self._discover(base, headers)
        if tables is None:
            return self.result("error", "could not list tables from %s/rest/v1/" % base, measured=False,
                               duration_ms=int((self.timer() - started) * 1000))
        if not tables:
            return self.not_measured("the PostgREST root returned no table paths")

        self.note("%d table(s) listed by PostgREST" % len(tables))
        exposed: List[str] = []
        readable: List[str] = []
        for table in tables:
            if not TABLE_SAFE.match(table):
                continue
            resp = util.http_get(
                "%s/rest/v1/%s?select=*&limit=1" % (base, table), headers=headers, timeout=15
            )
            status = resp["status"]
            rows: List[Dict] = []
            if status == 200:
                try:
                    parsed = json.loads(resp["body"])
                    rows = parsed if isinstance(parsed, list) else []
                except Exception:
                    rows = []
            if status == 200 and rows:
                exposed.append(table)
                columns = sorted(rows[0].keys())[:12]
                self.add(
                    "Table readable with the anon key: %s" % table, "critical",
                    "A SELECT with the public anon key returned a row, so row level security is off "
                    "or a policy grants every row to anon.",
                    [self.observe("http", "%s/rest/v1/%s?select=*&limit=1" % (base, table),
                                  "HTTP 200, 1 row returned, columns: %s" % ", ".join(columns),
                                  table=table, rows=1, columns=columns)],
                )
            elif status == 200:
                readable.append("%s (200, empty)" % table)
            else:
                self.observe("http", "%s/rest/v1/%s" % (base, table),
                             "HTTP %s" % status, table=table, status=status)

        duration = int((self.timer() - started) * 1000)
        if exposed:
            return self.result(FAIL, "%d of %d table(s) returned rows to the anon key"
                               % (len(exposed), len(tables)), duration_ms=duration)
        summary = "%d table(s) probed, none returned a row to the anon key" % len(tables)
        if readable:
            summary += " (%d answered 200 with an empty set: either RLS denies anon or the table is empty)" % len(readable)
        return self.result(PASS, summary, duration_ms=duration)

    def _discover(self, base: str, headers: Dict[str, str]) -> Optional[List[str]]:
        given = self.ctx.get("supabase_tables") or []
        if given:
            return list(given)
        resp = util.http_get(base + "/rest/v1/", headers=dict(headers, Accept="application/openapi+json"),
                             timeout=20)
        if resp["error"] or resp["status"] != 200:
            return None
        try:
            spec = json.loads(resp["body"])
        except Exception:
            return None
        paths = spec.get("paths") or {}
        tables = []
        for path in paths:
            name = path.strip("/")
            if name and "/" not in name and not name.startswith("rpc"):
                tables.append(name)
        self.observe("http", base + "/rest/v1/",
                     "OpenAPI document lists %d table path(s)" % len(tables),
                     tables=sorted(tables)[:80])
        return sorted(tables)
