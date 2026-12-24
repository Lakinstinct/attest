"""Self-contained HTML report: one page, no external assets, no network calls."""

import html
import json
from typing import Any, Dict, List

VERDICT_LABEL = {
    "pass": "Pass",
    "warn": "Warning",
    "fail": "Fail",
    "not_measured": "Not measured",
    "error": "Error",
}

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

ICONS = {
    "pass": '<path d="M20 6 9 17l-5-5"/>',
    "warn": '<path d="M12 9v4"/><path d="M12 17h.01"/><path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z"/>',
    "fail": '<circle cx="12" cy="12" r="9"/><path d="m15 9-6 6"/><path d="m9 9 6 6"/>',
    "not_measured": '<circle cx="12" cy="12" r="9"/><path d="M12 8v4"/><path d="M12 16h.01"/>',
    "error": '<path d="M12 2v4"/><path d="m4.9 4.9 2.8 2.8"/><path d="M2 12h4"/><path d="m19.1 4.9-2.8 2.8"/><path d="M22 12h-4"/><path d="M12 22v-4"/><path d="m4.9 19.1 2.8-2.8"/><path d="m19.1 19.1-2.8-2.8"/>',
    "shield": '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z"/>',
    "sun": '<circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.9 4.9 1.4 1.4"/><path d="m17.7 17.7 1.4 1.4"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m4.9 19.1 1.4-1.4"/><path d="m17.7 6.3 1.4-1.4"/>',
    "moon": '<path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/>',
    "system": '<rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8"/><path d="M12 17v4"/>',
    "check": '<path d="m20 6-11 11-5-5"/>',
}


def icon(name: str, size: int = 16) -> str:
    path = ICONS.get(name, ICONS["shield"])
    return ('<svg class="i" width="%d" height="%d" viewBox="0 0 24 24" fill="none" '
            'stroke="currentColor" stroke-width="2" stroke-linecap="round" '
            'stroke-linejoin="round" aria-hidden="true">%s</svg>' % (size, size, path))


def esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _severity_chip(severity: str) -> str:
    return '<span class="sev sev-%s">%s</span>' % (esc(severity), esc(severity))


def _verdict_pill(verdict: str) -> str:
    return ('<span class="pill pill-%s">%s<span>%s</span></span>'
            % (esc(verdict), icon(verdict, 14), esc(VERDICT_LABEL.get(verdict, verdict))))


def _evidence_block(ev: Dict[str, Any]) -> str:
    detail = ev.get("detail") or {}
    extra = ""
    if detail and ev.get("kind") != "metadata":
        extra = '<pre class="detail">%s</pre>' % esc(json.dumps(detail, indent=2, ensure_ascii=False)[:2400])
    excerpt = ev.get("excerpt") or ""
    return (
        '<div class="ev">'
        '<div class="ev-head"><span class="ev-kind">%s</span><code>%s</code></div>'
        '%s%s</div>'
        % (esc(ev.get("kind", "")), esc(ev.get("location", "")),
           ('<pre class="excerpt">%s</pre>' % esc(excerpt[:1200])) if excerpt else "", extra)
    )


def _check_card(check: Dict[str, Any]) -> str:
    findings = check.get("findings") or []
    rows: List[str] = []
    for finding in findings:
        evidence = finding.get("evidence") or []
        if not evidence:
            continue  # a finding without evidence is never rendered
        rows.append(
            '<article class="finding">'
            '<header><h4>%s</h4>%s</header>'
            '<p>%s</p>'
            '%s'
            "</article>"
            % (esc(finding["title"]), _severity_chip(finding["severity"]),
               esc(finding.get("detail", "")),
               "".join(_evidence_block(ev) for ev in evidence))
        )
    observed = "".join(_evidence_block(ev) for ev in (check.get("evidence") or [])[:6])
    notes = "".join("<li>%s</li>" % esc(n) for n in check.get("notes") or [])
    return (
        '<section class="check" data-verdict="%s" data-findings="%d" id="check-%s">'
        '<div class="check-head">'
        '<div class="check-title"><h3>%s</h3><span class="tool">%s</span></div>'
        "%s"
        "</div>"
        '<p class="summary">%s</p>'
        '<div class="findings">%s</div>'
        "%s%s"
        "</section>"
        % (
            esc(check["verdict"]), len(findings), esc(check["id"]),
            esc(check["title"]), esc(check.get("tool") or "builtin"),
            _verdict_pill(check["verdict"]),
            esc(check.get("summary", "")),
            "".join(rows) or '<p class="clean">No finding: every observation this check made is listed below.</p>',
            ('<details class="observed"><summary>Observations behind this verdict (%d)</summary>%s</details>'
             % (len(check.get("evidence") or []), observed)) if observed else "",
            ('<details class="notes"><summary>Method notes</summary><ul>%s</ul></details>' % notes) if notes else "",
        )
    )


def render_html(report: Dict[str, Any]) -> str:
    overall = report["overall"]
    counts = overall["counts"]
    targets = report.get("targets") or {}
    repo = (targets.get("repo") or {})
    target_chips = []
    if repo.get("input"):
        target_chips.append('<span class="chip"><b>repo</b> %s</span>' % esc(repo["input"]))
        if repo.get("branch"):
            target_chips.append('<span class="chip"><b>branch</b> %s</span>' % esc(repo["branch"]))
    if targets.get("url"):
        target_chips.append('<span class="chip"><b>url</b> %s</span>' % esc(targets["url"]))
    if (targets.get("supabase") or {}).get("url"):
        target_chips.append('<span class="chip"><b>supabase</b> %s</span>' % esc(targets["supabase"]["url"]))

    check_cards = "".join(_check_card(c) for c in report["checks"])
    total_findings = overall["findings"]

    return """<!DOCTYPE html>
<html lang="en" data-theme="system">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>attest report - %(title_target)s</title>
<style>
:root{
  --slate-950:#0a0f14; --slate-900:#0f1720; --slate-800:#16202b; --slate-700:#1f2c39;
  --slate-600:#2c3d4d; --slate-400:#7d93a6; --slate-200:#c8d6e2; --slate-50:#eef4f8;
  --emerald:#10b981; --emerald-dim:#0d8f66; --mint:#a7f3d0;
  --amber:#f59e0b; --rose:#f43f5e; --sky:#38bdf8; --violet:#a78bfa;
  --bg:var(--slate-50); --surface:#ffffff; --surface-2:#f4f8fb; --text:#0f1720;
  --muted:#5b7185; --border:#dbe6ef; --code-bg:#0f1720; --code-text:#c8f7e4;
  --shadow:0 1px 2px rgba(15,23,32,.06),0 8px 24px rgba(15,23,32,.06);
}
html[data-theme="dark"]{
  --bg:var(--slate-950); --surface:var(--slate-900); --surface-2:var(--slate-800);
  --text:var(--slate-50); --muted:#93a8b8; --border:var(--slate-700);
  --code-bg:#08101a; --code-text:var(--mint);
  --shadow:0 1px 2px rgba(0,0,0,.4),0 12px 32px rgba(0,0,0,.35);
}
@media (prefers-color-scheme: dark){
  html[data-theme="system"]{
    --bg:var(--slate-950); --surface:var(--slate-900); --surface-2:var(--slate-800);
    --text:var(--slate-50); --muted:#93a8b8; --border:var(--slate-700);
    --code-bg:#08101a; --code-text:var(--mint);
    --shadow:0 1px 2px rgba(0,0,0,.4),0 12px 32px rgba(0,0,0,.35);
  }
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
  font:15px/1.55 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Inter,Roboto,sans-serif;
  -webkit-font-smoothing:antialiased}
code,pre,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace}
.wrap{max-width:1080px;margin:0 auto;padding:28px 20px 64px}
header.top{display:flex;align-items:center;gap:14px;flex-wrap:wrap;margin-bottom:22px}
.brand{display:flex;align-items:center;gap:10px;font-weight:650;letter-spacing:-.01em;font-size:18px}
.brand .mark{display:grid;place-items:center;width:32px;height:32px;border-radius:9px;
  background:linear-gradient(150deg,var(--emerald),var(--emerald-dim));color:#04150f}
.ver{color:var(--muted);font-size:12.5px;font-weight:500}
.spacer{flex:1}
.iconbtn{display:inline-flex;align-items:center;gap:8px;padding:8px 12px;border-radius:10px;
  border:1px solid var(--border);background:var(--surface);color:var(--text);cursor:pointer;
  font-size:13px;transition:transform .15s ease,background .2s ease}
.iconbtn:hover{transform:translateY(-1px)}
.iconbtn svg{transition:transform .35s cubic-bezier(.4,1.6,.5,1),opacity .2s}
.iconbtn:active svg{transform:rotate(-25deg) scale(.9)}
.verdict-card{background:var(--surface);border:1px solid var(--border);border-radius:16px;
  padding:22px;box-shadow:var(--shadow);display:grid;gap:16px;
  grid-template-columns:minmax(0,1.2fr) minmax(0,1fr)}
@media (max-width:720px){.verdict-card{grid-template-columns:1fr}}
.big{display:flex;align-items:center;gap:14px}
.big .glyph{width:46px;height:46px;border-radius:13px;display:grid;place-items:center;flex:none}
.big h1{margin:0;font-size:26px;letter-spacing:-.02em}
.big p{margin:2px 0 0;color:var(--muted);font-size:13.5px}
.v-pass .glyph{background:rgba(16,185,129,.14);color:var(--emerald)}
.v-warn .glyph{background:rgba(245,158,11,.16);color:var(--amber)}
.v-fail .glyph{background:rgba(244,63,94,.16);color:var(--rose)}
.v-not_measured .glyph,.v-error .glyph{background:rgba(56,189,248,.14);color:var(--sky)}
.counts{display:grid;grid-template-columns:repeat(auto-fit,minmax(84px,1fr));gap:10px;align-content:start}
.count{background:var(--surface-2);border:1px solid var(--border);border-radius:12px;padding:10px 12px}
.count b{display:block;font-size:20px;letter-spacing:-.02em}
.count span{font-size:11.5px;color:var(--muted);text-transform:uppercase;letter-spacing:.06em}
.chips{display:flex;gap:8px;flex-wrap:wrap;margin:18px 0 6px}
.chip{font-size:12.5px;color:var(--muted);background:var(--surface);border:1px solid var(--border);
  border-radius:999px;padding:6px 12px;overflow-wrap:anywhere}
.chip b{color:var(--text);font-weight:600;margin-right:6px}
.toolbar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:18px 0 14px}
.filter{border:1px solid var(--border);background:var(--surface);color:var(--muted);
  padding:7px 12px;border-radius:999px;font-size:12.5px;cursor:pointer}
.filter[aria-pressed="true"]{background:var(--text);color:var(--bg);border-color:var(--text)}
.check{background:var(--surface);border:1px solid var(--border);border-radius:16px;
  padding:18px 20px;margin:12px 0;box-shadow:var(--shadow)}
.check-head{display:flex;gap:12px;align-items:flex-start;justify-content:space-between;flex-wrap:wrap}
.check-title h3{margin:0;font-size:16.5px;letter-spacing:-.01em}
.tool{display:block;color:var(--muted);font-size:12px;margin-top:2px}
.summary{margin:10px 0 0;color:var(--muted);font-size:13.5px}
.pill{display:inline-flex;align-items:center;gap:6px;padding:5px 10px;border-radius:999px;
  font-size:12px;font-weight:600;white-space:nowrap}
.pill-pass{background:rgba(16,185,129,.14);color:var(--emerald-dim)}
.pill-warn{background:rgba(245,158,11,.16);color:#a16207}
.pill-fail{background:rgba(244,63,94,.14);color:#be123c}
.pill-not_measured,.pill-error{background:rgba(56,189,248,.14);color:#0369a1}
html[data-theme="dark"] .pill-pass{color:var(--mint)}
html[data-theme="dark"] .pill-warn{color:#fbbf24}
html[data-theme="dark"] .pill-fail{color:#fda4af}
html[data-theme="dark"] .pill-not_measured,html[data-theme="dark"] .pill-error{color:#7dd3fc}
.findings{margin-top:14px;display:grid;gap:12px}
.finding{border:1px solid var(--border);border-left:3px solid var(--rose);border-radius:12px;
  padding:14px;background:var(--surface-2)}
.finding header{display:flex;gap:10px;align-items:center;justify-content:space-between;flex-wrap:wrap}
.finding h4{margin:0;font-size:14.5px}
.finding p{margin:8px 0 10px;color:var(--muted);font-size:13.5px}
.sev{font-size:10.5px;text-transform:uppercase;letter-spacing:.08em;padding:3px 8px;border-radius:6px;font-weight:700}
.sev-critical{background:rgba(244,63,94,.18);color:#be123c}
.sev-high{background:rgba(244,63,94,.12);color:#e11d48}
.sev-medium{background:rgba(245,158,11,.18);color:#a16207}
.sev-low{background:rgba(56,189,248,.16);color:#0369a1}
.sev-info{background:rgba(125,147,166,.18);color:var(--muted)}
html[data-theme="dark"] .sev-critical,html[data-theme="dark"] .sev-high{color:#fda4af}
html[data-theme="dark"] .sev-medium{color:#fbbf24}
html[data-theme="dark"] .sev-low{color:#7dd3fc}
.ev{border:1px solid var(--border);border-radius:10px;background:var(--surface);
  padding:10px 12px;margin-top:8px}
.ev-head{display:flex;gap:8px;align-items:center;flex-wrap:wrap;font-size:12px}
.ev-kind{text-transform:uppercase;letter-spacing:.07em;font-size:10px;color:var(--muted);
  border:1px solid var(--border);border-radius:5px;padding:2px 6px}
.ev code{font-size:12.5px;color:var(--text);overflow-wrap:anywhere}
pre.excerpt,pre.detail{margin:8px 0 0;padding:10px 12px;border-radius:8px;background:var(--code-bg);
  color:var(--code-text);font-size:12px;line-height:1.5;overflow-x:auto;white-space:pre-wrap;
  overflow-wrap:anywhere}
.clean{color:var(--muted);font-size:13px;margin:12px 0 0}
details{margin-top:12px}
summary{cursor:pointer;font-size:12.5px;color:var(--muted)}
details ul{margin:8px 0 0;padding-left:18px;color:var(--muted);font-size:12.5px}
footer{margin-top:28px;color:var(--muted);font-size:12px;border-top:1px solid var(--border);padding-top:14px;
  display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap}
.hidden{display:none}
</style>
</head>
<body>
<div class="wrap">
  <header class="top">
    <div class="brand"><span class="mark">%(shield)s</span>attest <span class="ver">v%(version)s</span></div>
    <div class="spacer"></div>
    <button class="iconbtn" id="theme" title="Theme: system" aria-label="Switch theme">
      <span id="theme-icon">%(system)s</span><span id="theme-label">System</span>
    </button>
  </header>

  <section class="verdict-card v-%(verdict)s">
    <div class="big">
      <span class="glyph">%(verdict_icon)s</span>
      <div>
        <h1>%(verdict_label)s</h1>
        <p>%(headline)s</p>
      </div>
    </div>
    <div class="counts">
      <div class="count"><b>%(n_checks)s</b><span>checks</span></div>
      <div class="count"><b>%(n_measured)s</b><span>measured</span></div>
      <div class="count"><b>%(n_findings)s</b><span>findings</span></div>
      <div class="count"><b>%(n_unmeasured)s</b><span>unmeasured</span></div>
    </div>
  </section>

  <div class="chips">%(chips)s<span class="chip"><b>generated</b> %(generated)s</span></div>

  <div class="toolbar" role="group" aria-label="Filter checks">
    <button class="filter" data-filter="all" aria-pressed="true">All %(n_checks)s</button>
    <button class="filter" data-filter="fail" aria-pressed="false">Fail %(c_fail)s</button>
    <button class="filter" data-filter="warn" aria-pressed="false">Warn %(c_warn)s</button>
    <button class="filter" data-filter="not_measured" aria-pressed="false">Not measured %(c_nm)s</button>
    <button class="filter" data-filter="findings" aria-pressed="false">With findings %(c_with)s</button>
  </div>

  %(cards)s

  <footer>
    <span>Every verdict above was measured. A check that could not run says so instead of passing.</span>
    <span class="mono">%(command)s</span>
    <span>attest v%(version)s &middot; %(duration)s ms</span>
  </footer>
</div>
<script>
(function(){
  var root=document.documentElement, order=["system","light","dark"], i=0;
  var labels={system:"System",light:"Light",dark:"Dark"};
  var icons={system:%(system_json)s,light:%(sun_json)s,dark:%(moon_json)s};
  var btn=document.getElementById("theme"), ic=document.getElementById("theme-icon"), lb=document.getElementById("theme-label");
  function apply(mode){root.setAttribute("data-theme",mode);ic.innerHTML=icons[mode];lb.textContent=labels[mode];
    btn.title="Theme: "+labels[mode];}
  try{var saved=localStorage.getItem("attest-theme"); if(saved && order.indexOf(saved)>=0){i=order.indexOf(saved);} }catch(e){}
  apply(order[i]);
  btn.addEventListener("click",function(){i=(i+1)%%3;apply(order[i]);try{localStorage.setItem("attest-theme",order[i]);}catch(e){}});
  var buttons=[].slice.call(document.querySelectorAll(".filter"));
  var cards=[].slice.call(document.querySelectorAll(".check"));
  function setFilter(kind){
    buttons.forEach(function(b){b.setAttribute("aria-pressed", String(b.dataset.filter===kind));});
    cards.forEach(function(c){
      var show=true;
      if(kind==="fail"||kind==="warn"||kind==="not_measured"){show=c.dataset.verdict===kind;}
      else if(kind==="findings"){show=Number(c.dataset.findings)>0;}
      c.classList.toggle("hidden",!show);
    });
  }
  buttons.forEach(function(b){b.addEventListener("click",function(){setFilter(b.dataset.filter);});});
})();
</script>
</body>
</html>
""" % {
        "title_target": esc(repo.get("input") or targets.get("url") or "scan"),
        "shield": icon("shield", 18),
        "version": esc(report["tool"]["version"]),
        "system": icon("system", 15),
        "system_json": json.dumps(icon("system", 15)),
        "sun_json": json.dumps(icon("sun", 15)),
        "moon_json": json.dumps(icon("moon", 15)),
        "verdict": esc(overall["verdict"]),
        "verdict_icon": icon(overall["verdict"], 24),
        "verdict_label": esc(VERDICT_LABEL.get(overall["verdict"], overall["verdict"]).upper()),
        "headline": esc(overall["headline"]),
        "n_checks": len(report["checks"]),
        "n_measured": overall["measured"],
        "n_findings": total_findings,
        "n_unmeasured": len(overall["not_measured"]),
        "chips": "".join(target_chips),
        "generated": esc(report["generated_at"]),
        "c_fail": counts["fail"],
        "c_warn": counts["warn"],
        "c_nm": counts["not_measured"],
        "c_with": sum(1 for c in report["checks"] if c["findings"]),
        "cards": check_cards,
        "duration": report.get("duration_ms", 0),
        "command": esc(report.get("command") or "attest scan"),
    }
