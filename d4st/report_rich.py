"""Combined, rich "aurora" report: many scan result JSONs -> ONE client deliverable.

`d4st report a.json b.json c.json --combine` merges several per-app scan results into a single
interactive HTML report: an animated hero banner with live severity tiles, an executive-summary
table, a by-severity + by-application table of contents, and per-finding cards (summary,
exploitability, proven evidence, business impact, remediation, references) with a collapsible
request/response evidence panel.

The styling/JS are embedded (HEAD_HTML + SCRIPTS_HTML) so the output is fully self-contained — no
external CSS/JS. The report carries NO client specifics of its own: the cover title, badges and
reference come entirely from `meta` (--client / --ref / --window) at render time. Finding content is
driven by d4st's native result schema and the shared vulnerability knowledge base in report.py, so a
finding's severity, title, CWE/OWASP, evidence and remediation match the plain report exactly.
"""

from __future__ import annotations

import html as _html
import re
from collections import Counter
from urllib.parse import urlsplit

from .report import (
    SEV_ORDER,
    VULN_META,
    _dedash,
    _esc,
    _fmt_headers,
    _meta_for,
    _real_exchanges,
    severity_for,
)

# Display label + house severity palette (Critical=purple, High=red, Medium=yellow-orange,
# Low=blue, Info=gray, Resolved=green). Keyed by the internal SEV_ORDER tier.
DISP = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Informational"}
DISP_ORDER = [DISP[s] for s in SEV_ORDER]
SEVCOL = {"Critical": "#7b1fa2", "High": "#dc2626", "Medium": "#d99408",
          "Low": "#2563eb", "Informational": "#8b8d98"}
RESOLVED_COL = "#1a9e68"
TILECOL = {
    "Critical": ("#c77dff", "#7b1fa2aa"), "High": ("#f87171", "#dc262688"),
    "Medium": ("#f0b429", "#d9940866"), "Low": ("#7aa2f7", "#2563eb66"),
    "Informational": ("#aab2c0", "#8b8d9855"),
}


def _disp(sev: str) -> str:
    return DISP.get(str(sev or "").strip().lower().replace("informational", "info"), "Informational")


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", str(s or "").lower()).strip("-") or "app"


def _app_label(result: dict, idx: int) -> str:
    """A generic per-source app label: the target/host of the result, else the first finding's host,
    else a positional fallback. No client-specific host assumptions."""
    cand = (result.get("target") or result.get("host") or "").strip()
    if not cand:
        fs = result.get("findings") or []
        if fs:
            cand = fs[0].get("url", "")
    host = urlsplit(cand).hostname if "://" in (cand or "") else cand
    host = (host or "").strip().strip("/")
    return host or f"app{idx + 1}"


def combine_results(results: list[dict], labels: list[str] | None = None) -> dict:
    """Merge N native result dicts into one. Every finding is tagged with `_app` (its source label),
    preserving per-application grouping in the combined report. Scalar/list result fields are summed
    or concatenated so the combined headline reflects the whole estate."""
    merged: dict = {"findings": [], "urls": [], "targets": 0, "_apps": []}
    policy = None
    for i, r in enumerate(results):
        label = (labels[i] if labels and i < len(labels) else None) or _app_label(r, i)
        merged["_apps"].append(label)
        for f in (r.get("findings") or []):
            g = dict(f)
            g.setdefault("_app", label)
            merged["findings"].append(g)
        merged["urls"].extend(r.get("urls") or [])
        try:
            merged["targets"] += int(r.get("targets") or 0)
        except (TypeError, ValueError):
            pass
        if policy is None and r.get("policy"):
            policy = r.get("policy")
    if policy:
        merged["policy"] = policy
    return merged


# ---- small prose/evidence helpers (code-vs-prose aware; em-dashes stripped) --------------------
_CODE_LINE = re.compile(
    r"^\s*(curl|grep|wget|sqlmap|testssl|sslyze|nmap|GET |POST |PUT |DELETE |HEAD |PATCH |\$\s|"
    r"https?://|/api/|Target app:|Endpoint:|Auth:|Steps:|Grep|Negative|\d+\.\s)", re.I)
_CODE_INLINE = re.compile(r"(curl\s|grep\s-|\|\s*grep|response\.txt|/api/[A-Za-z]|\.sh\b)")


def _mix(seg: str) -> str:
    """Split a free-text segment into <p> prose and <pre class='proof'> code blocks heuristically."""
    out: list[str] = []
    cur = None
    acc: list[str] = []

    def emit() -> None:
        nonlocal cur, acc
        if acc:
            if cur == "code":
                while acc and not acc[-1].strip():
                    acc.pop()
                if acc:
                    out.append("<pre class='proof'>" + _esc("\n".join(acc)) + "</pre>")
            else:
                t = " ".join(x.strip() for x in acc if x.strip())
                if t:
                    out.append("<p>" + _esc(t) + "</p>")
        acc = []

    for ln in (seg or "").split("\n"):
        s = ln.rstrip()
        if not s.strip():
            if cur == "code":
                acc.append("")
            else:
                emit()
                cur = None
            continue
        m = "code" if (_CODE_LINE.match(s) or _CODE_INLINE.search(s)) else "prose"
        if cur and m != cur:
            emit()
        cur = m
        acc.append(s)
    emit()
    return "".join(out)


def _evidence_html(text: str) -> str:
    """Render evidence text: fenced ``` blocks and code-ish lines -> <pre>, prose -> <p>."""
    text = text or ""
    out = []
    for idx, seg in enumerate(re.split(r"```", text)):
        if idx % 2 == 1:
            seg = seg.strip("\n")
            if seg.strip():
                out.append("<pre class='proof'>" + _esc(seg) + "</pre>")
        else:
            out.append(_mix(seg))
    return "".join(x for x in out if x) or "<p>-</p>"


def _mdp(t: str) -> str:
    """Markdown-ish prose -> html (ordered/unordered lists + paragraphs)."""
    lines = (t or "").split("\n")
    out: list[str] = []
    ul: str | bool = False
    for ln in lines:
        s = ln.strip()
        if re.match(r"^\d+\.\s", s):
            if ul != "ol":
                if ul:
                    out.append("</" + ul + ">")
                out.append("<ol>")
                ul = "ol"
            out.append("<li>" + _esc(re.sub(r"^\d+\.\s", "", s)) + "</li>")
        elif s.startswith("- "):
            if ul != "ul":
                if ul:
                    out.append("</" + ul + ">")
                out.append("<ul>")
                ul = "ul"
            out.append("<li>" + _esc(s[2:]) + "</li>")
        else:
            if ul:
                out.append("</" + ul + ">")
                ul = False
            if s:
                out.append("<p>" + _esc(s) + "</p>")
    if ul:
        out.append("</" + ul + ">")
    return "".join(out) or "<p>-</p>"


def _cwe_codes(txt: str) -> str:
    codes = ", ".join(sorted(set(re.findall(r"CWE-\d+", txt or ""))))
    return codes[:120] or "CWE"


def _owasp_str(txt: str) -> str:
    m = re.findall(r"(A\d{2}:2021[^.;\n]*|API\d:2023[^.;\n]*|WSTG-[A-Z0-9-]+)", txt or "")
    return ("; ".join(dict.fromkeys(m)))[:160] or "OWASP Top 10 / WSTG"


def _exchange_block(exlog: list) -> str:
    """Build the collapsible request/response evidence panel from the first real exchange."""
    real = _real_exchanges(exlog or [])
    if not real:
        return ""
    ex = real[0]
    req = ex.get("request") or {}
    resp = ex.get("response") or {}
    rl = f"{req.get('method', 'GET')} {req.get('url', '')}"
    req_txt = _esc(rl) + "\n" + _esc(_fmt_headers(req.get("headers")))
    if str(req.get("body") or "").strip():
        req_txt += "\n\n" + _esc(str(req.get("body"))[:6000])
    st = resp.get("status")
    resp_txt = f"HTTP {_esc(st) if st is not None else '-'}\n" + _esc(_fmt_headers(resp.get("headers")))
    if str(resp.get("body") or "").strip():
        resp_txt += "\n\n" + _esc(str(resp.get("body"))[:6000])
    proof = (f"<span class='lbl'>--- REQUEST ---</span>\n{req_txt}\n\n"
             f"<span class='lbl'>--- RESPONSE ---</span>\n{resp_txt}")
    return ("<div class='rrwrap'><div class='rrhead'>"
            "<span class='rrttl'>Request / response evidence</span>"
            "<button type='button' class='rrbtn' onclick='rrToggle(this)'>Expand full</button></div>"
            f"<div class='rrbody'><div class='proof'>{proof}</div><div class='rrfade'></div></div></div>")


def _card(f: dict, app_id: str | None) -> str:
    cat = f.get("category", "other")
    vkb = _meta_for(cat)
    sev = _disp(severity_for(f))
    col = SEVCOL.get(sev, SEVCOL["Informational"])
    title = _esc(f.get("title") or vkb.get("title") or cat)
    host = _esc(f.get("_app") or "")
    url = f.get("url", "")
    method = f.get("method", "GET")
    param = f.get("param")
    tool = f.get("tool", "")
    verified = f.get("verified")

    pill = f"<span class='pill' style='background:{col}'>{sev}</span>"
    # Optional second "real-risk" pill: ONLY when the finding carries an explicit adjudicated
    # severity distinct from the resolved severity. Never fabricated.
    real_raw = f.get("real_severity") or f.get("adjudication_severity")
    rpill = ""
    if real_raw:
        real = _disp(real_raw)
        if real != sev:
            rpill = (f"<span class='pill' style='background:{SEVCOL.get(real, SEVCOL['Informational'])};"
                     f"opacity:.9'>Real-risk: {real}</span>")
    conf = "Confirmed" if verified else "Requires verification"
    badge = ("<span class='badge ok'>Confirmed</span>" if verified
             else "<span class='badge amber'>Requires verification</span>")

    cwe = f.get("cwe") or vkb.get("cwe") or ""
    owasp = f.get("owasp") or vkb.get("owasp") or ""
    desc = f.get("description") or vkb.get("desc") or ""
    fix = f.get("remediation") or vkb.get("fix") or ""
    impact = f.get("impact") or ""
    evidence_txt = f.get("evidence") or f.get("verify_note") or ""
    attack = f.get("attack_scenario") or f.get("detection") or ""
    proof_src = (f.get("repro") or f.get("evidence") or f.get("raw_output")
                 or "Confirmed read-only; the request/response capture is retained below.")

    issue_detail = (f"Evidence: {_esc(evidence_txt) or '-'}<br>Tool: {_esc(tool) or '-'}<br>"
                    f"This instance: {_esc(method)} {_esc(url)}"
                    + (f" [param: {_esc(param)}]" if param else ""))
    cwechip = _cwe_codes(cwe)
    owaspchip = "OWASP: " + _owasp_str(owasp)
    refs = "".join(f"<span class='refchip'>{_esc(x)}</span>" for x in (cwe, owasp) if x and str(x).strip())
    refs_html = refs or "<span class='refchip'>OWASP WSTG v4.2</span>"

    sections = [
        f"<div class='fsec fsec-evsum'><div class='fsec-h'>Issue detail (proof)</div>"
        f"<div class='fsec-b'>{issue_detail}</div></div>",
        f"<div class='cweowasp'><span class='cwechip'>{_esc(cwechip)}</span>"
        f"<span class='owaspchip'>{_esc(owaspchip)}</span></div>",
        f"<div class='fsec fsec-summary'><div class='fsec-h'>Summary</div>"
        f"<div class='fsec-b'>{_mdp(desc)}</div></div>",
    ]
    if attack.strip():
        sections.append(f"<div class='fsec fsec-exploit'><div class='fsec-h'>Exploitability &amp; "
                        f"attack scenario</div><div class='fsec-b'>{_mdp(attack)}</div></div>")
    sections.append(f"<div class='fsec fsec-evidence'><div class='fsec-h'>Proven evidence "
                    f"(read-only)</div><div class='fsec-b'>{_evidence_html(proof_src)}</div></div>")
    if impact.strip():
        sections.append(f"<div class='fsec fsec-impact'><div class='fsec-h'>Business impact</div>"
                        f"<div class='fsec-b'>{_mdp(impact)}</div></div>")
    sections.append(f"<div class='fsec fsec-remediation'><div class='fsec-h'>Remediation</div>"
                    f"<div class='fsec-b'>{_mdp(fix)}</div></div>")
    sections.append(f"<div class='fsec fsec-references'><div class='fsec-h'>References</div>"
                    f"<div class='fsec-b'>{refs_html}</div></div>")

    appbadge = (f"<div class='appbadge'{f' id={chr(39)}{app_id}{chr(39)}' if app_id else ''}>{host}</div>"
                if host else "")
    return (f"<div class='card' style='border-left:6px solid {col};border-top:7px solid {col}'>"
            f"{appbadge}"
            f"<h4>{title} {pill}{rpill}{badge}</h4>"
            f"<div class='meta'><b>Host / URL:</b> {_esc(url)}</div>"
            f"<div class='meta'><b>Location:</b> {_esc(url)} "
            + (f"[param: {_esc(param)}] " if param else "")
            + f"&nbsp; <b>Method:</b> {_esc(method)} &nbsp; <b>Confidence:</b> {conf} &nbsp; "
            f"<b>Tool:</b> {_esc(tool) or '-'}</div>"
            + "".join(sections)
            + _exchange_block(f.get("evidence_log"))
            + "</div>")


def build_combined_report(results: list[dict], meta: dict | None = None,
                          labels: list[str] | None = None) -> str:
    """Render N result dicts into the self-contained, rich aurora combined HTML report."""
    meta = meta or {}
    merged = combine_results(results, labels=labels)

    # Client deliverable shows real findings only (drop verify-refuted + adjudicated false positives).
    findings = [f for f in merged["findings"]
                if f.get("verified") is not False and f.get("disposition") != "false_positive"]

    cnt = Counter(_disp(severity_for(f)) for f in findings)
    tot = len(findings)
    apps = list(dict.fromkeys(f.get("_app") for f in findings if f.get("_app")))

    client = _esc(meta.get("client") or "Security Assessment")
    rep_title = _esc(meta.get("report_title") or f"{meta.get('client') or 'Web Application'} Assessment")
    badges = [client]
    if meta.get("window") or meta.get("when"):
        badges.append(_esc(meta.get("window") or meta.get("when")))
    if meta.get("ref"):
        badges.append(_esc(meta.get("ref")))
    badges.append(f"{len(apps)} application{'s' if len(apps) != 1 else ''}")
    badge_html = "".join(f"<span class='fp-badge'>{b}</span>" for b in badges)

    tiles = "".join(
        f"<div class='fp-tile{' crit' if s == 'Critical' else ''}'>"
        f"<span class='fp-tnum' data-cu='{cnt.get(s, 0)}' "
        f"style='color:{TILECOL[s][0]};text-shadow:0 0 28px {TILECOL[s][1]}'>{cnt.get(s, 0)}</span>"
        f"<span class='fp-tlbl'>{s if s != 'Informational' else 'Info'}</span></div>"
        for s in DISP_ORDER)
    banner = (
        "<div class='banner' id='top'><div class='hero-bg' aria-hidden='true'>"
        "<canvas class='hero-canvas' id='heroCanvas'></canvas></div>"
        "<div class='hero-inner'>"
        "<div class='fp-brand fp-in' style='animation-delay:.04s'><span class='fp-brand-dot'></span>"
        "<span class='fp-brand-txt'>d4st</span>"
        "<span class='fp-brand-scan'>DYNAMIC APPLICATION SECURITY SCAN</span></div>"
        f"<h1 class='fp-title fp-in' style='animation-delay:.12s'>{rep_title}</h1>"
        f"<div class='fp-badges fp-in' style='animation-delay:.18s'>{badge_html}</div>"
        f"<div class='fp-hero fp-in' style='animation-delay:.26s'>"
        f"<span class='fp-hero-num' data-cu='{tot}' style='color:#8785f0;text-shadow:0 0 40px #8785f055'>{tot}</span>"
        "<span class='fp-hero-lbl'>findings</span></div>"
        f"<div class='fp-tiles fp-in' style='animation-delay:.34s'>{tiles}</div></div></div>")

    # executive summary + TOC
    rows = "".join(
        f"<tr><td><a href='#sev-{_slug(s)}'><span class='pill' style='background:{SEVCOL[s]}'>{s}</span></a></td>"
        f"<td class='count-strong'><a href='#sev-{_slug(s)}' style='color:inherit;text-decoration:none'>"
        f"{cnt.get(s, 0)}</a></td></tr>" for s in DISP_ORDER)
    toc_sev = " &middot; ".join(f"<a href='#sev-{_slug(s)}'>{s} ({cnt.get(s, 0)})</a>" for s in DISP_ORDER)
    toc_app = " &middot; ".join(f"<a href='#app-{_slug(a)}'>{_esc(a)}</a>" for a in apps) or "-"

    # per-severity sections; first card of each app gets the app anchor id
    seen_apps: set[str] = set()
    body = ""
    for s in DISP_ORDER:
        group = [f for f in findings if _disp(severity_for(f)) == s]
        if not group:
            continue
        body += (f"<h2 id='sev-{_slug(s)}' class='sevsec' style='background:{SEVCOL[s]}'>{s} "
                 f"<span class='sevcount'>({cnt.get(s, 0)})</span></h2>")
        group.sort(key=lambda f: (apps.index(f.get("_app")) if f.get("_app") in apps else 999))
        for f in group:
            app = f.get("_app")
            app_id = None
            if app and app not in seen_apps:
                app_id = f"app-{_slug(app)}"
                seen_apps.add(app)
            body += _card(f, app_id)

    wrap = (
        "<div class='wrap'>\n<h2>Executive summary</h2>\n"
        f"<table><tr><th>Severity</th><th>Count</th></tr>{rows}"
        f"<tr><td><b>Total</b></td><td class='count-strong'>{tot}</td></tr></table>\n"
        "<div class='toc'><div class='toc-title'>Jump to</div>"
        f"<div class='toc-sec'><b>By severity:</b> {toc_sev}</div>"
        f"<div class='toc-sec'><b>By application:</b> {toc_app}</div></div>\n"
        f"{body}</div>")

    head = HEAD_HTML.replace("%%TITLE%%", f"{client} - d4st (combined)")
    page = head + banner + wrap + "\n" + SCRIPTS_HTML + "\n</body></html>"
    # strip em/en/bar dashes from the whole rendered deliverable (machine-written tell)
    return _dedash(page)


# ---- embedded, generic assets (CSS + interactive JS; no client content) ------------------------
HEAD_HTML = r"""<!doctype html><html lang='en'><head><meta charset='utf-8'>
<meta name='viewport' content='width=device-width, initial-scale=1'>
<title>%%TITLE%%</title>
<style>
:root{
  --ink:#15171e; --ink2:#565e6e; --ink3:#8b93a3; --ink4:#aab1bf;
  --paper:#ffffff; --wash:#f7f8fa; --wash2:#edeff3; --hair:#e5e8ee; --hair-soft:#eef1f5;
  --accent:#5b5bd6; --accent2:#8785f0; --accent-ink:#4340bd; --accent-wash:#eeeffe;
  --crit:#7b1fa2; --high:#dc2626; --med:#d99408; --low:#2563eb; --info:#8b8d98;
  --crit-wash:#f6ecfa; --high-wash:#fdecec; --med-wash:#faf3df; --low-wash:#eaf0fe; --info-wash:#f1f2f4;
  --code-bg:#0d1117; --code-ink:#c9d1d9; --code-line:#1c2230;
  --sans:-apple-system,BlinkMacSystemFont,"Segoe UI",Inter,Roboto,Helvetica,Arial,sans-serif;
  --mono:"SF Mono","JetBrains Mono",ui-monospace,"Cascadia Code",Menlo,Consolas,monospace;
}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
[id]{scroll-margin-top:18px}
body{margin:0;background:var(--paper);color:var(--ink);font-family:var(--sans);font-size:14px;line-height:1.6;-webkit-font-smoothing:antialiased}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
.banner{position:relative;color:#fff;padding:0;
  background:radial-gradient(640px 360px at 85% 8%, rgba(135,133,240,.32), transparent 60%),
             radial-gradient(520px 320px at 6% 100%, rgba(123,31,162,.22), transparent 62%),
             linear-gradient(158deg,#111420 0%,#171b2e 52%,#10131f 100%);
  border-bottom:1px solid rgba(255,255,255,.10)}
.banner h1{margin:0 0 10px;font-size:25px;font-weight:750;letter-spacing:-.021em}
.banner .sub{opacity:.85;font-size:13px;color:#cdd3e6}
.wrap{max-width:900px;margin:0 auto;background:var(--paper);padding:30px 40px 64px}
h2{color:var(--ink);font-weight:750;letter-spacing:-.02em;font-size:20px;margin:40px 0 14px;padding-left:13px;border-left:3px solid var(--accent)}
h3{color:var(--ink);font-weight:700;font-size:15px;margin:22px 0 10px}
.sevsec{margin:34px 0 4px;padding:9px 16px;border-radius:12px;color:#fff;font-size:17px;font-weight:700;letter-spacing:-.01em;box-shadow:0 1px 2px rgba(16,19,31,.14)}
.sevsec .sevcount{opacity:.9;font-weight:600}
table{border-collapse:collapse;width:100%;margin:12px 0;font-size:13px;background:var(--paper);border:1px solid var(--hair);border-radius:12px;overflow:hidden}
th{background:var(--wash);color:var(--ink2);text-align:left;padding:9px 12px;font-weight:700;font-size:11px;letter-spacing:.04em;text-transform:uppercase;border-bottom:1px solid var(--hair)}
td{border-bottom:1px solid var(--hair-soft);padding:8px 12px;vertical-align:top;color:var(--ink)}
tr:last-child td{border-bottom:none}
.count-strong{font-weight:800;font-variant-numeric:tabular-nums}
.pill{display:inline-block;padding:3px 12px 3px 10px;border-radius:999px;color:#fff;font-size:11.5px;font-weight:700;line-height:1.6;white-space:nowrap}
.pill::before{content:"";display:inline-block;width:7px;height:7px;border-radius:50%;background:rgba(255,255,255,.92);margin-right:7px;vertical-align:middle}
.card{background:var(--paper);border:1px solid var(--hair);border-radius:14px;padding:18px 20px;margin:14px 0;box-shadow:0 1px 2px rgba(16,19,31,.04)}
.card h4{margin:0 0 10px;font-size:15.5px;color:var(--ink);font-weight:700;display:flex;align-items:center;gap:9px;flex-wrap:wrap}
.meta{font-size:12.5px;color:var(--ink2);margin:4px 0;line-height:1.55}
.meta b{color:var(--ink);font-weight:650}
.sec{font-weight:800;color:var(--ink3);margin:11px 0 3px;font-size:10.5px;letter-spacing:.08em;text-transform:uppercase}
.proof{font-family:var(--mono);font-size:12px;line-height:1.6;background:var(--code-bg);color:var(--code-ink);border:1px solid var(--code-line);border-radius:12px;white-space:pre-wrap;word-break:break-word;overflow-wrap:anywhere;padding:13px 15px;margin:8px 0}
.proof .lbl{color:var(--accent2)}
.badge{display:inline-block;padding:3px 10px;border-radius:999px;font-size:10.5px;font-weight:700;border:1px solid var(--hair);color:var(--ink2);background:var(--wash)}
.badge.ok{background:var(--accent-wash);color:var(--accent-ink);border-color:#d3d4f7}
.badge.amber{background:var(--med-wash);color:#8a5a00;border-color:#efd9a6}
.toc{background:var(--accent-wash);border:1px solid var(--hair);border-left:3px solid var(--accent);border-radius:12px;padding:15px 18px;margin:20px 0;font-size:13px}
.toc .toc-title{font-weight:800;color:var(--accent-ink);margin-bottom:9px;font-size:11px;letter-spacing:.09em;text-transform:uppercase}
.toc .toc-sec{margin:6px 0;color:var(--ink2);line-height:2}
.toc a{color:var(--accent-ink);font-weight:650;padding:2px 5px;border-radius:6px}
.toc a:hover{background:#fff;text-decoration:none}
.backtop{margin:4px 0 16px;font-size:11.5px}
.backtop a{color:var(--ink3);font-weight:600}
.backtop a:hover{color:var(--accent)}
.appbadge{display:inline-block;background:var(--accent-wash);color:var(--accent-ink);border:1px solid #d3d4f7;border-radius:999px;padding:2px 11px;font-size:11px;font-weight:700;margin-bottom:9px}
.enrich{margin:15px 0 3px;padding:15px 17px;background:var(--wash);border:1px solid var(--hair);border-left:3px solid var(--accent);border-radius:12px}
.enrich-crit{border-left-color:var(--crit);background:var(--crit-wash)}
.enrich-h{font-weight:800;color:var(--ink);font-size:13.5px;margin-bottom:7px;letter-spacing:-.01em}
.enrich .efresh{font-weight:700;font-size:10px;color:#8a5a00;background:var(--med-wash);border:1px solid #efd9a6;border-radius:999px;padding:1px 8px;margin-left:7px;text-transform:none;letter-spacing:0}
.enrich .esec{font-weight:800;color:var(--accent-ink);margin:10px 0 2px;font-size:10.5px;letter-spacing:.07em;text-transform:uppercase}
.enrich .etext{font-size:12.5px;color:var(--ink);line-height:1.55}
.enrich .etext ol{margin:5px 0 5px 18px;padding:0}
.enrich .etext li{margin:3px 0}
.card .meta ol{margin:5px 0 5px 18px;padding:0}.card .meta li{margin:3px 0}
.fsec{border-radius:10px;margin:10px 0;padding:11px 14px;border:1px solid var(--hair);background:var(--paper)}
.fsec-h{font-weight:800;font-size:11px;letter-spacing:.06em;text-transform:uppercase;margin-bottom:5px;display:flex;align-items:center;gap:8px}
.fsec-h::before{content:"";width:4px;height:14px;border-radius:3px;background:var(--accent);display:inline-block;flex:0 0 auto}
.fsec-b{font-size:12.5px;color:var(--ink);line-height:1.55}
.fsec-b ol{margin:4px 0 2px 18px;padding:0}.fsec-b li{margin:3px 0}

.fsec-summary .fsec-h{color:var(--accent-ink)}.fsec-summary .fsec-h::before{background:var(--accent)}
.fsec-description .fsec-h{color:var(--ink2)}.fsec-description .fsec-h::before{background:var(--ink3)}

.fsec-exploit .fsec-h{color:#b23b17}.fsec-exploit .fsec-h::before{background:var(--high)}

.fsec-evidence .fsec-h{color:#146c2e}.fsec-evidence .fsec-h::before{background:#1f9d4d}
.fsec-evsum .fsec-h{color:var(--ink3)}.fsec-evsum .fsec-h::before{background:var(--ink4)}

.fsec-impact .fsec-h{color:#8a5a00}.fsec-impact .fsec-h::before{background:var(--med)}
.fsec-remediation{border-left:4px solid #1f9d4d}
.fsec-remediation .fsec-h{color:#146c2e}.fsec-remediation .fsec-h::before{background:#1f9d4d}

.fsec-detection .fsec-h{color:#2b4cc0}.fsec-detection .fsec-h::before{background:var(--low)}
.fsec-references .fsec-h{color:var(--ink2)}.fsec-references .fsec-h::before{background:var(--ink4)}
.fsec-references .fsec-b{margin-top:2px}
.refchip{display:inline-block;background:var(--paper);border:1px solid var(--hair);border-radius:999px;padding:2px 11px;margin:3px 5px 0 0;font-size:11px;color:var(--accent-ink);font-weight:600}
.cweowasp{margin:8px 0 2px;display:flex;gap:7px;flex-wrap:wrap}
.cwechip{background:var(--accent-wash);color:var(--accent-ink);border:1px solid #d3d4f7;border-radius:7px;padding:3px 11px;font-size:11px;font-weight:700}
.owaspchip{background:var(--info-wash);color:var(--ink2);border:1px solid var(--hair);border-radius:7px;padding:3px 11px;font-size:11px;font-weight:700}
.code-h{font-weight:800;font-size:11px;letter-spacing:.06em;text-transform:uppercase;color:var(--ink3);margin:12px 0 5px;display:flex;align-items:center;gap:8px}
.code-h::before{content:"";width:4px;height:14px;border-radius:3px;background:var(--ink4);display:inline-block}
.rrwrap{border:1px solid var(--code-line);border-radius:12px;overflow:hidden;margin:12px 0 2px;position:relative;background:var(--code-bg)}
.rrhead{display:flex;justify-content:space-between;align-items:center;gap:10px;padding:7px 12px;background:#111622;border-bottom:1px solid var(--code-line)}
.rrttl{font-size:11px;font-weight:800;letter-spacing:.06em;text-transform:uppercase;color:#8aa0c6}
.rrbtn{font-family:var(--sans);font-size:11px;font-weight:700;color:#c9d1d9;background:#1c2230;border:1px solid #2b3448;border-radius:7px;padding:4px 12px;cursor:pointer}
.rrbtn:hover{background:#242c3d;color:#fff}
.rrbody{max-height:290px;overflow:auto;position:relative}
.rrbody .proof{border:none;border-radius:0;margin:0;max-height:none}
.rrfade{position:absolute;left:0;right:0;bottom:0;height:52px;pointer-events:none;background:linear-gradient(rgba(13,17,23,0),rgba(13,17,23,.96))}
.rrwrap.open .rrbody{max-height:none}
.rrwrap.open .rrfade{display:none}
.banner{overflow:hidden}
.hero-bg{position:absolute;inset:0;z-index:0;pointer-events:none;overflow:hidden}
.hero-inner{position:relative;z-index:2;max-width:900px;margin:0 auto;padding:46px 40px 40px;will-change:transform}
.pl{position:absolute;inset:0;will-change:transform}
.orb{position:absolute;border-radius:50%;filter:blur(46px);display:block}
.orb1{width:440px;height:440px;background:radial-gradient(circle,rgba(91,91,214,.85),transparent 68%);top:-150px;right:4%;opacity:.55;animation:flo1 15s ease-in-out infinite}
.orb2{width:380px;height:380px;background:radial-gradient(circle,rgba(123,31,162,.80),transparent 68%);bottom:-170px;left:2%;opacity:.42;animation:flo2 19s ease-in-out infinite}
.orb3{width:300px;height:300px;background:radial-gradient(circle,rgba(135,133,240,.70),transparent 68%);top:10%;left:46%;opacity:.30;animation:flo3 23s ease-in-out infinite}
.hero-grid{position:absolute;inset:-24px;background-image:linear-gradient(rgba(135,133,240,.09) 1px,transparent 1px),linear-gradient(90deg,rgba(135,133,240,.09) 1px,transparent 1px);background-size:46px 46px;-webkit-mask-image:radial-gradient(ellipse 78% 72% at 50% 36%,#000,transparent 80%);mask-image:radial-gradient(ellipse 78% 72% at 50% 36%,#000,transparent 80%);opacity:.6}
.hero-dots{position:absolute;inset:-24px;background-image:radial-gradient(rgba(255,255,255,.16) 1px,transparent 1.5px);background-size:27px 27px;-webkit-mask-image:radial-gradient(ellipse 92% 82% at 50% 28%,#000,transparent 82%);mask-image:radial-gradient(ellipse 92% 82% at 50% 28%,#000,transparent 82%);opacity:.22}
.hero-scan{position:absolute;left:-10%;right:-10%;height:150px;top:-150px;background:linear-gradient(180deg,transparent,rgba(91,91,214,.16),transparent);animation:scan 7.5s linear infinite}
.banner h1{text-shadow:0 2px 24px rgba(5,7,15,.45)}
.fsec .fsec-h{border-bottom:1px solid var(--hair-soft);padding-bottom:6px;margin-bottom:8px}
@keyframes flo1{0%,100%{transform:translate(0,0) scale(1)}50%{transform:translate(-16px,14px) scale(1.05)}}
@keyframes flo2{0%,100%{transform:translate(0,0) scale(1)}50%{transform:translate(18px,-12px) scale(1.06)}}
@keyframes flo3{0%,100%{transform:translate(0,0)}50%{transform:translate(-14px,-10px)}}
@keyframes scan{0%{transform:translateY(0)}100%{transform:translateY(540px)}}
@media print{.hero-bg{display:none}}
@media (prefers-reduced-motion:reduce){.orb,.hero-scan{animation:none}}
.hero-canvas{position:absolute;inset:0;width:100%;height:100%;display:block}
.card,.fsec,.toc,table{transition:transform .14s ease,box-shadow .2s ease}
.refchip,.cwechip,.owaspchip,.appbadge{transition:transform .12s ease,box-shadow .16s ease}
.lift{box-shadow:0 16px 38px rgba(16,19,31,.17)!important;z-index:6;position:relative}
.refchip.lift,.cwechip.lift,.owaspchip.lift,.appbadge.lift{box-shadow:0 6px 15px rgba(16,19,31,.20)!important}
h2:not(.sevsec){position:relative;font-weight:800;font-size:22px;letter-spacing:-.022em;color:var(--ink);margin:48px 0 18px;padding:0 0 12px;border-left:none;display:flex;align-items:center}
h2:not(.sevsec)::before{content:'';display:inline-block;width:11px;height:11px;margin-right:12px;border-radius:3px;background:linear-gradient(135deg,var(--accent),var(--accent2));box-shadow:0 0 12px rgba(91,91,214,.55);transform:rotate(45deg)}
h2:not(.sevsec)::after{content:'';position:absolute;left:0;bottom:0;width:100%;height:2px;background:linear-gradient(90deg,var(--accent) 0,var(--accent2) 60px,var(--hair) 60px,var(--hair) 100%)}
.sevsec{margin:42px 0 8px;padding:11px 18px;border-radius:12px;color:#fff;font-size:15px;font-weight:800;letter-spacing:.04em;text-transform:uppercase;box-shadow:0 7px 20px rgba(16,19,31,.15),inset 0 1px 0 rgba(255,255,255,.20);display:flex;align-items:center;gap:12px}
.sevsec::before{content:'';width:9px;height:9px;border-radius:50%;background:#fff;opacity:.92;box-shadow:0 0 10px rgba(255,255,255,.75);flex:0 0 auto}
.sevsec .sevcount{margin-left:auto;font-weight:700;opacity:.95;background:rgba(255,255,255,.17);padding:2px 13px;border-radius:999px;font-size:13px;letter-spacing:0}
.fp-brand{display:flex;align-items:center;gap:10px;margin-bottom:22px}
.fp-brand-dot{width:9px;height:9px;border-radius:50%;background:linear-gradient(135deg,#5b5bd6,#8785f0);box-shadow:0 0 12px #8785f0aa;animation:fp-float 3s ease-in-out infinite}
.fp-brand-txt{font-family:var(--mono);font-size:12px;font-weight:800;letter-spacing:2.5px;color:#cbd5e1}
.fp-brand-scan{font-family:var(--mono);font-size:10.5px;letter-spacing:1px;color:#8089a0;padding-left:12px;margin-left:4px;border-left:1px solid #ffffff22}
.fp-title{font-size:clamp(28px,3.2vw,52px);font-weight:800;line-height:1.08;letter-spacing:-.5px;color:#f2f6fc;text-wrap:balance;margin:0 0 18px;text-shadow:0 2px 30px #0009;max-width:18ch}
.fp-badges{display:flex;align-items:center;gap:9px;flex-wrap:wrap;margin-bottom:28px}
.fp-badge{font-family:var(--mono);font-size:11px;font-weight:700;letter-spacing:.5px;color:#cbd5e1;padding:5px 12px;border-radius:999px;border:1px solid #ffffff22;background:#ffffff0c}
.fp-hero{display:flex;align-items:baseline;gap:14px;margin-bottom:22px}
.fp-hero-num{font-family:var(--mono);font-size:clamp(42px,6vw,88px);font-weight:900;line-height:.9;letter-spacing:-2px;font-variant-numeric:tabular-nums}
.fp-hero-lbl{font-size:15px;font-weight:600;letter-spacing:.3px;color:#8b94a4;text-transform:lowercase}
.fp-tiles{display:flex;gap:12px;flex-wrap:wrap}
.fp-tile{min-width:92px;padding:13px 17px;border-radius:12px;border:1px solid #ffffff14;background:#ffffff07;display:flex;flex-direction:column;gap:4px}
.fp-tile.crit{border-color:#7b1fa255;background:#7b1fa216;box-shadow:0 0 26px #7b1fa233}
.fp-tnum{font-family:var(--mono);font-size:32px;font-weight:900;line-height:1;font-variant-numeric:tabular-nums}
.fp-tlbl{font-family:var(--mono);font-size:10.5px;font-weight:700;letter-spacing:1px;text-transform:uppercase;color:#8089a0}
.fp-in{animation:fp-in .7s cubic-bezier(.2,.7,.2,1) both}
@keyframes fp-in{from{opacity:0;transform:translateY(22px)}to{opacity:1;transform:none}}
@keyframes fp-float{0%,100%{transform:translateY(0)}50%{transform:translateY(-5px)}}
@media print{.fp-in{animation:none!important;opacity:1!important;transform:none!important}.fp-brand-dot{animation:none}}
@media (prefers-reduced-motion:reduce){.fp-in{animation:none!important;opacity:1!important;transform:none!important}.fp-brand-dot{animation:none}}
</style></head><body>"""

SCRIPTS_HTML = r"""<script>function rrToggle(b){var w=b.closest('.rrwrap');var o=w.classList.toggle('open');b.textContent=o?'Collapse':'Expand full';}</script>
<script>
(function(){var cv=document.getElementById('heroCanvas');if(!cv)return;var b=document.getElementById('top');var ctx=cv.getContext('2d');var hi=b.querySelector('.hero-inner');
var reduce=window.matchMedia&&matchMedia('(prefers-reduced-motion:reduce)').matches;var DPR=Math.min(2,window.devicePixelRatio||1);var w=0,h=0;
function resize(){w=cv.offsetWidth;h=cv.offsetHeight;cv.width=w*DPR;cv.height=h*DPR;ctx.setTransform(DPR,0,0,DPR,0,0);}
var BC=[[91,91,214],[123,31,162],[135,133,240],[91,91,214],[135,133,240]];var blobs=[];for(var i=0;i<5;i++){blobs.push({ax:0.22+0.16*((i*7)%5)/5,ay:0.18+0.2*((i*3)%5)/5,sx:0.00006+i*0.000021,sy:0.00008+i*0.000017,px:i*1.7,py:i*2.3,r:0.42+0.12*((i*11)%5)/5,a:0.17-i*0.012,c:BC[i]});}
var parts=[];for(var i=0;i<70;i++){parts.push({x:((i*137.5)%100)/100,y:((i*61.8)%100)/100,z:0.3+((i*29)%100)/140,s:(((i*53)%100)/100)*0.00003+0.000006});}
var mnx=0.5,mny=0.5,mpx=-999,mpy=-999,on=false,rings=[],start=performance.now(),raf=0,vis=true;
function frame(t){var time=t-start;var mx=mnx-0.5,my=mny-0.5;ctx.clearRect(0,0,w,h);ctx.fillStyle='#05060a';ctx.fillRect(0,0,w,h);ctx.globalCompositeOperation='lighter';
for(var k=0;k<blobs.length;k++){var bl=blobs[k];var cx=(bl.ax+0.5+Math.sin(time*bl.sx+bl.px)*0.28+mx*0.05*(bl.r+0.5))*w;var cy=(bl.ay+0.4+Math.cos(time*bl.sy+bl.py)*0.26+my*0.05*(bl.r+0.5))*h;var rad=bl.r*Math.min(w,h)*1.15;var cc=bl.c;var gr=ctx.createRadialGradient(cx,cy,0,cx,cy,rad);gr.addColorStop(0,'rgba('+cc[0]+','+cc[1]+','+cc[2]+','+bl.a+')');gr.addColorStop(0.45,'rgba('+cc[0]+','+cc[1]+','+cc[2]+','+(bl.a*0.4)+')');gr.addColorStop(1,'rgba('+cc[0]+','+cc[1]+','+cc[2]+',0)');ctx.fillStyle=gr;ctx.beginPath();ctx.arc(cx,cy,rad,0,6.2832);ctx.fill();}
var ccx=(0.3+Math.sin(time*0.00004)*0.2-mx*0.04)*w,ccy=(0.7+Math.cos(time*0.00005)*0.18)*h,crad=0.5*Math.min(w,h);var cg=ctx.createRadialGradient(ccx,ccy,0,ccx,ccy,crad);cg.addColorStop(0,'rgba(34,211,238,0.06)');cg.addColorStop(1,'rgba(34,211,238,0)');ctx.fillStyle=cg;ctx.beginPath();ctx.arc(ccx,ccy,crad,0,6.2832);ctx.fill();
var pos=[];for(var k=0;k<parts.length;k++){var p=parts[k];var dx=(p.x+time*p.s+mx*0.02*p.z)%1;var pyv=(p.y+my*0.02*p.z);var x=((dx+1)%1)*w,y=((pyv%1)+1)%1*h;ctx.fillStyle='rgba(135,133,240,'+(0.06+p.z*0.14)+')';ctx.fillRect(x,y,p.z*1.9,p.z*1.9);if(on)pos.push(x,y);}
ctx.globalCompositeOperation='source-over';
if(on){var hg=ctx.createRadialGradient(mpx,mpy,0,mpx,mpy,140);hg.addColorStop(0,'rgba(135,133,240,0.16)');hg.addColorStop(1,'rgba(135,133,240,0)');ctx.fillStyle=hg;ctx.beginPath();ctx.arc(mpx,mpy,140,0,6.2832);ctx.fill();for(var k=0;k<pos.length;k+=2){var ex=pos[k]-mpx,ey=pos[k+1]-mpy,ed=ex*ex+ey*ey;if(ed<24000){var al=(1-ed/24000)*0.6;ctx.strokeStyle='rgba(135,133,240,'+al.toFixed(3)+')';ctx.lineWidth=1;ctx.beginPath();ctx.moveTo(mpx,mpy);ctx.lineTo(pos[k],pos[k+1]);ctx.stroke();}}}
for(var k=rings.length-1;k>=0;k--){var rg=rings[k];rg.r+=4.2;rg.life-=0.02;if(rg.life<=0){rings.splice(k,1);continue;}ctx.strokeStyle='rgba(135,133,240,'+(rg.life*0.5).toFixed(3)+')';ctx.lineWidth=2;ctx.beginPath();ctx.arc(rg.x,rg.y,rg.r,0,6.2832);ctx.stroke();}
var vg=ctx.createRadialGradient(w/2,h*0.42,Math.min(w,h)*0.35,w/2,h/2,Math.max(w,h)*0.75);vg.addColorStop(0,'rgba(0,0,0,0)');vg.addColorStop(1,'rgba(0,0,0,0.55)');ctx.fillStyle=vg;ctx.fillRect(0,0,w,h);
raf=(vis&&!reduce)?requestAnimationFrame(frame):0;}
function run(){if(!raf&&vis&&!reduce)raf=requestAnimationFrame(frame);}function stop(){if(raf){cancelAnimationFrame(raf);raf=0;}}
b.addEventListener('mousemove',function(e){var r=b.getBoundingClientRect();mpx=e.clientX-r.left;mpy=e.clientY-r.top;mnx=mpx/r.width;mny=mpy/r.height;on=true;if(hi&&!reduce){var tx=(mny-0.5)*-4,ty=(mnx-0.5)*5,qx=(mnx-0.5)*-8,qy=(mny-0.5)*-6;hi.style.transform='perspective(900px) rotateX('+tx.toFixed(2)+'deg) rotateY('+ty.toFixed(2)+'deg) translate3d('+qx.toFixed(1)+'px,'+qy.toFixed(1)+'px,0)';}run();});
b.addEventListener('mouseleave',function(){on=false;mnx=0.5;mny=0.5;mpx=-999;mpy=-999;if(hi)hi.style.transform='';run();});
b.addEventListener('click',function(e){var r=b.getBoundingClientRect();rings.push({x:e.clientX-r.left,y:e.clientY-r.top,r:0,life:1});run();});
window.addEventListener('resize',resize);resize();
if(reduce){frame(performance.now());}else{if('IntersectionObserver'in window){new IntersectionObserver(function(es){vis=es[0].isIntersecting;if(vis)run();else stop();}).observe(b);}run();}
})();
(function(){var reduce=window.matchMedia&&matchMedia('(prefers-reduced-motion:reduce)').matches;var SEL='.card,.fsec,.toc,table,.appbadge,.refchip,.cwechip,.owaspchip';var cur=null,scrolling=0,pend=null,raf=0,sc;
function apply(el,e){el.style.transform=(reduce||scrolling)?'translateY(-4px)':'translateY(-5px)';}
function frame(){raf=0;var e=pend;if(!e)return;if(e.buttons){if(cur){cur.style.transform='';cur.classList.remove('lift');cur=null;}return;}var el=e.target&&e.target.closest?e.target.closest(SEL):null;if(el!==cur){if(cur){cur.style.transform='';cur.classList.remove('lift');}cur=el;if(cur)cur.classList.add('lift');}if(cur)apply(cur,e);}
document.addEventListener('pointermove',function(e){pend=e;if(!raf)raf=requestAnimationFrame(frame);},{passive:true});
window.addEventListener('scroll',function(){scrolling=1;if(cur){cur.style.transform='';}clearTimeout(sc);sc=setTimeout(function(){scrolling=0;},130);},{passive:true});
document.addEventListener('pointerout',function(e){if(cur&&!e.relatedTarget){cur.style.transform='';cur.classList.remove('lift');cur=null;}});
})();
</script>
<script>(function(){var reduce=window.matchMedia&&matchMedia('(prefers-reduced-motion:reduce)').matches;var els=[].slice.call(document.querySelectorAll('[data-cu]'));if(!els.length)return;if(reduce)return;for(var i=0;i<els.length;i++)els[i].textContent='0';var ms=1300,st=0;function step(t){if(!st)st=t;var p=Math.min(1,(t-st)/ms);var e=p===1?1:1-Math.pow(2,-10*p);for(var i=0;i<els.length;i++){els[i].textContent=Math.round((+els[i].getAttribute('data-cu'))*e).toString();}if(p<1)requestAnimationFrame(step);}requestAnimationFrame(step);})();</script>"""
