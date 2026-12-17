"""Authentication-sweep report — a shareable, self-contained HTML artifact of a preflight.

`d4st run --preflight-only <suite>` verifies that every app still authenticates. By itself that is
a summary table in the terminal. This module turns it into a durable, visual deliverable: one card
per app showing the same verdict the terminal shows, in colour —

  - a green / red / amber status (authenticated · auth FAILED · will fall back to UNAUTH),
  - the login method actually used (browser capture, token mint, or unauthenticated),
  - the target, the session facts (cookie/header counts, validity URL, login status), and
  - the proof the auth probe accepted (the validity URL + the HTTP status it returned).

It is deliberately NOT a screenshot gallery. A browser re-render only proves anything for
browser-session (capture) apps, and even then the useful frame is a blank top-chrome band; a
token/API app has no browsable logged-in page at all. So the proof is the validity-probe result —
which is honest for every auth type, carries no patient data, and needs no browser.

Design split (so the whole module is unit-testable without any browser):
  - the per-member sidecar (`<output>.preflight.json`) is plain JSON written by each member and
    read back by the suite driver.
  - `render_sweep_html()` is a pure function of a list of member dicts — no I/O, fully testable.

The report contains no application data, only auth metadata (status, method, counts, URLs). Keep it
with the engagement's other artifacts all the same.
"""

from __future__ import annotations

import html
import json
import os
from datetime import datetime, timezone

# ------------------------------------------------------------------ sidecar (one per member) ------

SIDECAR_SUFFIX = ".preflight.json"


def member_result_path(out_path: str) -> str:
    """Where a member writes its preflight sidecar: alongside its output JSON.

    Mirrors `diagnostics.diag_path_for`: strip a trailing `.json`, then append the suffix, so
    `/r/lens.json` -> `/r/lens.preflight.json` (and a non-.json output just gets the suffix)."""
    base = out_path[:-5] if out_path.lower().endswith(".json") else out_path
    return base + SIDECAR_SUFFIX


def write_member_result(out_path: str, member: dict) -> str | None:
    """Write a member's preflight result sidecar. Best-effort; returns the path or None. Never raises."""
    try:
        path = member_result_path(out_path)
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(member, fh, indent=2)
        return path
    except Exception:  # noqa: BLE001 — a reporting sidecar must never break a preflight
        return None


def read_member_result(out_path: str) -> dict | None:
    """Read back a member's preflight sidecar (by its output path), or None if absent/unreadable."""
    try:
        path = member_result_path(out_path)
        if not os.path.exists(path):
            return None
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:  # noqa: BLE001
        return None


# ------------------------------------------------------------------ HTML render (pure) -------------

# Status vocabulary -> (label, color, text-on-color). Colors follow the house palette.
# "skipped" is an unauthenticated-only target BY DESIGN (no login exists) — not a failure, so it is
# a neutral blue, worded to make that plain.
_STATUS = {
    "ok":       ("AUTHENTICATED",             "#1a9e68", "#ffffff"),
    "fallback": ("AUTH FAILED → UNAUTH",      "#d99408", "#ffffff"),
    "failed":   ("AUTH FAILED",               "#dc2626", "#ffffff"),
    "skipped":  ("NO LOGIN · UNAUTH TARGET",  "#2563eb", "#ffffff"),
}
_UNKNOWN_STATUS = ("UNKNOWN", "#8b8d98", "#ffffff")


def _esc(v) -> str:
    return html.escape("" if v is None else str(v))


def _method_label(method: str | None) -> str:
    return {
        "capture": "browser capture",
        "mint": "token mint (login-API replay)",
        "reused": "reused a fresh stored session",
        "unauth": "unauthenticated (no login)",
    }.get((method or "").lower(), method or "—")


def _proof_block(m: dict) -> str:
    """The verdict body of a tile: a green 'authenticated' panel with the validity-probe proof for an
    authenticated app, a blue by-design note for a no-login target, or a red no-auth note otherwise."""
    status = (m.get("status") or "").lower()
    if status == "ok":
        proof = m.get("proof") or {}
        lines = []
        if proof.get("validity_url"):
            lines.append(f"validity probe <code>{_esc(proof.get('validity_url'))}</code>")
        hs = proof.get("http_status")
        if hs is None:
            hs = (m.get("session") or {}).get("login_status")
        if hs is not None:
            lines.append(f"returned <code>HTTP {_esc(hs)}</code>")
        if proof.get("marker"):
            lines.append(f"marker <code>{_esc(proof.get('marker'))}</code> matched")
        detail = " · ".join(lines) if lines else "login validated by the auth probe"
        note = _esc(proof.get("note") or "")
        note_html = f'<div class="pnote">{note}</div>' if note else ""
        return (f'<div class="proofcard ok"><div class="verdict">✓ authenticated — session accepted</div>'
                f'<div class="pdetail">{detail}</div>{note_html}</div>')
    if status == "skipped":
        return ('<div class="proofcard skip">'
                '<div class="verdict">no login — unauthenticated target</div>'
                '<div class="pdetail">this app has no credentials; scanned unauthenticated by design</div>'
                '</div>')
    # failed / fallback / unknown
    return ('<div class="proofcard bad">'
            '<div class="verdict">✗ authentication did not succeed</div></div>')


def _tile(m: dict) -> str:
    """One verdict tile in the gallery grid: status chip, app name, the authentication verdict
    (green/red/blue), the login method, session facts, and any login error."""
    status = (m.get("status") or "").lower()
    label, color, fg = _STATUS.get(status, _UNKNOWN_STATUS)
    name = _esc(m.get("name"))
    target = _esc(m.get("target"))
    method = _esc(_method_label(m.get("method")))

    sess = m.get("session") or {}
    facts = []
    if sess.get("login_status") is not None:
        facts.append(f"login status <code>{_esc(sess.get('login_status'))}</code>")
    bits = []
    if sess.get("cookies") is not None:
        bits.append(f"{_esc(sess.get('cookies'))} cookie(s)")
    if sess.get("headers") is not None:
        bits.append(f"{_esc(sess.get('headers'))} auth header(s)")
    if bits:
        facts.append(", ".join(bits))
    if m.get("duration_s") is not None:
        try:
            facts.append(f"{float(m['duration_s']):.1f}s")
        except (TypeError, ValueError):
            pass
    facts_html = (" · ".join(facts)) if facts else ""

    err = m.get("error")
    err_html = f'<div class="err">{_esc(err)}</div>' if err else ""

    return (
        f'<article class="tile" style="--accent:{color}">'
        f'<header><span class="chip" style="background:{color};color:{fg}">{_esc(label)}</span>'
        f'<h2>{name}</h2></header>'
        f'<div class="body">{_proof_block(m)}</div>'
        f'<div class="meta"><div class="target">{target}</div>'
        f'<div class="method">via {method}{(" · " + facts_html) if facts_html else ""}</div>'
        f'{err_html}</div>'
        f'</article>'
    )


def render_sweep_html(members: list, *, suite_name: str = "", generated_at: str | None = None) -> str:
    """Render the authentication-sweep report as one self-contained HTML string (pure, no I/O).

    `members` is a list of member result dicts (the sidecars). The output carries no external
    references and no application data — only the auth verdict and metadata for each app."""
    generated_at = generated_at or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    counts = {"ok": 0, "failed": 0, "fallback": 0, "skipped": 0, "other": 0}
    for m in members:
        counts[(m.get("status") or "").lower() if (m.get("status") or "").lower() in counts else "other"] += 1
    total = len(members)

    def _pill(n, label, color):
        return (f'<span class="spill"><span class="dot" style="background:{color}"></span>'
                f'<strong>{n}</strong> {label}</span>')
    summary = "".join([
        _pill(counts["ok"], "authenticated", _STATUS["ok"][1]),
        _pill(counts["fallback"], "auth failed → unauth", _STATUS["fallback"][1]) if counts["fallback"] else "",
        _pill(counts["failed"], "auth failed", _STATUS["failed"][1]) if counts["failed"] else "",
        _pill(counts["skipped"], "no-login target", _STATUS["skipped"][1]) if counts["skipped"] else "",
    ])
    tiles = "\n".join(_tile(m) for m in members)
    suite_html = f'<div class="suite">{_esc(suite_name)}</div>' if suite_name else ""

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Authentication Sweep{(' — ' + _esc(suite_name)) if suite_name else ''}</title>
<style>
  :root {{
    --bg:#f6f7f9; --panel:#ffffff; --ink:#1b1d26; --muted:#5b5e6b; --line:#e4e6eb;
    --code:#eef0f4;
    --ok-bg:#e8f6ef; --ok-line:#bfe6d2; --ok-ink:#126b47;
    --bad-bg:#fdecec; --bad-line:#f5c2c2; --bad-ink:#8a1c1c;
    --skip-bg:#eaf1fe; --skip-line:#c7d9fb; --skip-ink:#1f4fa8;
  }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; background:var(--bg); color:var(--ink);
    font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif; }}
  .hero {{ background:linear-gradient(135deg,#1b2a4a 0%,#2b2250 55%,#3a1f47 100%);
    color:#fff; padding:34px 24px 28px; }}
  .hero h1 {{ margin:0 0 4px; font-size:26px; letter-spacing:.2px; }}
  .hero .sub {{ opacity:.82; font-size:13px; }}
  .suite {{ margin-top:6px; font-size:15px; font-weight:600; opacity:.95; }}
  .summary {{ display:flex; flex-wrap:wrap; gap:14px; margin-top:16px; }}
  .spill {{ display:inline-flex; align-items:center; gap:7px; font-size:14px;
    background:rgba(255,255,255,.12); padding:6px 12px; border-radius:999px; }}
  .spill .dot {{ width:9px; height:9px; border-radius:50%; display:inline-block; }}
  .wrap {{ max-width:1180px; margin:0 auto; padding:22px 16px 40px; }}
  .grid {{ display:grid; gap:18px; grid-template-columns:repeat(auto-fill,minmax(320px,1fr)); }}
  .tile {{ background:var(--panel); border:1px solid var(--line); border-top:4px solid var(--accent);
    border-radius:12px; overflow:hidden; box-shadow:0 1px 3px rgba(0,0,0,.05);
    display:flex; flex-direction:column; }}
  .tile header {{ display:flex; align-items:center; gap:10px; padding:13px 15px 10px; }}
  .tile h2 {{ margin:0; font-size:17px; }}
  .chip {{ font-size:10.5px; font-weight:700; letter-spacing:.4px; padding:4px 9px; border-radius:999px;
    text-transform:uppercase; white-space:nowrap; }}
  .body {{ padding:0 15px; }}
  .proofcard {{ border:1px solid var(--line); border-radius:9px; padding:13px 14px; }}
  .proofcard .verdict {{ font-weight:700; font-size:13.5px; margin-bottom:5px; }}
  .proofcard .pdetail {{ font-size:12.5px; line-height:1.6; word-break:break-all; opacity:.95; }}
  .proofcard .pnote {{ font-size:12px; margin-top:7px; word-break:break-word; opacity:.85; }}
  .proofcard.ok {{ background:var(--ok-bg); border-color:var(--ok-line); color:var(--ok-ink); }}
  .proofcard.bad {{ background:var(--bad-bg); border-color:var(--bad-line); color:var(--bad-ink); }}
  .proofcard.skip {{ background:var(--skip-bg); border-color:var(--skip-line); color:var(--skip-ink); }}
  .meta {{ padding:13px 15px 15px; }}
  .meta .target {{ font-size:14px; word-break:break-all; }}
  .meta .method {{ color:var(--muted); font-size:12.5px; margin-top:3px; }}
  code {{ background:var(--code); padding:1px 5px; border-radius:4px; font-size:12px; }}
  .err {{ margin-top:10px; background:var(--bad-bg); border:1px solid var(--bad-line); color:var(--bad-ink);
    padding:8px 10px; border-radius:7px; font-size:12.5px; word-break:break-word; }}
  footer {{ max-width:1180px; margin:0 auto; padding:8px 16px 40px; color:var(--muted); font-size:12px; }}
  footer .note {{ background:var(--panel); border:1px solid var(--line); padding:10px 12px;
    border-radius:8px; }}
  @media (prefers-color-scheme: dark) {{
    :root:not([data-theme="light"]) {{
      --bg:#14151a; --panel:#1d1f27; --ink:#e9eaf0; --muted:#a2a6b4; --line:#2c2f3a; --code:#262935;
      --ok-bg:#15291f; --ok-line:#285c42; --ok-ink:#7fd9ab;
      --bad-bg:#2d1a1a; --bad-line:#5e2b2b; --bad-ink:#f3b4b4;
      --skip-bg:#182238; --skip-line:#2f467a; --skip-ink:#9cc0fb;
    }}
  }}
</style></head>
<body>
  <div class="hero">
    <h1>Authentication Sweep</h1>
    <div class="sub">Proof-of-login preflight · d4st · generated {_esc(generated_at)}</div>
    {suite_html}
    <div class="summary">{summary or f'<span class="spill"><strong>{total}</strong> member(s)</span>'}</div>
  </div>
  <main class="wrap">
    <div class="grid">
    {tiles or '<p style="color:var(--muted)">No members in this sweep.</p>'}
    </div>
  </main>
  <footer>
    <p class="note">Each tile shows the verdict from a live preflight: an authenticated app proves it
    by the validity probe (the URL hit with the restored session and the HTTP status it returned). A
    no-login target has no credentials and is shown in blue — that is by design, not a failure. The
    report contains auth metadata only, no application data.</p>
  </footer>
</body></html>"""
