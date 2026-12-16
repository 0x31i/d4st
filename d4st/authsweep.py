"""Authentication-sweep report — a shareable, self-contained HTML artifact of a preflight.

`d4st run --preflight-only <suite>` verifies that every app still authenticates. By itself that is
a summary table in the terminal. This module turns it into a durable, visual deliverable: one card
per app showing

  - a green / red / amber status (authenticated · auth FAILED · will fall back to UNAUTH),
  - the login method actually used (browser capture, token mint, or unauthenticated),
  - the target, the session facts (cookie/header counts, validity URL, login status), and
  - a PROOF-OF-LOGIN screenshot — the authenticated landing/validity page rendered with the
    captured session — embedded directly in the page (base64), so the file stands alone.

Design split (so everything but the browser is unit-testable without Playwright):
  - `capture_auth_proof()` is the ONLY part that touches a browser; it is best-effort and NEVER
    raises — if Playwright is absent or the render fails, it returns a dict whose `error` explains
    why and the report still renders (just without that image).
  - the per-member sidecar (`<output>.preflight.json`) is plain JSON written by each member and
    read back by the suite driver.
  - `render_sweep_html()` is a pure function of a list of member dicts — no I/O, fully testable.

SENSITIVITY: a proof-of-login screenshot is a picture of a logged-in application and MAY contain
live application data (PHI in a healthcare app). The HTML is as sensitive as the result JSONs:
keep it on the box / approved storage, never commit it. The capture is viewport-only (not the full
scrollable page) to keep the proof to the logged-in chrome rather than a page of records.
"""

from __future__ import annotations

import base64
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


# ------------------------------------------------------------------ proof-of-login screenshot -----

def capture_auth_proof(session, url: str, out_path: str, *, timeout: float = 30.0) -> dict:
    """Render `url` with the captured `session` applied and screenshot it as proof-of-login.

    Best-effort and NEVER raises. Uses the full session: storageState (cookies + localStorage),
    extra headers (bearer/custom auth), and a sessionStorage init-script for token-in-sessionStorage
    SPAs. Captures viewport-only (not the full page) to keep the proof to the logged-in chrome.

    Returns a dict always shaped the same: {path, sha256, title, http_status, final_url, error}.
    On any failure (Playwright absent, render error) `path` is None and `error` says why, so the
    report still renders without this image.
    """
    blank = {"path": None, "sha256": None, "title": None, "http_status": None,
             "final_url": None, "error": None}
    try:
        from . import shot
        init = None
        try:
            init = session.session_storage_init_script()
        except Exception:  # noqa: BLE001
            init = None
        res = shot.capture(
            url,
            out_path=out_path,
            storage_state=(getattr(session, "storage_state", None) or None),
            headers=(getattr(session, "headers", None) or None),
            init_script=init,
            full_page=False,   # viewport-only: proof of the logged-in chrome, minimal data surface
            timeout=timeout,
        )
        return {"path": res.path, "sha256": res.sha256, "title": res.title,
                "http_status": res.status, "final_url": res.url, "error": res.error}
    except Exception as exc:  # noqa: BLE001 — a missing browser must not fail the sweep
        blank["error"] = f"screenshot unavailable: {exc}"
        return blank


# ------------------------------------------------------------------ HTML render (pure) -------------

# Status vocabulary -> (label, color, text-on-color). Colors follow the house palette.
_STATUS = {
    "ok":       ("AUTHENTICATED",            "#1a9e68", "#ffffff"),
    "fallback": ("AUTH FAILED → UNAUTH",     "#d99408", "#ffffff"),
    "failed":   ("AUTH FAILED",              "#dc2626", "#ffffff"),
    "skipped":  ("UNAUTH TARGET (no login)", "#8b8d98", "#ffffff"),
}
_UNKNOWN_STATUS = ("UNKNOWN", "#8b8d98", "#ffffff")


def _esc(v) -> str:
    return html.escape("" if v is None else str(v))


def embed_png(path: str | None) -> str | None:
    """Read a PNG and return a base64 `data:` URI, or None if absent/unreadable/too large."""
    try:
        if not path or not os.path.exists(path):
            return None
        if os.path.getsize(path) > 12 * 1024 * 1024:  # keep the page sane; skip an oversized shot
            return None
        with open(path, "rb") as fh:
            b64 = base64.b64encode(fh.read()).decode("ascii")
        return "data:image/png;base64," + b64
    except Exception:  # noqa: BLE001
        return None


def _method_label(method: str | None) -> str:
    return {
        "capture": "browser capture",
        "mint": "token mint (login-API replay)",
        "reused": "reused a fresh stored session",
        "unauth": "unauthenticated (no login)",
    }.get((method or "").lower(), method or "—")


def _card(m: dict) -> str:
    status = (m.get("status") or "").lower()
    label, color, fg = _STATUS.get(status, _UNKNOWN_STATUS)
    name = _esc(m.get("name"))
    target = _esc(m.get("target"))
    method = _esc(_method_label(m.get("method")))
    sess = m.get("session") or {}
    facts = []
    if sess.get("validity_url"):
        facts.append(f"validity&nbsp;probe: <code>{_esc(sess.get('validity_url'))}</code>")
    if sess.get("login_status") is not None:
        facts.append(f"login&nbsp;status: <code>{_esc(sess.get('login_status'))}</code>")
    bits = []
    if sess.get("cookies") is not None:
        bits.append(f"{_esc(sess.get('cookies'))} cookie(s)")
    if sess.get("headers") is not None:
        bits.append(f"{_esc(sess.get('headers'))} auth header(s)")
    if bits:
        facts.append("session: " + ", ".join(bits))
    if m.get("duration_s") is not None:
        try:
            facts.append(f"took {float(m['duration_s']):.1f}s")
        except (TypeError, ValueError):
            pass
    facts_html = "".join(f"<li>{f}</li>" for f in facts)

    err = m.get("error")
    err_html = f'<div class="err"><strong>login error:</strong> {_esc(err)}</div>' if err else ""

    shot = m.get("shot") or {}
    data_uri = embed_png(shot.get("path"))
    if data_uri:
        cap_bits = []
        if shot.get("http_status") is not None:
            cap_bits.append(f"HTTP {_esc(shot.get('http_status'))}")
        if shot.get("final_url"):
            cap_bits.append(_esc(shot.get("final_url")))
        if shot.get("title"):
            cap_bits.append(f"“{_esc(shot.get('title'))}”")
        cap = " · ".join(cap_bits)
        sha = _esc(shot.get("sha256"))
        shot_note = f'<div class="shotnote">{_esc(shot.get("error"))}</div>' if shot.get("error") else ""
        shot_html = (
            f'<figure class="shot"><img alt="proof-of-login screenshot for {name}" src="{data_uri}">'
            f'<figcaption>{cap}{shot_note}'
            f'<span class="sha">sha256 {sha}</span></figcaption></figure>'
        )
    else:
        why = _esc((shot.get("error") if shot else None) or "no screenshot for this member")
        shot_html = f'<div class="noshot">No proof-of-login image — {why}</div>'

    return (
        f'<article class="card" style="--accent:{color}">'
        f'<header><span class="chip" style="background:{color};color:{fg}">{_esc(label)}</span>'
        f'<h2>{name}</h2></header>'
        f'<div class="meta"><div class="target">{target}</div>'
        f'<div class="method">via {method}</div>'
        f'<ul class="facts">{facts_html}</ul>{err_html}</div>'
        f'{shot_html}'
        f'</article>'
    )


def render_sweep_html(members: list, *, suite_name: str = "", generated_at: str | None = None) -> str:
    """Render the authentication-sweep report as one self-contained HTML string (pure, no I/O).

    `members` is a list of member result dicts (the sidecars). Screenshots named by each member's
    `shot.path` are embedded as base64 at render time, so the output file stands alone.
    """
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
        _pill(counts["skipped"], "unauth target", _STATUS["skipped"][1]) if counts["skipped"] else "",
    ])
    cards = "\n".join(_card(m) for m in members)
    suite_html = f'<div class="suite">{_esc(suite_name)}</div>' if suite_name else ""

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Authentication Sweep{(' — ' + _esc(suite_name)) if suite_name else ''}</title>
<style>
  :root {{
    --bg:#f6f7f9; --panel:#ffffff; --ink:#1b1d26; --muted:#5b5e6b; --line:#e4e6eb;
    --code:#eef0f4;
  }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; background:var(--bg); color:var(--ink);
    font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif; }}
  .hero {{ background:linear-gradient(135deg,#1b2a4a 0%,#2b2250 55%,#3a1f47 100%);
    color:#fff; padding:34px 24px 28px; }}
  .hero h1 {{ margin:0 0 4px; font-size:26px; letter-spacing:.2px; }}
  .hero .sub {{ opacity:.82; font-size:13px; }}
  .suite {{ margin-top:6px; font-size:15px; font-weight:600; opacity:.95; }}
  .summary {{ display:flex; flex-wrap:wrap; gap:16px; margin-top:16px; }}
  .spill {{ display:inline-flex; align-items:center; gap:7px; font-size:14px;
    background:rgba(255,255,255,.12); padding:6px 12px; border-radius:999px; }}
  .spill .dot {{ width:9px; height:9px; border-radius:50%; display:inline-block; }}
  .wrap {{ max-width:960px; margin:0 auto; padding:22px 16px 48px; }}
  .card {{ background:var(--panel); border:1px solid var(--line); border-left:5px solid var(--accent);
    border-radius:12px; padding:16px 18px; margin:16px 0; box-shadow:0 1px 2px rgba(0,0,0,.04); }}
  .card header {{ display:flex; align-items:center; gap:12px; margin-bottom:8px; }}
  .card h2 {{ margin:0; font-size:19px; }}
  .chip {{ font-size:11px; font-weight:700; letter-spacing:.4px; padding:4px 10px; border-radius:999px;
    text-transform:uppercase; white-space:nowrap; }}
  .meta .target {{ font-size:14px; word-break:break-all; }}
  .meta .method {{ color:var(--muted); font-size:13px; margin-top:2px; }}
  ul.facts {{ margin:10px 0 0; padding-left:18px; color:var(--muted); font-size:13px; }}
  ul.facts li {{ margin:2px 0; }}
  code {{ background:var(--code); padding:1px 5px; border-radius:4px; font-size:12px;
    word-break:break-all; }}
  .err {{ margin-top:10px; background:#fdecec; border:1px solid #f5c2c2; color:#8a1c1c;
    padding:9px 11px; border-radius:8px; font-size:13px; word-break:break-word; }}
  figure.shot {{ margin:14px 0 0; }}
  figure.shot img {{ width:100%; height:auto; display:block; border:1px solid var(--line);
    border-radius:8px; background:#fff; }}
  figure.shot figcaption {{ color:var(--muted); font-size:12px; margin-top:6px; word-break:break-all; }}
  figure.shot .sha {{ display:block; margin-top:2px; font-size:11px; opacity:.75; }}
  .shotnote {{ color:#8a5a00; margin-top:3px; }}
  .noshot {{ margin-top:14px; color:var(--muted); font-size:13px; font-style:italic;
    background:var(--code); padding:10px 12px; border-radius:8px; }}
  footer {{ max-width:960px; margin:0 auto; padding:0 16px 40px; color:var(--muted); font-size:12px; }}
  footer .warn {{ background:#fff7e6; border:1px solid #f0d9a8; color:#7a5600; padding:10px 12px;
    border-radius:8px; }}
  @media (prefers-color-scheme: dark) {{
    :root:not([data-theme="light"]) {{
      --bg:#14151a; --panel:#1d1f27; --ink:#e9eaf0; --muted:#a2a6b4; --line:#2c2f3a; --code:#262935;
    }}
    :root:not([data-theme="light"]) .err {{ background:#3a1e1e; border-color:#5e2b2b; color:#f3b4b4; }}
    :root:not([data-theme="light"]) footer .warn {{ background:#2e2510; border-color:#53431a; color:#e6c583; }}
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
    {cards or '<p style="color:var(--muted)">No members in this sweep.</p>'}
  </main>
  <footer>
    <p class="warn"><strong>Sensitive.</strong> Proof-of-login screenshots are pictures of logged-in
    applications and may contain live application data. Treat this file like the result JSONs: keep
    it on the box / approved storage under the engagement's retention policy, and never commit it.</p>
    <p>Each screenshot is captured viewport-only (the logged-in chrome, not the full page) and carries
    a sha256 of the exact PNG bytes for an evidence chain.</p>
  </footer>
</body></html>"""
