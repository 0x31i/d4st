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

def capture_auth_proof(session, url: str, out_path: str, *, timeout: float = 60.0,
                       band_height: int = 170, band_width: int = 1280) -> dict:
    """Render `url` with the captured `session` applied and screenshot a proof-of-login TOP BAND.

    Best-effort and NEVER raises. Uses the full session: storageState (cookies + localStorage),
    extra headers (bearer/custom auth), and a sessionStorage init-script for token-in-sessionStorage
    SPAs. The page is rendered at a normal viewport and given time to paint (domcontentloaded +
    network-idle settle + a fixed delay) so a SPA shows its logged-in UI rather than a blank shell;
    then only the TOP CHROME BAND is captured (the nav bar / signed-in username) — enough to prove
    login while keeping patient-data panels below the fold out of the image.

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
            viewport=(band_width, 900),          # render at a real size so the app lays out correctly
            wait_until="domcontentloaded",        # shell first; then let the SPA's data paint
            settle_networkidle_ms=12000,          # best-effort: wait for XHRs (capped, never hangs)
            wait_ms=4000,                         # fixed settle so late-rendering UI is in frame
            clip={"x": 0, "y": 0, "width": band_width, "height": band_height},  # top-chrome band only
            timeout=timeout,
        )
        return {"path": res.path, "sha256": res.sha256, "title": res.title,
                "http_status": res.status, "final_url": res.url, "error": res.error}
    except Exception as exc:  # noqa: BLE001 — a missing browser must not fail the sweep
        blank["error"] = f"screenshot unavailable: {exc}"
        return blank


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


import re as _re

# A final URL that landed on a login/sign-in page means the browser render is NOT authenticated —
# the band would show the login screen, which must never be presented as proof of login.
_LOGIN_URL_RE = _re.compile(r"(?:/|\b)(login|signin|sign-in|logon|account/login|auth/login)\b",
                            _re.IGNORECASE)


def usable_shot(shot: dict | None, *, min_bytes: int = 4000) -> tuple[bool, str]:
    """Decide whether a proof screenshot is a genuine logged-in band worth embedding.

    Rejects (with a reason) a shot that: never captured; is near-blank (tiny PNG = the app did not
    paint in time); or landed on a login page (an unauthenticated render). Prevents a blank or
    login-screen image from being shown as proof of login."""
    if not shot or not shot.get("path"):
        return False, (shot or {}).get("error") or "no screenshot captured"
    path = shot.get("path")
    try:
        if not os.path.exists(path):
            return False, "screenshot file missing"
        size = os.path.getsize(path)
    except Exception:  # noqa: BLE001
        return False, "screenshot unreadable"
    if size < min_bytes:
        return False, f"render appears blank ({size} B) — app did not paint a visible band in time"
    final = shot.get("final_url") or ""
    if _LOGIN_URL_RE.search(final):
        return False, "browser render landed on the login page (not an authenticated view)"
    return True, "ok"


def _method_label(method: str | None) -> str:
    return {
        "capture": "browser capture",
        "mint": "token mint (login-API replay)",
        "reused": "reused a fresh stored session",
        "unauth": "unauthenticated (no login)",
    }.get((method or "").lower(), method or "—")


def _tile(m: dict) -> str:
    """One verdict tile in the gallery grid: status chip, app name, a proof-of-login band
    thumbnail (click to expand), the login method, session facts, and any login error."""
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

    shot = m.get("shot") or {}
    data_uri = embed_png(shot.get("path")) if shot else None
    if data_uri:
        cap_bits = []
        if shot.get("http_status") is not None:
            cap_bits.append(f"HTTP {_esc(shot.get('http_status'))}")
        if shot.get("final_url"):
            cap_bits.append(_esc(shot.get("final_url")))
        cap = " · ".join(cap_bits)
        sha = _esc(shot.get("sha256"))
        full_cap = f"{name} — {cap} · sha256 {sha}"
        thumb = (
            f'<img class="band" loading="lazy" alt="proof-of-login for {name}" '
            f'src="{data_uri}" data-caption="{full_cap}" onclick="zoom(this)">'
            f'<div class="bandcap">{cap or "proof-of-login"} '
            f'<span class="expand">⤢ click to expand</span></div>'
        )
    elif status == "ok":
        # Authenticated, but no usable browser band (a token/API app has no browsable logged-in UI,
        # or the SPA did not paint). Show the honest textual proof: the validity probe result.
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
        why = _esc(proof.get("note") or "")
        note_html = f'<div class="pnote">{why}</div>' if why else ""
        thumb = (f'<div class="proofcard"><div class="ok">✓ authenticated — token accepted</div>'
                 f'<div class="pdetail">{detail}</div>{note_html}</div>')
    elif status == "skipped":
        thumb = '<div class="noband">no login — unauthenticated target (by design)</div>'
    else:
        thumb = '<div class="noband">login did not succeed — no proof image</div>'

    return (
        f'<article class="tile" style="--accent:{color}">'
        f'<header><span class="chip" style="background:{color};color:{fg}">{_esc(label)}</span>'
        f'<h2>{name}</h2></header>'
        f'<div class="shot">{thumb}</div>'
        f'<div class="meta"><div class="target">{target}</div>'
        f'<div class="method">via {method}{(" · " + facts_html) if facts_html else ""}</div>'
        f'{err_html}</div>'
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
    --code:#eef0f4; --band:#eceef2;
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
  .shot {{ background:var(--band); border-top:1px solid var(--line); border-bottom:1px solid var(--line); }}
  img.band {{ display:block; width:100%; height:120px; object-fit:cover; object-position:top left;
    cursor:zoom-in; background:#fff; }}
  img.band:hover {{ opacity:.93; }}
  .bandcap {{ font-size:11px; color:var(--muted); padding:5px 12px; display:flex; gap:8px;
    justify-content:space-between; align-items:center; word-break:break-all; }}
  .bandcap .expand {{ white-space:nowrap; color:#2563eb; font-weight:600; }}
  .noband {{ color:var(--muted); font-size:12.5px; font-style:italic; padding:26px 14px;
    text-align:center; }}
  .proofcard {{ padding:16px 15px; }}
  .proofcard .ok {{ color:#1a9e68; font-weight:700; font-size:13.5px; margin-bottom:5px; }}
  .proofcard .pdetail {{ color:var(--muted); font-size:12.5px; line-height:1.6; word-break:break-all; }}
  .proofcard .pnote {{ color:#8a5a00; font-size:12px; margin-top:7px; word-break:break-word; }}
  .meta {{ padding:11px 15px 15px; }}
  .meta .target {{ font-size:14px; word-break:break-all; }}
  .meta .method {{ color:var(--muted); font-size:12.5px; margin-top:3px; }}
  code {{ background:var(--code); padding:1px 5px; border-radius:4px; font-size:12px; }}
  .err {{ margin-top:10px; background:#fdecec; border:1px solid #f5c2c2; color:#8a1c1c;
    padding:8px 10px; border-radius:7px; font-size:12.5px; word-break:break-word; }}
  footer {{ max-width:1180px; margin:0 auto; padding:8px 16px 40px; color:var(--muted); font-size:12px; }}
  footer .warn {{ background:#fff7e6; border:1px solid #f0d9a8; color:#7a5600; padding:10px 12px;
    border-radius:8px; }}
  /* lightbox */
  .lb {{ position:fixed; inset:0; background:rgba(10,12,18,.88); display:none; z-index:50;
    padding:28px; cursor:zoom-out; }}
  .lb.on {{ display:flex; align-items:center; justify-content:center; flex-direction:column; }}
  .lb img {{ max-width:100%; max-height:84vh; border-radius:8px; box-shadow:0 10px 40px rgba(0,0,0,.6);
    background:#fff; }}
  .lb figcaption {{ color:#cdd1dc; font-size:12px; margin-top:12px; max-width:1100px;
    text-align:center; word-break:break-all; }}
  @media (prefers-color-scheme: dark) {{
    :root:not([data-theme="light"]) {{
      --bg:#14151a; --panel:#1d1f27; --ink:#e9eaf0; --muted:#a2a6b4; --line:#2c2f3a; --code:#262935;
      --band:#15171e;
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
    <div class="grid">
    {tiles or '<p style="color:var(--muted)">No members in this sweep.</p>'}
    </div>
  </main>
  <footer>
    <p class="warn"><strong>Sensitive.</strong> Proof-of-login images are captured as the logged-in
    top-chrome band only (the nav bar / signed-in identity), so patient-data panels below the fold
    are not in frame — but treat this file like the result JSONs all the same: keep it on the box /
    approved storage under the engagement's retention policy, and never commit it.</p>
    <p>Each band carries a sha256 of the exact PNG bytes for an evidence chain. Click any band to
    expand it. A no-login target has no credentials and is shown in blue — that is by design, not a
    failure.</p>
  </footer>
  <div class="lb" id="lb" onclick="closeLb(event)">
    <figure style="margin:0;text-align:center"><img id="lbimg" alt="expanded proof-of-login"><figcaption id="lbcap"></figcaption></figure>
  </div>
  <script>
    function zoom(img) {{
      var lb = document.getElementById('lb');
      document.getElementById('lbimg').src = img.src;
      document.getElementById('lbcap').textContent = img.getAttribute('data-caption') || '';
      lb.classList.add('on');
    }}
    function closeLb() {{ document.getElementById('lb').classList.remove('on'); }}
    document.addEventListener('keydown', function(e) {{ if (e.key === 'Escape') closeLb(); }});
  </script>
</body></html>"""
