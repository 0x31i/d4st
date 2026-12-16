"""Tests for the authentication-sweep report (d4st/authsweep.py) and its CLI wiring.

Everything here is browser-free: the pure HTML renderer, the per-member sidecars, the
proof-screenshot capture degrading safely when Playwright is absent, and the real
collect-sidecars-then-render pipeline the suite driver uses. No login, no network, no Chromium.
"""

from __future__ import annotations

import base64
import os

from d4st import authsweep as A
from d4st import cli

# a real, minimal 1x1 PNG so embed_png has valid bytes to base64
_PNG_1x1 = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
)


def _write_png(path: str) -> str:
    with open(path, "wb") as fh:
        fh.write(_PNG_1x1)
    return path


# --------------------------------------------------------------------------- sidecar path + io

def test_member_result_path_strips_json():
    assert A.member_result_path("/r/lens.json") == "/r/lens.preflight.json"
    assert A.member_result_path("/r/lens") == "/r/lens.preflight.json"
    assert A.member_result_path("/r/out.JSON") == "/r/out.preflight.json"


def test_write_and_read_member_result_roundtrip(tmp_path):
    out = str(tmp_path / "app.json")
    member = {"name": "app", "target": "https://x.test", "status": "ok"}
    path = A.write_member_result(out, member)
    assert path and os.path.exists(path)
    assert A.read_member_result(out) == member


def test_read_member_result_missing_returns_none(tmp_path):
    assert A.read_member_result(str(tmp_path / "nope.json")) is None


# --------------------------------------------------------------------------- embed_png

def test_embed_png_returns_data_uri(tmp_path):
    p = _write_png(str(tmp_path / "shot.png"))
    uri = A.embed_png(p)
    assert uri and uri.startswith("data:image/png;base64,")
    # round-trips back to the exact bytes
    assert base64.b64decode(uri.split(",", 1)[1]) == _PNG_1x1


def test_embed_png_missing_returns_none():
    assert A.embed_png("/no/such/file.png") is None
    assert A.embed_png(None) is None


# --------------------------------------------------------------------------- render (pure)

def test_render_contains_all_status_labels(tmp_path):
    shot = {"path": _write_png(str(tmp_path / "ok.png")), "sha256": "abc123",
            "title": "Dashboard", "http_status": 200, "final_url": "https://x.test/home",
            "error": None}
    members = [
        {"name": "alpha", "target": "https://a.test", "method": "capture", "status": "ok",
         "session": {"cookies": 3, "headers": 0, "validity_url": "https://a.test/home",
                     "login_status": 200}, "shot": shot, "duration_s": 12.3},
        {"name": "bravo", "target": "https://b.test", "method": "mint", "status": "fallback",
         "error": "login 500", "session": {}, "shot": None},
        {"name": "charlie", "target": "https://c.test", "method": "capture", "status": "failed",
         "error": "timeout", "session": {}, "shot": None},
        {"name": "delta", "target": "https://d.test", "method": "unauth", "status": "skipped",
         "session": {}, "shot": None},
    ]
    html = A.render_sweep_html(members, suite_name="fhc-prod", generated_at="2026-12-16 08:00:00 UTC")
    assert "<!doctype html>" in html.lower()
    assert "AUTHENTICATED" in html
    assert "AUTH FAILED → UNAUTH" in html
    assert "AUTH FAILED" in html
    assert "NO LOGIN · UNAUTH TARGET" in html
    assert "fhc-prod" in html
    assert "2026-12-16 08:00:00 UTC" in html
    # the OK member's screenshot is embedded inline (self-contained)
    assert "data:image/png;base64," in html
    assert "sha256 abc123" in html
    assert "HTTP 200" in html
    # the method label is humanized
    assert "token mint" in html
    # failed/fallback members show their login error and a no-screenshot note
    assert "login 500" in html
    assert "timeout" in html
    assert "login did not succeed" in html


def test_render_escapes_html_injection():
    members = [{"name": "<script>alert(1)</script>", "target": "https://x.test/\"'><b>",
                "method": "capture", "status": "ok", "session": {}, "shot": None}]
    html = A.render_sweep_html(members)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_render_is_self_contained_no_external_refs(tmp_path):
    shot = {"path": _write_png(str(tmp_path / "s.png")), "sha256": "x", "title": "t",
            "http_status": 200, "final_url": "https://x.test", "error": None}
    html = A.render_sweep_html(
        [{"name": "a", "target": "https://a.test", "method": "capture", "status": "ok",
          "session": {}, "shot": shot}])
    # the only src= in the page is the inline data URI — nothing loaded off the network
    assert 'src="http' not in html
    assert html.count("src=") == html.count('src="data:image/png;base64,')


def test_render_empty_members():
    html = A.render_sweep_html([])
    assert "No members in this sweep." in html


def test_render_is_tiled_gallery_with_lightbox(tmp_path):
    shot = {"path": _write_png(str(tmp_path / "b.png")), "sha256": "d00d", "title": "",
            "http_status": 200, "final_url": "https://x.test/home", "error": None}
    html = A.render_sweep_html(
        [{"name": "alpha", "target": "https://a.test", "method": "capture", "status": "ok",
          "session": {}, "shot": shot}])
    # tiled grid, not a vertical list
    assert 'class="grid"' in html
    assert "grid-template-columns:repeat(auto-fill" in html
    # click-to-expand: a band thumbnail wired to the lightbox, and the lightbox + handlers exist
    assert 'class="band"' in html
    assert 'onclick="zoom(this)"' in html
    assert 'id="lb"' in html and "function zoom(" in html and "function closeLb(" in html
    assert "click to expand" in html
    # the band's caption travels on a data attribute (not a giant inline JS string)
    assert "data-caption=" in html


# --------------------------------------------------------------------------- capture (browser-free)

def test_usable_shot_rejects_blank_login_and_missing(tmp_path):
    big = _write_png(str(tmp_path / "big.png"))
    # pad the file so it clears the min-bytes blank threshold
    with open(big, "ab") as fh:
        fh.write(b"\x00" * 8000)
    ok, _ = A.usable_shot({"path": big, "final_url": "https://x.test/home"})
    assert ok
    # near-blank (tiny) png
    tiny = _write_png(str(tmp_path / "tiny.png"))
    ok, why = A.usable_shot({"path": tiny, "final_url": "https://x.test/home"})
    assert not ok and "blank" in why
    # landed on a login page
    ok, why = A.usable_shot({"path": big, "final_url": "https://x.test/account/login"})
    assert not ok and "login" in why
    # no shot at all
    ok, why = A.usable_shot(None)
    assert not ok


def test_render_proof_card_when_no_image_for_authed(tmp_path):
    # an authenticated member with no usable screenshot (a token/API app) shows a text proof card
    m = {"name": "lens", "target": "https://svc.test", "method": "mint", "status": "ok",
         "session": {"headers": 1, "login_status": 202},
         "proof": {"validity_url": "https://svc.test/api/probe", "http_status": 202,
                   "note": "token/API app — authenticated via the validity probe (no browsable UI)"},
         "shot": None}
    html = A.render_sweep_html([m])
    assert "authenticated — token accepted" in html
    assert "HTTP 202" in html
    assert "api/probe" in html
    assert "no browsable UI" in html
    assert "AUTHENTICATED" in html  # still a green verdict


def test_capture_auth_proof_never_raises_without_browser(tmp_path):
    class _FakeSession:
        storage_state = {"cookies": []}
        headers = {}

        def session_storage_init_script(self):
            return None

    out = str(tmp_path / "proof.png")
    res = A.capture_auth_proof(_FakeSession(), "https://127.0.0.1:1/x", out)
    # Playwright is not installed in CI -> degrades to a shaped dict with an explanatory error,
    # never an exception, and the report can still render.
    assert set(res) == {"path", "sha256", "title", "http_status", "final_url", "error"}
    if res["path"] is None:
        assert "screenshot unavailable" in (res["error"] or "")


# --------------------------------------------------------------------------- CLI pipeline

def test_finalize_sweep_report_collects_sidecars_and_renders(tmp_path, monkeypatch):
    # two config members with sidecars on disk, one unauth member (no sidecar), one crashed member.
    alpha_out = str(tmp_path / "alpha.json")
    bravo_out = str(tmp_path / "bravo.json")
    A.write_member_result(alpha_out, {
        "name": "alpha", "target": "https://a.test", "method": "capture", "status": "ok",
        "session": {"cookies": 2, "headers": 0}, "shot": None})
    A.write_member_result(bravo_out, {
        "name": "bravo", "target": "https://b.test", "method": "mint", "status": "fallback",
        "error": "login failed", "session": {}, "shot": None})

    jobs = [
        {"kind": "config", "name": "alpha", "path": "/cfg/alpha.yaml"},
        {"kind": "config", "name": "bravo", "path": "/cfg/bravo.yaml"},
        {"kind": "unauth", "name": "ehrd", "url": "https://ehrd.test"},
        {"kind": "config", "name": "ghost", "path": "/cfg/ghost.yaml"},  # no sidecar -> crashed
    ]

    # map each config member to its output JSON (the driver resolves this from the config)
    outs = {"/cfg/alpha.yaml": alpha_out, "/cfg/bravo.yaml": bravo_out, "/cfg/ghost.yaml": None}
    monkeypatch.setattr(cli, "_member_output",
                        lambda job: outs.get(job.get("path")) if job.get("kind") == "config"
                        else job.get("url"))

    report = str(tmp_path / "out.html")
    cli._finalize_sweep_report(jobs, {"ghost": 1}, report, "fhc-prod")

    assert os.path.exists(report)
    html = open(report, encoding="utf-8").read()
    assert "alpha" in html and "bravo" in html and "ehrd" in html and "ghost" in html
    assert "AUTHENTICATED" in html          # alpha
    assert "AUTH FAILED → UNAUTH" in html   # bravo fallback
    assert "NO LOGIN · UNAUTH TARGET" in html  # ehrd skipped
    assert "no preflight result recorded" in html  # ghost crashed


def test_resolve_sweep_path_explicit_vs_auto(tmp_path, monkeypatch):
    jobs = [{"kind": "config", "name": "a", "path": "/cfg/a.yaml"}]
    monkeypatch.setattr(cli, "_member_output", lambda job: str(tmp_path / "a.json"))
    # explicit wins verbatim
    assert cli._resolve_sweep_path("/tmp/my.html", jobs, "suite") == "/tmp/my.html"
    # AUTO -> timestamped file in the members' results dir, sanitized suite name
    auto = cli._resolve_sweep_path("AUTO", jobs, "fhc prod/stage")
    assert auto.startswith(str(tmp_path))
    assert "fhc-prod-stage-authsweep-" in os.path.basename(auto)
    assert auto.endswith(".html")


def test_auth_method_label_explicit_passthrough():
    assert cli._auth_method_label({"method": "mint"}) == "mint"
    assert cli._auth_method_label({"method": "capture"}) == "capture"
    assert cli._auth_method_label({"method": "unauth"}) == "unauth"
    # auto with an unloadable profile falls back to "auto" (never raises)
    assert cli._auth_method_label({"method": "auto", "profile": "/no/such.yaml"}) == "auto"


def test_write_preflight_fail_sidecar(tmp_path):
    cfg = {"output": str(tmp_path / "x.json"), "target": "https://x.test",
           "auth": {"method": "capture"}}
    cli._write_preflight_fail_sidecar(cfg, "/cfg/x.yaml", reason="boom", status="failed")
    m = A.read_member_result(cfg["output"])
    assert m and m["status"] == "failed" and m["error"] == "boom"
    assert m["name"] == "x" and m["method"] == "capture" and m["shot"] is None
