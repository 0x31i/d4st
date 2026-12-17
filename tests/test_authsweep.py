"""Tests for the authentication-sweep report (d4st/authsweep.py) and its CLI wiring.

Everything here is browser-free and I/O-light: the pure HTML renderer (a status-card gallery, no
screenshots), the per-member sidecars, and the real collect-sidecars-then-render pipeline the suite
driver uses. No login, no network, no Chromium.
"""

from __future__ import annotations

import os

from d4st import authsweep as A
from d4st import cli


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


# --------------------------------------------------------------------------- render (pure)

def test_render_contains_all_status_labels():
    members = [
        {"name": "alpha", "target": "https://a.test", "method": "capture", "status": "ok",
         "session": {"cookies": 3, "headers": 0, "validity_url": "https://a.test/home",
                     "login_status": 200},
         "proof": {"validity_url": "https://a.test/home", "http_status": 200}, "duration_s": 12.3},
        {"name": "bravo", "target": "https://b.test", "method": "mint", "status": "fallback",
         "error": "login 500", "session": {}},
        {"name": "charlie", "target": "https://c.test", "method": "capture", "status": "failed",
         "error": "timeout", "session": {}},
        {"name": "delta", "target": "https://d.test", "method": "unauth", "status": "skipped",
         "session": {}},
    ]
    html = A.render_sweep_html(members, suite_name="demo-prod", generated_at="2026-12-16 08:00:00 UTC")
    assert "<!doctype html>" in html.lower()
    assert "AUTHENTICATED" in html
    assert "AUTH FAILED → UNAUTH" in html
    assert "AUTH FAILED" in html
    assert "NO LOGIN · UNAUTH TARGET" in html
    assert "demo-prod" in html
    assert "2026-12-16 08:00:00 UTC" in html
    # the authenticated member proves itself with the validity probe + HTTP status
    assert "validity probe" in html
    assert "HTTP 200" in html
    # the method label is humanized
    assert "token mint" in html
    # failed/fallback members show their login error and a red no-auth verdict
    assert "login 500" in html
    assert "timeout" in html
    assert "authentication did not succeed" in html


def test_render_escapes_html_injection():
    members = [{"name": "<script>alert(1)</script>", "target": "https://x.test/\"'><b>",
                "method": "capture", "status": "ok", "session": {}}]
    html = A.render_sweep_html(members)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_render_is_self_contained_no_external_refs():
    html = A.render_sweep_html(
        [{"name": "a", "target": "https://a.test", "method": "capture", "status": "ok",
          "session": {"login_status": 200}, "proof": {"validity_url": "https://a.test/home"}}])
    # nothing is loaded off the network: no images, scripts, or external stylesheets
    assert "src=" not in html
    assert "<script" not in html
    assert "<link" not in html
    assert "cdn" not in html


def test_render_empty_members():
    html = A.render_sweep_html([])
    assert "No members in this sweep." in html


def test_render_is_status_card_gallery_without_screenshots():
    html = A.render_sweep_html(
        [{"name": "alpha", "target": "https://a.test", "method": "capture", "status": "ok",
          "session": {"login_status": 200}, "proof": {"validity_url": "https://a.test/home"}}])
    # tiled grid, not a vertical list
    assert 'class="grid"' in html
    assert "grid-template-columns:repeat(auto-fill" in html
    # a green proof card, not an image band or a lightbox
    assert 'class="proofcard ok"' in html
    assert "session accepted" in html
    assert 'class="band"' not in html
    assert 'id="lb"' not in html
    assert "function zoom(" not in html
    assert "data:image" not in html


def test_render_proof_card_for_token_app(tmp_path):
    # an authenticated token/API app proves itself with the validity probe (no screenshot)
    m = {"name": "tokenapp", "target": "https://svc.test", "method": "mint", "status": "ok",
         "session": {"headers": 1, "login_status": 202},
         "proof": {"validity_url": "https://svc.test/api/probe", "http_status": 202,
                   "note": "token/API app — authenticated via the login-API validity probe"}}
    html = A.render_sweep_html([m])
    assert "session accepted" in html
    assert "HTTP 202" in html
    assert "api/probe" in html
    assert "login-API validity probe" in html
    assert "AUTHENTICATED" in html  # still a green verdict


# --------------------------------------------------------------------------- CLI pipeline

def test_finalize_sweep_report_collects_sidecars_and_renders(tmp_path, monkeypatch):
    # two config members with sidecars on disk, one unauth member (no sidecar), one crashed member.
    alpha_out = str(tmp_path / "alpha.json")
    bravo_out = str(tmp_path / "bravo.json")
    A.write_member_result(alpha_out, {
        "name": "alpha", "target": "https://a.test", "method": "capture", "status": "ok",
        "session": {"cookies": 2, "headers": 0}, "proof": {"validity_url": "https://a.test/home"}})
    A.write_member_result(bravo_out, {
        "name": "bravo", "target": "https://b.test", "method": "mint", "status": "fallback",
        "error": "login failed", "session": {}})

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
    cli._finalize_sweep_report(jobs, {"ghost": 1}, report, "demo-prod")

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
    auto = cli._resolve_sweep_path("AUTO", jobs, "demo prod/stage")
    assert auto.startswith(str(tmp_path))
    assert "demo-prod-stage-authsweep-" in os.path.basename(auto)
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
    assert m["name"] == "x" and m["method"] == "capture"
