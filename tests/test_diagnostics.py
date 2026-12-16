"""Durable failure diagnostics: write_diag + redaction + the _run_one_config wiring."""
import json
import os

import pytest

from d4st import cli
from d4st import diagnostics as diag


@pytest.fixture(autouse=True)
def _restore_env():
    saved = dict(os.environ)
    try:
        yield
    finally:
        os.environ.clear()
        os.environ.update(saved)


# ---- redaction -------------------------------------------------------------

def test_redact_strips_url_query_and_cred_params():
    s = "GET https://h.example.com/api/Login/AuthUser?username=alice&password=hunter2 -> 200"
    out = diag.redact(s)
    assert "hunter2" not in out and "alice" not in out
    assert "redacted" in out.lower()


def test_redact_config_masks_creds():
    cfg = {"auth": {"username": "alice", "password": "s3cret", "profile": "p.yaml",
                    "second": {"username": "bob", "password": "pw"}}}
    r = diag._redact_config(cfg)
    assert r["auth"]["username"] == "<redacted>"
    assert r["auth"]["password"] == "<redacted>"
    assert r["auth"]["second"]["password"] == "<redacted>"
    assert r["auth"]["profile"] == "p.yaml"  # non-secret kept
    # original object untouched
    assert cfg["auth"]["password"] == "s3cret"


def test_env_knobs_exclude_secrets(monkeypatch):
    monkeypatch.setenv("D4ST_SCOPE_HOSTS", "h.example.com")
    monkeypatch.setenv("D4ST_JWT_WORDLIST", "/x")
    monkeypatch.setenv("D4ST_API_TOKEN", "abc123")  # secret-looking -> excluded
    monkeypatch.setenv("NOT_D4ST", "y")
    env = diag._env_knobs()
    assert env.get("D4ST_SCOPE_HOSTS") == "h.example.com"
    assert "D4ST_API_TOKEN" not in env
    assert "NOT_D4ST" not in env


def test_hint_for_validity_404():
    h = diag.hint_for("session invalid (status 404 at https://x/) re-capture before an engagement.")
    assert h and "validity" in h.lower()


# ---- write_diag ------------------------------------------------------------

def test_write_diag_writes_bundle(tmp_path):
    out = tmp_path / "app.json"
    try:
        raise RuntimeError("session invalid (status 404 at https://h/api?token=abc)")
    except RuntimeError as exc:
        p = diag.write_diag(str(out), phase="scan", exc=exc,
                            config={"auth": {"password": "pw", "profile": "p.yaml"}},
                            config_path="app.yaml", target="https://h.example.com",
                            session_meta={"mode": "mint", "login_status": 202, "token": "LEAK"})
    assert p == str(tmp_path / "app.diag.json")
    doc = json.loads((tmp_path / "app.diag.json").read_text(encoding="utf-8"))
    assert doc["phase"] == "scan"
    assert doc["error"]["type"] == "RuntimeError"
    assert "abc" not in json.dumps(doc)          # url query redacted in message + traceback
    assert "LEAK" not in json.dumps(doc)         # secret session-meta key dropped
    assert doc["config"]["auth"]["password"] == "<redacted>"
    assert doc["session_meta"]["login_status"] == 202
    assert doc["hint"] and "validity" in doc["hint"].lower()
    assert doc["d4st_version"]


def test_write_diag_never_raises_on_bad_dir():
    # unwritable path -> returns None, does not raise
    p = diag.write_diag("/this/does/not/exist/nope.json", phase="auth", error_message="x")
    assert p is None


# ---- wiring in _run_one_config --------------------------------------------

def _cfg(tmp_path, on_fail="abort"):
    p = tmp_path / "app.yaml"
    p.write_text(
        "client: Test\n"
        "target: https://app.example.com\n"
        "profile: safe-deep\n"
        f"output: {tmp_path / 'out.json'}\n"
        "auth:\n"
        "  profile: /nonexistent.yaml\n"
        f"  on_fail: {on_fail}\n"
        f"  session: {tmp_path / 'sess.json'}\n",
        encoding="utf-8")
    return str(p)


def test_auth_failure_writes_diag_and_reraises(tmp_path, monkeypatch):
    def _boom(*a, **k):
        raise RuntimeError("no valid session at X and no auth.profile to capture one")
    monkeypatch.setattr(cli, "_ensure_session", _boom)
    with pytest.raises(RuntimeError):
        cli._run_one_config(_cfg(tmp_path, "abort"), preflight_only=False)
    dp = tmp_path / "out.diag.json"
    assert dp.exists()
    doc = json.loads(dp.read_text(encoding="utf-8"))
    assert doc["phase"] == "auth"
    assert doc["config"]["auth"].get("profile") == "/nonexistent.yaml"


def test_scan_failure_writes_diag(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "_ensure_session", lambda *a, **k: str(tmp_path / "sess.json"))
    monkeypatch.setattr(cli, "_safe_session_meta", lambda p: {"mode": "mint", "login_status": 202})

    class _Stub:
        @staticmethod
        def callback(**kwargs):
            raise RuntimeError("session invalid (status 404 at https://app/) re-capture")

    monkeypatch.setattr(cli, "engagement", _Stub)
    with pytest.raises(RuntimeError):
        cli._run_one_config(_cfg(tmp_path, "abort"), preflight_only=False)
    doc = json.loads((tmp_path / "out.diag.json").read_text(encoding="utf-8"))
    assert doc["phase"] == "scan"
    assert doc["session_meta"]["login_status"] == 202
    assert "validity" in (doc["hint"] or "").lower()
