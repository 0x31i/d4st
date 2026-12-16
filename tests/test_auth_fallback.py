"""auth.on_fail: unauth — fall back to an unauthenticated scan when the login fails."""
import json
import os

import pytest

from d4st import cli
from d4st import engagement_config as ec


@pytest.fixture(autouse=True)
def _restore_env():
    """_run_one_config calls apply_env(), which writes D4ST_* straight into os.environ.
    Snapshot and restore so these unit tests never leak scope/knobs into other tests."""
    saved = dict(os.environ)
    try:
        yield
    finally:
        os.environ.clear()
        os.environ.update(saved)


# ---- config knob -----------------------------------------------------------

def test_on_fail_defaults_to_abort():
    a = ec._resolve_auth({"profile": "p.yaml"}, "slug")
    assert a["on_fail"] == "abort"


def test_on_fail_unauth_accepted():
    a = ec._resolve_auth({"profile": "p.yaml", "on_fail": "UNAUTH"}, "slug")
    assert a["on_fail"] == "unauth"


def test_on_fail_rejects_garbage():
    with pytest.raises(ec.ConfigError):
        ec._resolve_auth({"profile": "p.yaml", "on_fail": "skip"}, "slug")


# ---- result marker ---------------------------------------------------------

def test_mark_unauth_fallback_stamps_result(tmp_path):
    out = tmp_path / "app.json"
    out.write_text(json.dumps({"findings": [{"id": "x", "title": "pre-existing"}]}), encoding="utf-8")
    cli._mark_unauth_fallback(str(out), "https://app.example.com", "capture timed out")
    r = json.loads(out.read_text(encoding="utf-8"))
    assert r["auth_fallback"] is True
    assert "capture timed out" in r["auth_fallback_reason"]
    assert r["target"] == "https://app.example.com"
    # prominent note is FIRST, keeps the real findings after it
    assert r["findings"][0]["id"] == "auth-fallback"
    assert r["findings"][0]["severity"] == "Informational"
    assert "UNAUTHENTICATED" in r["findings"][0]["title"]
    assert "app.example.com" in r["findings"][0]["description"]
    assert r["findings"][1]["id"] == "x"


def test_mark_unauth_fallback_survives_bad_json(tmp_path):
    out = tmp_path / "missing.json"  # does not exist
    # must not raise — a completed scan is never lost to the marker step
    cli._mark_unauth_fallback(str(out), "https://x.example.com", "boom")


# ---- dispatch in _run_one_config ------------------------------------------

def _cfg(tmp_path, on_fail):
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


def test_abort_default_reraises_on_auth_failure(tmp_path, monkeypatch):
    def _boom(*a, **k):
        raise RuntimeError("login failed")
    monkeypatch.setattr(cli, "_ensure_session", _boom)
    with pytest.raises(RuntimeError):
        cli._run_one_config(_cfg(tmp_path, "abort"), preflight_only=False)


def test_unauth_fallback_runs_and_marks(tmp_path, monkeypatch):
    out = tmp_path / "out.json"

    def _boom(*a, **k):
        raise RuntimeError("capture timed out")

    called = {}

    class _Stub:
        @staticmethod
        def callback(**kwargs):
            called.update(kwargs)
            out.write_text(json.dumps({"target": kwargs["target"], "findings": []}), encoding="utf-8")

    monkeypatch.setattr(cli, "_ensure_session", _boom)
    monkeypatch.setattr(cli, "unauth", _Stub)
    # engagement must NOT be reached on the fallback path
    monkeypatch.setattr(cli, "engagement", _Stub)

    cli._run_one_config(_cfg(tmp_path, "unauth"), preflight_only=False)

    # the unauth scan ran against the same target/profile/output
    assert called["target"] == "https://app.example.com"
    assert called["profile"] == "safe-deep"
    assert called["want_report"] is False
    # and the result was stamped
    r = json.loads(out.read_text(encoding="utf-8"))
    assert r["auth_fallback"] is True
    assert r["findings"][0]["id"] == "auth-fallback"


def test_preflight_fails_loudly_even_with_fallback(tmp_path, monkeypatch):
    import click

    def _boom(*a, **k):
        raise RuntimeError("login failed")
    monkeypatch.setattr(cli, "_ensure_session", _boom)
    with pytest.raises(click.ClickException) as ei:
        cli._run_one_config(_cfg(tmp_path, "unauth"), preflight_only=True)
    assert "unauthenticated" in str(ei.value).lower()
    assert "app.example.com" in str(ei.value)
