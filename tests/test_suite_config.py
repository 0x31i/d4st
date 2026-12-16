"""Unit tests for suite configs (grouping several engagements under one umbrella). No network."""

from __future__ import annotations

import pytest

from d4st import engagement_config as ec


def _write(p, text):
    p.write_text(text, encoding="utf-8")
    return str(p)


def test_is_suite_distinguishes_suite_from_engagement(tmp_path):
    suite = _write(tmp_path / "prod.yaml", "members:\n  - a.yaml\n")
    eng = _write(tmp_path / "a.yaml", "target: https://a.example.com\nauth:\n  profile: p.yaml\n")
    assert ec.is_suite(suite) is True
    assert ec.is_suite(eng) is False


def test_is_suite_false_for_missing_or_garbage(tmp_path):
    assert ec.is_suite(str(tmp_path / "nope.yaml")) is False
    bad = _write(tmp_path / "bad.yaml", "just a string")
    assert ec.is_suite(bad) is False


def test_load_suite_normalizes_members(tmp_path):
    _write(tmp_path / "app1.yaml", "target: https://a.example.com\nauth:\n  profile: p.yaml\n")
    _write(tmp_path / "app2.yaml", "target: https://b.example.com\nauth:\n  profile: p.yaml\n")
    suite = _write(tmp_path / "prod.yaml", (
        'suite: "Prod"\n'
        "concurrency: 3\n"
        "members:\n"
        "  - app1.yaml\n"
        "  - config: app2.yaml\n"
        "    name: beta\n"
        "  - unauth: https://pub.example.com\n"
        "    profile: safe-deep\n"
        "    output: results/pub.json\n"
    ))
    s = ec.load_suite(suite)
    assert s["name"] == "Prod"
    assert s["concurrency"] == 3
    kinds = [(m["kind"], m["name"]) for m in s["members"]]
    assert kinds == [("config", "app1"), ("config", "beta"), ("unauth", "pub.example.com")]
    # member config paths are resolved absolute, relative to the suite file
    assert s["members"][0]["path"].endswith("app1.yaml")
    assert s["members"][1]["path"].endswith("app2.yaml")
    assert s["members"][2]["url"] == "https://pub.example.com"
    assert s["members"][2]["profile"] == "safe-deep"


def test_load_suite_defaults_concurrency_to_one(tmp_path):
    _write(tmp_path / "a.yaml", "target: https://a.example.com\nauth:\n  profile: p.yaml\n")
    suite = _write(tmp_path / "s.yaml", "members:\n  - a.yaml\n")
    assert ec.load_suite(suite)["concurrency"] == 1


def test_load_suite_rejects_empty_members(tmp_path):
    suite = _write(tmp_path / "s.yaml", "members: []\n")
    with pytest.raises(ec.ConfigError):
        ec.load_suite(suite)


def test_load_suite_rejects_bad_member_type(tmp_path):
    suite = _write(tmp_path / "s.yaml", "members:\n  - 5\n")
    with pytest.raises(ec.ConfigError):
        ec.load_suite(suite)


def test_load_suite_rejects_missing_member_config(tmp_path):
    suite = _write(tmp_path / "s.yaml", "members:\n  - config: nope.yaml\n")
    with pytest.raises(ec.ConfigError):
        ec.load_suite(suite)


def test_load_suite_rejects_member_without_config_or_unauth(tmp_path):
    suite = _write(tmp_path / "s.yaml", "members:\n  - name: lonely\n")
    with pytest.raises(ec.ConfigError):
        ec.load_suite(suite)


def test_load_suite_rejects_bad_concurrency(tmp_path):
    _write(tmp_path / "a.yaml", "target: https://a.example.com\nauth:\n  profile: p.yaml\n")
    suite = _write(tmp_path / "s.yaml", "concurrency: 0\nmembers:\n  - a.yaml\n")
    with pytest.raises(ec.ConfigError):
        ec.load_suite(suite)
