"""Tests for the combined rich 'aurora' report. SYNTHETIC data only — no client data / no PHI."""

from __future__ import annotations

import json
import re

import pytest

from d4st import report_rich
from d4st.report import build_report


def _result(host, findings):
    return {"target": f"https://{host}", "targets": 2, "urls": [f"https://{host}/a", f"https://{host}/b"],
            "findings": findings}


def _r1():
    return _result("app-one.example.com", [
        {"category": "xss", "severity": "high", "url": "https://app-one.example.com/s?q=1",
         "method": "GET", "param": "q", "tool": "zap", "verified": True,
         "evidence": "reflected marker landed unencoded", "cwe": "CWE-79", "owasp": "A03:2021 Injection",
         "repro": "curl 'https://app-one.example.com/s?q=<svg/onload=1>'",
         "evidence_log": [{"request": {"method": "GET", "url": "https://app-one.example.com/s?q=1",
                                       "headers": {"Host": "app-one.example.com"}},
                           "response": {"status": 200, "headers": {"Content-Type": "text/html"},
                                        "body": "<html>...<svg/onload=1>...</html>"}}]},
        {"category": "info-disclosure", "severity": "low", "url": "https://app-one.example.com/v",
         "method": "GET", "tool": "nuclei", "verified": True, "adjudication_severity": "info",
         "evidence": "server banner"},
    ])


def _r2():
    # inject an XSS/quote payload in finding text to prove escaping
    return _result("api-two.example.com", [
        {"category": "secret", "severity": "critical", "url": "https://api-two.example.com/js/app.js",
         "method": "GET", "tool": "trufflehog", "verified": True,
         "title": "Secret <script>alert(1)</script>", "evidence": 'disclosed key he said "hi"',
         "cwe": "CWE-798", "owasp": "A05:2021 Security Misconfiguration"},
    ])


def _html():
    return report_rich.build_combined_report([_r1(), _r2()],
                                             meta={"client": "Acme Health", "ref": "EXT-1",
                                                   "window": "2026-01-01 -> 2026-01-02"})


def test_combine_results_tags_and_sums():
    merged = report_rich.combine_results([_r1(), _r2()])
    assert len(merged["findings"]) == 3
    assert all(f.get("_app") for f in merged["findings"])
    assert merged["_apps"] == ["app-one.example.com", "api-two.example.com"]
    assert merged["targets"] == 4
    assert len(merged["urls"]) == 4


def test_combine_does_not_mutate_inputs():
    r1 = _r1()
    report_rich.combine_results([r1])
    assert "_app" not in r1["findings"][0]  # original untouched; combine copies findings


def test_css_embedded_and_large():
    m = re.search(r"<style>(.*?)</style>", _html(), re.S)
    assert m and len(m.group(1)) >= 15000


def test_hero_and_brand_present():
    h = _html()
    for token in ("heroCanvas", "fp-brand", "fp-title", "fp-tile", "fp-hero-num"):
        assert token in h, token


def test_by_severity_and_by_app_index():
    h = _html()
    assert "id='sev-critical'" in h and "id='sev-high'" in h and "id='sev-low'" in h
    assert "id='app-app-one-example-com'" in h
    assert "#app-app-one-example-com" in h and "#app-api-two-example-com" in h
    assert "app-one.example.com" in h and "api-two.example.com" in h


def test_exact_house_palette():
    h = _html()
    for hexv in ("#7b1fa2", "#dc2626", "#d99408", "#2563eb", "#8b8d98"):
        assert hexv in h, hexv


def test_self_contained_no_external_refs():
    h = _html()
    assert 'src="http' not in h and "src='http" not in h
    assert 'href="http' not in h and "href='http" not in h


def test_no_em_dashes_in_output():
    h = _html()
    assert "—" not in h and "–" not in h and "―" not in h


def test_finding_text_is_escaped():
    h = _html()
    assert "<script>alert(1)</script>" not in h          # injected payload never raw
    assert "&lt;script&gt;alert(1)" in h                 # it is escaped
    assert 'he said "hi"' not in h and "he said &quot;hi&quot;" in h


def test_real_risk_pill_only_when_adjudicated():
    h = _html()
    # the low finding carries adjudication_severity=info (distinct) -> a Real-risk pill appears
    assert "Real-risk: Informational" in h
    # the xss finding has no distinct adjudication -> exactly one Real-risk pill total
    assert h.count("Real-risk:") == 1


def test_single_result_rich_renders_one_app():
    h = report_rich.build_combined_report([_r1()], meta={"client": "Acme"})
    assert "1 application" in h
    assert "id='app-app-one-example-com'" in h


def test_plain_path_unchanged_via_cli(tmp_path):
    """Regression: one source + default style must be byte-identical to a direct build_report."""
    from click.testing import CliRunner
    from d4st.cli import main
    r = _r1()
    src = tmp_path / "scan.json"
    src.write_text(json.dumps(r), encoding="utf-8")
    out = tmp_path / "rep.html"
    res = CliRunner().invoke(main, ["report", str(src), "-o", str(out)])
    assert res.exit_code == 0, res.output
    produced = out.read_text(encoding="utf-8")
    expected = build_report(r, target="", meta={}, concise=False)
    assert produced == expected
