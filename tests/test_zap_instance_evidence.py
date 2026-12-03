"""ZAP findings keep their own instance's method, param, payload and evidence (issue #6).

run_zap is driven end to end with a synthetic report; the ZAP process is mocked, so no
docker, ZAP install or network access is needed."""

import json
import os

import d4st.engagement as eng

URI = "http://app.test/search"

REPORT = {"site": [{"alerts": [{
    "alert": "SQL Injection", "riskcode": "3", "confidence": "2", "cweid": "89",
    "desc": "<p>SQL injection may be possible.</p>",
    "instances": [
        {"uri": URI, "method": "GET", "param": "q",
         "attack": "q' OR '1'='1", "evidence": "syntax error near q", "otherinfo": ""},
        {"uri": URI, "method": "POST", "param": "name",
         "attack": "name' AND '1'='2", "evidence": "",
         "otherinfo": "<p>The page results were successfully manipulated.</p>"},
    ],
}]}]}


def _run_zap_with(report, monkeypatch, tmp_path):
    monkeypatch.setenv("D4ST_ZAP_MODE", "spider")
    monkeypatch.setenv("D4ST_ZAP_WORKDIR", str(tmp_path))
    monkeypatch.setattr(eng, "_zap_in_image", lambda: False)
    monkeypatch.setattr(eng, "_soft404_filter", lambda out, *a, **k: (out, 0))

    def fake_run(args, timeout, stdin=None):
        mount = args[args.index("-v") + 1]
        with open(os.path.join(mount.split(":", 1)[0], "zap.json"), "w", encoding="utf-8") as fh:
            json.dump(report, fh)
        return ""

    monkeypatch.setattr(eng, "_run", fake_run)
    return eng.run_zap("http://app.test/", "", str(tmp_path))


def test_instances_sharing_a_uri_keep_their_own_evidence(monkeypatch, tmp_path):
    out = _run_zap_with(REPORT, monkeypatch, tmp_path)
    by_param = {f.param: f for f in out}
    assert set(by_param) == {"q", "name"}

    get_f, post_f = by_param["q"], by_param["name"]
    assert get_f.method == "GET"
    assert post_f.method == "POST"

    assert get_f.payload == "q' OR '1'='1"
    assert post_f.payload == "name' AND '1'='2"

    get_ex, post_ex = get_f.evidence_log[0], post_f.evidence_log[0]
    assert get_ex["request"]["method"] == "GET"
    assert get_ex["request"]["body"] == "injected: q' OR '1'='1"
    assert get_ex["response"]["body"] == "matched evidence in response: syntax error near q"

    assert post_ex["request"]["method"] == "POST"
    assert post_ex["request"]["body"] == "injected: name' AND '1'='2"
    assert post_ex["response"]["body"] == "finding basis: The page results were successfully manipulated."


def test_missing_optional_instance_fields_keep_defaults(monkeypatch, tmp_path):
    report = {"site": [{"alerts": [{
        "alert": "X-Content-Type-Options Header Missing", "riskcode": "1", "cweid": "693",
        "desc": "Header not set.",
        "instances": [{"uri": "http://app.test/page"}],
    }]}]}
    (f,) = _run_zap_with(report, monkeypatch, tmp_path)
    assert f.method == "GET"
    assert f.payload == ""
    ex = f.evidence_log[0]
    assert ex["request"] == {"method": "GET", "url": "http://app.test/page", "headers": {}, "body": ""}
    assert ex["response"]["body"] == "finding basis: Header not set."
