"""Task 6 — hb-scan report -> canonical shadow-AI + coverage records."""

import hashlib
import hmac
import json
import os

from hbscan_transform import transform_hbscan, verify_hbscan_signature

FIX = os.path.join(os.path.dirname(__file__), "fixtures", "hbscan_report.json")


def _load():
    with open(FIX) as f:
        d = json.load(f)
    return d["run"], d["report"]


def test_signature_over_uncompressed_body():
    body = b'{"run":{},"report":{}}'
    sig = "sha256=" + hmac.new(b"sek", body, hashlib.sha256).hexdigest()
    assert verify_hbscan_signature(body, "sek", sig) is True
    assert verify_hbscan_signature(body, "wrong", sig) is False
    assert verify_hbscan_signature(body, "sek", "nope") is False


def test_one_shadow_record_per_component():
    run, report = _load()
    recs = transform_hbscan(run, report)
    shadow = [r for r in recs if r["EventType"] == "shadowai.found"]
    # 3 bom components + 1 browser component, deduped by name = 4
    assert len(shadow) == 4
    assert all(r["Source"] == "hbscan" for r in shadow)


def test_unsanctioned_flag_mapped():
    run, report = _load()
    recs = transform_hbscan(run, report)
    by_name = {r["AssetName"]: r for r in recs if r["EventType"] == "shadowai.found"}
    assert by_name["DeepSeek (web)"]["Sanctioned"] is False
    assert by_name["DeepSeek (web)"]["EndpointCount"] == 3
    assert by_name["GitHub Copilot"]["Sanctioned"] is True


def test_host_account_from_run():
    run, report = _load()
    recs = transform_hbscan(run, report)
    r = next(r for r in recs if r["EventType"] == "shadowai.found")
    assert r["Host"] == "vm-eng-042"
    assert r["Account"] == "jane@contoso.com"


def test_coverage_record_from_posture():
    run, report = _load()
    recs = transform_hbscan(run, report)
    cov = [r for r in recs if r["EventType"] == "coverage.updated"]
    assert len(cov) == 1
    assert cov[0]["Discovered"] == 4
    assert cov[0]["PostureScore"] == 62.0


def test_empty_report_yields_only_coverage():
    recs = transform_hbscan({"org": "o", "run_id": "r"}, {"schema": "hb-scan-report/v1"})
    assert [r["EventType"] for r in recs] == ["coverage.updated"]
    assert recs[0]["Discovered"] == 0
