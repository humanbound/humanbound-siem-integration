"""Task 7 — cloud-agnostic ingestion glue (handle_platform / handle_hbscan)."""

import gzip
import hashlib
import hmac
import json

from ingest import handle_hbscan, handle_platform

SECRET = "sek"


def _sign(body: bytes, secret: str = SECRET) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


class _Collector:
    def __init__(self):
        self.records = []

    def __call__(self, records):
        self.records.extend(records)


# --- platform ---

def test_platform_happy_path_uploads():
    body = json.dumps({"event_type": "finding.created", "project_id": "p",
                       "data": {"finding_id": "f1"}}, separators=(",", ":")).encode()
    up = _Collector()
    status, _ = handle_platform(body, _sign(body), SECRET, "finding.created",
                                "critical-only", "", None, up)
    assert status == 200
    assert len(up.records) == 1 and up.records[0]["EventType"] == "finding.created"


def test_platform_bad_signature_401():
    body = b'{"event_type":"x"}'
    up = _Collector()
    status, _ = handle_platform(body, "sha256=deadbeef", SECRET, "x",
                                "critical-only", "", None, up)
    assert status == 401 and up.records == []


def test_platform_missing_secret_500():
    body = b'{}'
    status, _ = handle_platform(body, _sign(body), "", "x", "critical-only", "", None, _Collector())
    assert status == 500


# --- hb-scan ---

def _hb_body():
    return json.dumps({"run": {"org": "o", "run_id": "r", "device_id": "h"},
                       "report": {"bom": {"components": [{"type": "application", "name": "X"}]},
                                  "posture": {"endpoint": 50}}}).encode()


def test_hbscan_disabled_returns_404():
    up = _Collector()
    status, _ = handle_hbscan(_hb_body(), "", _sign(_hb_body()), SECRET, False, "critical-only", up)
    assert status == 404 and up.records == []


def test_hbscan_bad_signature_401():
    body = _hb_body()
    up = _Collector()
    status, _ = handle_hbscan(gzip.compress(body), "gzip", "sha256=bad", SECRET, True, "critical-only", up)
    assert status == 401


def test_hbscan_happy_path_gzip_uploads_all():
    body = _hb_body()
    up = _Collector()
    status, msg = handle_hbscan(gzip.compress(body), "gzip", _sign(body), SECRET, True, "critical-only", up)
    assert status == 200
    # 1 shadow component + 1 coverage record
    assert len(up.records) == 2
    assert {r["EventType"] for r in up.records} == {"shadowai.found", "coverage.updated"}


def test_hbscan_bad_gzip_400():
    up = _Collector()
    status, _ = handle_hbscan(b"not gzip", "gzip", "sha256=x", SECRET, True, "critical-only", up)
    assert status == 400
