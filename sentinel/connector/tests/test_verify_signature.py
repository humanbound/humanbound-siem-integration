"""Task 1 — pin platform webhook HMAC-SHA256 signature verification."""

import hashlib
import hmac
import json

from transform import verify_signature

SECRET = "s3cr3t"


def _sign(body: bytes, secret: str = SECRET) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def test_valid_signature_accepts():
    body = json.dumps({"event_type": "finding.created"}, separators=(",", ":")).encode()
    assert verify_signature(body, SECRET, _sign(body)) is True


def test_wrong_secret_rejects():
    body = b'{"a":1}'
    assert verify_signature(body, SECRET, _sign(body, "other")) is False


def test_missing_prefix_rejects():
    body = b'{"a":1}'
    digest = hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
    assert verify_signature(body, SECRET, digest) is False  # no "sha256=" prefix


def test_empty_header_rejects():
    assert verify_signature(b"{}", SECRET, "") is False
