"""Task 5 — webhook auto-registration client."""

import json

import pytest

import registration
from registration import RegistrationError, register_webhook


@pytest.fixture(autouse=True)
def _enable_self_registration(monkeypatch):
    """The POST-behavior tests exercise the legacy opt-in path."""
    monkeypatch.setenv(registration.SELF_REGISTRATION_ENV, "true")


class _Resp:
    def __init__(self, status, body):
        self.status_code = status
        self._body = body
        self.text = json.dumps(body)

    def json(self):
        return self._body


class _Session:
    """Minimal stand-in for requests.Session capturing the last call."""

    def __init__(self, status=201, body=None):
        self.status = status
        self.body = body if body is not None else {"id": "wh_123"}
        self.calls = []

    def post(self, url, json=None, headers=None, timeout=None):
        self.calls.append({"url": url, "json": json, "headers": headers})
        return _Resp(self.status, self.body)


def test_posts_to_org_webhooks_route():
    s = _Session()
    register_webhook("https://api.hb.ai", "org1", "hb_key", "https://fn/api/webhook", "secret", session=s)
    assert s.calls[0]["url"] == "https://api.hb.ai/organisations/org1/webhooks"


def test_sends_api_key_header():
    s = _Session()
    register_webhook("https://api.hb.ai", "org1", "hb_key", "https://fn/api/webhook", "secret", session=s)
    assert s.calls[0]["headers"]["x-api-key"] == "hb_key"


def test_body_has_callback_and_secret():
    s = _Session()
    register_webhook("https://api.hb.ai", "org1", "hb_key", "https://fn/api/webhook", "topsecret", session=s)
    body = s.calls[0]["json"]
    assert body["url"] == "https://fn/api/webhook"
    assert body["secret"] == "topsecret"
    assert "event_types" not in body  # None -> omitted (subscribe to all)


def test_non_2xx_raises():
    s = _Session(status=403, body={"error": "forbidden"})
    with pytest.raises(RegistrationError):
        register_webhook("https://api.hb.ai", "org1", "hb_key", "https://fn", "s", session=s)


def test_returns_created_webhook_id():
    s = _Session(status=201, body={"id": "wh_999", "url": "https://fn"})
    result = register_webhook("https://api.hb.ai", "org1", "hb_key", "https://fn", "s", session=s)
    assert result["id"] == "wh_999"


def test_connector_does_not_self_register_by_default(monkeypatch):
    # The Humanbound CLI is authoritative; with no opt-in the connector refuses
    # to self-register and makes no HTTP call, so the two paths never duplicate.
    monkeypatch.delenv(registration.SELF_REGISTRATION_ENV, raising=False)
    s = _Session()
    with pytest.raises(RegistrationError):
        register_webhook("https://api.hb.ai", "org1", "hb_key", "https://fn", "s", session=s)
    assert s.calls == []
