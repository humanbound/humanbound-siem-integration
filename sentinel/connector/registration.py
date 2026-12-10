"""
Webhook auto-registration — the install handshake (design §14).

At install the customer pastes a Humanbound API key (stored in Key Vault). The
connector POSTs its own Function App URL + a generated HMAC secret to the
platform's webhook API so data flows with no manual console step.

Cloud-agnostic: only ``requests`` + stdlib, no ``azure.*``.

Backend route (verified in ``be/functions/webhooks.py``):
    POST {api_base}/organisations/{org_id}/webhooks
    body: {url, secret, event_types?, name}
    -> 201 {id, ...}

Auth: this client sends ``x-api-key: <key>``. NOTE — today ``be`` gates webhook
creation on a user JWT (owner/admin); the ``x-api-key`` path works once ``be``
opens this route to ``api_key_or_jwt(requires="write")``, mirroring the existing
``/replay`` and ``/security-events`` routes. Until then the install wizard must
register with the dashboard session, or the user registers the webhook manually.
"""

from __future__ import annotations

import os

import requests

DEFAULT_TIMEOUT = 15

# Webhook registration is owned by the Humanbound CLI (`hb siem install azure`),
# which is authoritative. The connector does not self-register by default, so the
# two paths cannot create duplicate webhooks. Set this env var to "true" only in
# a legacy standalone install where the CLI is not used.
SELF_REGISTRATION_ENV = "HB_CONNECTOR_SELF_REGISTER"


def self_registration_enabled() -> bool:
    """True only when the connector is explicitly opted back into self-registration."""
    return os.environ.get(SELF_REGISTRATION_ENV, "false").strip().lower() == "true"


class RegistrationError(RuntimeError):
    """Raised when the platform rejects webhook registration."""


def register_webhook(
    api_base: str,
    org_id: str,
    api_key: str,
    callback_url: str,
    hmac_secret: str,
    event_types: list[str] | None = None,
    name: str = "Microsoft Sentinel connector",
    timeout: int = DEFAULT_TIMEOUT,
    session: "requests.Session | None" = None,
) -> dict:
    """Register this connector's webhook with the Humanbound platform.

    Returns the created webhook (incl. ``id``). Raises ``RegistrationError`` on
    any non-2xx response or transport error. When ``event_types`` is ``None`` the
    field is omitted so the platform subscribes to all event types (its default).

    Disabled by default: the Humanbound CLI registers the webhook. This refuses
    unless ``HB_CONNECTOR_SELF_REGISTER=true`` so the CLI and the connector cannot
    both register and create duplicates.
    """
    if not self_registration_enabled():
        raise RegistrationError(
            "connector self-registration is disabled; the Humanbound CLI "
            "(hb siem install azure) registers the webhook. Set "
            f"{SELF_REGISTRATION_ENV}=true to re-enable a legacy standalone install."
        )
    url = f"{api_base.rstrip('/')}/organisations/{org_id}/webhooks"
    body: dict = {"url": callback_url, "secret": hmac_secret, "name": name}
    if event_types is not None:
        body["event_types"] = event_types
    headers = {"x-api-key": api_key, "Content-Type": "application/json"}
    http = session or requests
    try:
        resp = http.post(url, json=body, headers=headers, timeout=timeout)
    except requests.RequestException as e:  # pragma: no cover - transport
        raise RegistrationError(f"webhook registration transport error: {e}") from e
    if not (200 <= resp.status_code < 300):
        raise RegistrationError(
            f"webhook registration rejected: HTTP {resp.status_code} {resp.text[:300]}"
        )
    try:
        return resp.json()
    except ValueError as e:
        raise RegistrationError(f"webhook registration returned non-JSON: {e}") from e
