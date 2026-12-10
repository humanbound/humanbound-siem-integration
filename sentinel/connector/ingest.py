"""
Ingestion glue — cloud-agnostic request handling for both webhook sources.

``function_app.py`` is a thin Azure wrapper around these two handlers: it reads
env/Key-Vault settings, builds the Logs Ingestion client, and passes an
``upload`` callable. Keeping the logic here means it is unit-testable without a
running Functions host and without any ``azure.*`` import.

An ``upload`` callable takes a list of canonical records and ships them to the
target; it raises on failure.
"""

from __future__ import annotations

import gzip
import json
from typing import Callable

from hbscan_transform import transform_hbscan, verify_hbscan_signature
from transform import transform_event, verify_signature

Upload = Callable[[list], None]


def handle_platform(
    body: bytes,
    signature: str,
    secret: str,
    event_type_header: str,
    evidence_tier: str,
    app_base: str,
    agent_map: dict | None,
    upload: Upload,
) -> tuple[int, str]:
    """Verify + transform + upload a single platform webhook event."""
    if not secret:
        return 500, "Server configuration error"
    if not verify_signature(body, secret, signature):
        return 401, "Invalid signature"
    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, ValueError):
        return 400, "Invalid JSON"
    record = transform_event(payload, evidence_tier=evidence_tier, agent_map=agent_map, app_base=app_base)
    try:
        upload([record])
    except Exception as e:  # noqa: BLE001 - surfaced as 502, never logged with secrets
        return 502, f"Ingestion failed: {e}"
    return 200, "OK"


def handle_hbscan(
    body_raw: bytes,
    content_encoding: str,
    signature: str,
    secret: str,
    enabled: bool,
    evidence_tier: str,
    upload: Upload,
) -> tuple[int, str]:
    """Decompress + verify + transform + upload an hb-scan report.

    The signature is computed over the UNCOMPRESSED JSON body, so decompress
    first, then verify against the decompressed bytes.
    """
    if not enabled:
        return 404, "hb-scan source is not enabled"
    if not secret:
        return 500, "Server configuration error"
    if (content_encoding or "").lower() == "gzip":
        try:
            body = gzip.decompress(body_raw)
        except (OSError, EOFError, gzip.BadGzipFile):
            return 400, "Invalid gzip body"
    else:
        body = body_raw
    if not verify_hbscan_signature(body, secret, signature):
        return 401, "Invalid signature"
    try:
        envelope = json.loads(body)
    except (json.JSONDecodeError, ValueError):
        return 400, "Invalid JSON"
    run = envelope.get("run", {}) or {}
    report = envelope.get("report", {}) or {}
    records = transform_hbscan(run, report, evidence_tier=evidence_tier)
    try:
        upload(records)
    except Exception as e:  # noqa: BLE001
        return 502, f"Ingestion failed: {e}"
    return 200, f"OK ({len(records)} records)"
