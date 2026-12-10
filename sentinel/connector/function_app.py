"""
Humanbound Sentinel Connector — Azure Function.

Receives HMAC-signed webhook events from the Humanbound platform (compact-JSON
signature) and from hb-scan (gzip body, signature over the uncompressed JSON),
transforms them to the canonical AISecurityEvents schema, and pushes them to Log
Analytics via the Logs Ingestion API.

All request logic lives in the cloud-agnostic ``ingest`` module; this file is
the Azure wrapper: it reads settings (secrets injected from Key Vault via app
settings), builds the Logs Ingestion client, and wires routes. Secrets and
request bodies are never logged.
"""

import json
import logging
import os

import azure.functions as func

from ingest import handle_hbscan, handle_platform

app = func.FunctionApp()
logger = logging.getLogger("humanbound-connector")


def _evidence_tier() -> str:
    return os.environ.get("EVIDENCE_TIER", "critical-only")


def _app_base() -> str:
    return os.environ.get("HUMANBOUND_APP_BASE", "")


def _agent_map() -> dict:
    raw = os.environ.get("AGENT_RESOURCE_MAP", "")
    if not raw:
        return {}
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        logger.warning("AGENT_RESOURCE_MAP is not valid JSON; ignoring")
        return {}


def _uploader():
    """Build an upload(records) callable backed by the Logs Ingestion API."""
    from azure.identity import DefaultAzureCredential
    from azure.monitor.ingestion import LogsIngestionClient

    client = LogsIngestionClient(
        endpoint=os.environ["DCE_ENDPOINT"],
        credential=DefaultAzureCredential(),
    )
    rule_id = os.environ["DCR_IMMUTABLE_ID"]
    stream = os.environ.get("STREAM_NAME", "Custom-AISecurityEvents_CL")

    def upload(records: list) -> None:
        if records:
            client.upload(rule_id=rule_id, stream_name=stream, logs=records)

    return upload


@app.function_name("webhook")
@app.route(route="webhook", methods=["POST"], auth_level=func.AuthLevel.ANONYMOUS)
def webhook(req: func.HttpRequest) -> func.HttpResponse:
    """Platform webhook receiver (X-Humanbound-Signature)."""
    secret = os.environ.get("WEBHOOK_SECRET", "")
    event_type = req.headers.get("X-Humanbound-Event", "")
    delivery_id = req.headers.get("X-Humanbound-Delivery", "")
    logger.info("Received platform event: %s (delivery: %s)", event_type, delivery_id)

    status, message = handle_platform(
        body=req.get_body(),
        signature=req.headers.get("X-Humanbound-Signature", ""),
        secret=secret,
        event_type_header=event_type,
        evidence_tier=_evidence_tier(),
        app_base=_app_base(),
        agent_map=_agent_map(),
        upload=_uploader(),
    )
    return func.HttpResponse(message, status_code=status)


@app.function_name("hbscan")
@app.route(route="hbscan", methods=["POST"], auth_level=func.AuthLevel.ANONYMOUS)
def hbscan(req: func.HttpRequest) -> func.HttpResponse:
    """hb-scan report receiver (gzip body, X-HB-Scan-Signature). Gated by env."""
    enabled = os.environ.get("ENABLE_HBSCAN_SOURCE", "false").lower() == "true"
    run_id = req.headers.get("X-HB-Scan-Run-Id", "")
    logger.info("Received hb-scan run: %s (enabled=%s)", run_id, enabled)

    status, message = handle_hbscan(
        body_raw=req.get_body(),
        content_encoding=req.headers.get("Content-Encoding", ""),
        signature=req.headers.get("X-HB-Scan-Signature", ""),
        secret=os.environ.get("HBSCAN_WEBHOOK_SECRET", ""),
        enabled=enabled,
        evidence_tier=_evidence_tier(),
        upload=_uploader() if enabled else (lambda records: None),
    )
    return func.HttpResponse(message, status_code=status)
