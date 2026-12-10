"""
hb-scan source transform — the second webhook source (design §13#4).

hb-scan is a separate per-endpoint product with its own webhook exporter. It
POSTs a gzip-compressed JSON body ``{"run": {...}, "report": {...}}`` with:
    Content-Encoding: gzip
    X-HB-Scan-Run-Id: <run_id>
    X-HB-Scan-Signature: sha256=<HMAC-SHA256 over the UNCOMPRESSED JSON body>

``report`` is ``hb-scan-report/v1`` (see hb-scan ``engine/report.py``):
    {schema, run, bom (CycloneDX 1.6), findings (OCSF 1.9.0),
     checks, posture {endpoint, hygiene, compliance}, diff, sources.browser}

This module maps a report into canonical ``AISecurityEvents`` records:
- one ``shadowai.found`` record per discovered AI component (from the AI-BoM
  and the browser source), carrying AssetName/AssetKind/Sanctioned/EndpointCount
  and Host/Account from the run; plus
- one ``coverage.updated`` summary record from the posture + component counts.

Component mapping assumption (documented): components follow CycloneDX shape —
``{"name", "type", "properties": [{"name","value"}, ...]}``. Sanctioned / endpoint
count are read from properties (``hb:sanctioned`` / ``hb:endpoints`` or bare
``sanctioned`` / ``endpoints``); absent ⇒ treated as unsanctioned (shadow) with
one endpoint. Cloud-agnostic: stdlib only, no ``azure.*``.
"""

from __future__ import annotations

import hashlib
import hmac
from datetime import datetime, timezone

from transform import blank_record


def verify_hbscan_signature(body: bytes, secret: str, signature_header: str) -> bool:
    """Verify ``X-HB-Scan-Signature: sha256=<hex>`` over the UNCOMPRESSED body."""
    if not signature_header or not signature_header.startswith("sha256="):
        return False
    expected = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_header[7:])


def _props(component: dict) -> dict:
    """Flatten a CycloneDX component's ``properties`` list into a dict."""
    out = {}
    for p in component.get("properties", []) or []:
        if isinstance(p, dict) and "name" in p:
            out[str(p["name"]).lower()] = p.get("value")
    return out


def _truthy(value) -> bool:
    return str(value).strip().lower() in ("true", "1", "yes", "sanctioned", "approved")


def _iso(run: dict) -> str:
    ts = run.get("finished_at") or run.get("started_at") or run.get("produced_at")
    if isinstance(ts, (int, float)) and ts > 0:
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
    if isinstance(ts, str) and ts:
        return ts
    return datetime.now(timezone.utc).isoformat()


def _components(report: dict) -> list[dict]:
    """Collect AI components from the AI-BoM and the browser source, deduped by name."""
    seen: dict[str, dict] = {}
    bom = report.get("bom") or {}
    for c in (bom.get("components") or []):
        if isinstance(c, dict) and c.get("name"):
            seen.setdefault(c["name"], c)
    browser = (report.get("sources") or {}).get("browser") or {}
    for c in (browser.get("components") or []):
        if isinstance(c, dict) and c.get("name"):
            seen.setdefault(c["name"], c)
    return list(seen.values())


def transform_hbscan(run: dict, report: dict, evidence_tier: str = "critical-only") -> list[dict]:
    """Map an hb-scan report into canonical records. Returns a list (possibly
    just the coverage record when no components were found). Never raises on a
    well-formed but empty report."""
    org = run.get("org") or run.get("organisation_id") or ""
    host = run.get("device_id") or run.get("hostname") or run.get("device") or ""
    account = run.get("user") or run.get("account") or run.get("signed_in_as") or ""
    ts = _iso(run)
    records: list[dict] = []

    components = _components(report)
    for c in components:
        props = _props(c)
        sanctioned = _truthy(props.get("hb:sanctioned", props.get("sanctioned", "false")))
        try:
            endpoints = int(props.get("hb:endpoints", props.get("endpoints", 1)))
        except (TypeError, ValueError):
            endpoints = 1
        name = c.get("name", "")
        kind = c.get("type", "") or "application"
        rec = blank_record()
        rec.update({
            "TimeGenerated": ts,
            "EventType": "shadowai.found",
            "Source": "hbscan",
            "OrganisationId": org,
            "Severity": "info" if sanctioned else "medium",
            "Title": f"{'Sanctioned' if sanctioned else 'Unsanctioned'} AI service: {name}",
            "Description": f"hb-scan discovered AI component '{name}' ({kind}) on {endpoints} endpoint(s).",
            "Category": "Shadow AI",
            "AssetName": name,
            "AssetKind": kind,
            "Sanctioned": sanctioned,
            "EndpointCount": endpoints,
            "Host": host,
            "Account": account,
            "RawPayload": c,
        })
        records.append(rec)

    posture = report.get("posture") or {}
    discovered = len(components)
    tested = int(posture.get("tested", 0) or 0)
    cov = blank_record()
    cov.update({
        "TimeGenerated": ts,
        "EventType": "coverage.updated",
        "Source": "hbscan",
        "OrganisationId": org,
        "Severity": "info",
        "Title": "AI estate coverage updated",
        "Description": f"hb-scan run {run.get('run_id','')}: {discovered} AI component(s) discovered.",
        "Category": "Coverage",
        "Host": host,
        "Account": account,
        "PostureScore": float(posture.get("endpoint", 0) or 0),
        "Discovered": discovered,
        "Tested": tested,
        "RawPayload": posture,
    })
    records.append(cov)
    return records
