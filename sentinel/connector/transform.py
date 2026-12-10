"""
Event Transform — Cloud-agnostic payload flattening.

Converts a Humanbound webhook event envelope into a flat record suitable
for any SIEM ingestion target (Sentinel, CloudWatch, Chronicle, etc.).

The output schema is the canonical AISecurityEvents table structure.
Cloud-specific connectors may rename fields for their target, but the
transform logic lives here once. No cloud SDK imports belong in this module.

Contract notes (verified against the backend ``be`` repo):
- The webhook envelope keys are: event_type, organisation_id, project_id,
  timestamp (int epoch seconds), severity, title, description, category,
  threat_class, data. There is NO ``owasp_category``, no numeric ``score``,
  and no host/account/agent id in the payload.
- OWASP/ATLAS/NIST/EU-AI-Act are DERIVED from ``threat_class`` (see
  ``frameworks.derive_frameworks``), not carried in the event.
- ``posture.grade_changed`` carries the numeric score under ``data.posture``;
  ``campaign.completed`` carries ``data.posture_before`` / ``data.posture_after``.
- Full attacker/agent transcript is NOT present in v1 webhook payloads (the
  backend exposes it as ``log_ids`` pointers). ``EvidenceFull`` is therefore
  populated only when a future payload includes a transcript/evidence blob; the
  ``evidence_tier`` gate is wired now. ``EvidenceSummary`` (= description) and
  ``EvidenceUrl`` (deep link) are always available.
"""

import hashlib
import hmac
import json
from datetime import datetime, timezone

from frameworks import derive_frameworks

VALID_EVIDENCE_TIERS = ("summary", "critical-only", "full")


def verify_signature(body: bytes, secret: str, signature_header: str) -> bool:
    """
    Verify HMAC-SHA256 signature from Humanbound webhook dispatcher.

    The dispatcher sends: X-Humanbound-Signature: sha256={hex_digest}
    Computed over compact JSON (no whitespace) of the payload body.
    """
    if not signature_header or not signature_header.startswith("sha256="):
        return False
    expected = hmac.new(
        secret.encode("utf-8"),
        body,
        hashlib.sha256,
    ).hexdigest()
    received = signature_header[7:]  # strip "sha256="
    return hmac.compare_digest(expected, received)


def _num(value, default=0.0):
    """Coerce a possibly-None numeric to float, else the default."""
    return value if isinstance(value, (int, float)) else default


def blank_record() -> dict:
    """A canonical AISecurityEvents record with every column defaulted.

    Shared by the platform and hb-scan transforms so the two sources always
    emit the exact same column set (the DCR stream schema depends on it).
    """
    return {
        "TimeGenerated": datetime.now(timezone.utc).isoformat(),
        "EventType": "",
        "Source": "",
        "OrganisationId": "",
        "ProjectId": "",
        "Severity": "",
        "Title": "",
        "Description": "",
        "Category": "",
        "ThreatClass": "",
        "OwaspId": "",
        "OwaspCategory": "",
        "AtlasTechnique": "",
        "NistFunction": "",
        "EuAiActTier": "",
        "FindingId": "",
        "FindingStatus": "",
        "OldGrade": "",
        "NewGrade": "",
        "PostureScore": 0.0,
        "DriftMagnitude": 0.0,
        "CampaignPhase": "",
        "BeforeScore": 0.0,
        "AfterScore": 0.0,
        "OldPhase": "",
        "NewPhase": "",
        "OccurrenceCount": 0,
        "AgentResourceId": "",
        "Account": "",
        "Host": "",
        "EvidenceSummary": "",
        "EvidenceFull": "",
        "EvidenceUrl": "",
        "AssetName": "",
        "AssetKind": "",
        "Sanctioned": False,
        "EndpointCount": 0,
        "Discovered": 0,
        "Tested": 0,
        "RawPayload": {},
    }


def _evidence_full(transcript, severity: str, evidence_tier: str) -> str:
    """Apply the evidence tier gate. Returns a compact-JSON string or ""."""
    if not transcript:
        return ""
    if evidence_tier == "full":
        include = True
    elif evidence_tier == "critical-only":
        include = severity.lower() == "critical"
    else:  # "summary" (or anything unknown) -> never replicate the full transcript
        include = False
    if not include:
        return ""
    if isinstance(transcript, (dict, list)):
        return json.dumps(transcript, separators=(",", ":"), default=str)
    return str(transcript)


def transform_event(
    payload: dict,
    evidence_tier: str = "critical-only",
    agent_map: dict | None = None,
    app_base: str = "",
) -> dict:
    """
    Transform a Humanbound webhook event envelope into a flat SIEM record.

    Args:
        payload: the full webhook event envelope (see module docstring).
        evidence_tier: one of ``summary`` | ``critical-only`` | ``full`` —
            controls whether ``EvidenceFull`` is replicated.
        agent_map: optional customer-supplied ``project_id -> resourceId`` map
            for best-effort Azure-resource correlation. When a project is not
            in the map, ``AgentResourceId`` falls back to the ``project_id``.
        app_base: optional base URL for constructing an evidence deep link when
            the payload does not carry ``data.url``.

    Returns:
        Flat dict with canonical field names.
    """
    data = payload.get("data", {}) or {}
    agent_map = agent_map or {}

    # Convert unix timestamp (int epoch seconds) to ISO 8601.
    ts = payload.get("timestamp", 0)
    if isinstance(ts, (int, float)) and ts > 0:
        time_generated = datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
    else:
        time_generated = datetime.now(timezone.utc).isoformat()

    project_id = payload.get("project_id") or ""
    finding_id = data.get("finding_id", "") or ""
    severity = payload.get("severity", "") or ""
    description = payload.get("description", "") or ""

    frameworks = derive_frameworks(
        payload.get("threat_class", ""), payload.get("category", "")
    )

    # Entities. Platform events carry no host/account/agent id; project_id is
    # the stable identifier. AgentResourceId is best-effort via an optional
    # customer-supplied map, else the project id itself. hb-scan fills
    # Account/Host (see hbscan_transform).
    agent_resource_id = agent_map.get(project_id) or project_id

    # Evidence. Summary = description (always); URL = data.url or constructed
    # deep link; Full = transcript gated by tier (absent in v1 payloads).
    evidence_url = data.get("url", "") or ""
    if not evidence_url and finding_id and app_base:
        evidence_url = f"{app_base.rstrip('/')}/projects/{project_id}/findings/{finding_id}"
    transcript = data.get("transcript") or data.get("evidence")

    return {
        "TimeGenerated": time_generated,
        "EventType": payload.get("event_type", ""),
        "Source": "platform",
        "OrganisationId": payload.get("organisation_id", ""),
        "ProjectId": project_id,
        "Severity": severity,
        "Title": payload.get("title", ""),
        "Description": description,
        "Category": payload.get("category", ""),
        "ThreatClass": payload.get("threat_class", ""),
        # Derived framework tags
        "OwaspId": frameworks["OwaspId"],
        "OwaspCategory": frameworks["OwaspCategory"],
        "AtlasTechnique": frameworks["AtlasTechnique"],
        "NistFunction": frameworks["NistFunction"],
        "EuAiActTier": frameworks["EuAiActTier"],
        # Finding fields
        "FindingId": finding_id,
        "FindingStatus": data.get("status", ""),
        # Posture fields (numeric score is data.posture, not data.score)
        "OldGrade": data.get("old_grade", ""),
        "NewGrade": data.get("new_grade", ""),
        "PostureScore": _num(data.get("posture")),
        # Drift fields
        "DriftMagnitude": _num(data.get("overall_drift")),
        # Campaign fields (keys are posture_before / posture_after)
        "CampaignPhase": data.get("activity", "") or data.get("phase", ""),
        "BeforeScore": _num(data.get("posture_before")),
        "AfterScore": _num(data.get("posture_after")),
        # ASCAM fields
        "OldPhase": data.get("old_phase", ""),
        "NewPhase": data.get("new_phase", ""),
        # Metadata
        "OccurrenceCount": data.get("occurrence_count", 0) or 0,
        # Entities (best-effort; Account/Host only populated by hb-scan)
        "AgentResourceId": agent_resource_id,
        "Account": data.get("account", "") or "",
        "Host": data.get("host", "") or "",
        # Evidence
        "EvidenceSummary": description,
        "EvidenceFull": _evidence_full(transcript, severity, evidence_tier),
        "EvidenceUrl": evidence_url,
        # Shadow-AI / coverage fields (only populated by hbscan_transform)
        "AssetName": "",
        "AssetKind": "",
        "Sanctioned": False,
        "EndpointCount": 0,
        "Discovered": 0,
        "Tested": 0,
        # Full event-specific payload
        "RawPayload": data,
    }
