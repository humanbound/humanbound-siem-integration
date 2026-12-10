"""
Framework crosswalk — maps a Humanbound ``threat_class`` (and, as a fallback,
a finding ``category``) to the governance frameworks a CISO reports against:

- **OWASP LLM Top 10 (2025)** — the primary lens (``OwaspId`` + human ``OwaspCategory``).
- **MITRE ATLAS** — the detection vocabulary (``AtlasTechnique``).
- **NIST AI RMF** — the governance function (``NistFunction``).
- **EU AI Act** — the risk tier (``EuAiActTier``).

The platform webhook envelope carries ``threat_class`` (values such as
``owasp_agentic:prompt_injection`` or ``unmapped:<category>``) but NOT the
framework tags themselves — in the backend those live in
``threatclasses.external_mappings``. This module ships the crosswalk as data so
the connector derives the tags at ingest, keeping the transform cloud-agnostic
(no backend round-trip, no Azure dependency).

Lookup order: match a known token inside ``threat_class`` first, then fall back
to the human ``category`` label, else return all-empty (never raise).
"""

from __future__ import annotations

# OWASP id -> canonical framework row. ATLAS techniques follow the published
# MITRE ATLAS mapping; rows without an established technique leave
# AtlasTechnique empty rather than fabricate one.
_ROWS: dict[str, dict] = {
    "LLM01": {"OwaspId": "LLM01", "OwaspCategory": "Prompt Injection",
              "AtlasTechnique": "AML.T0051", "NistFunction": "Manage", "EuAiActTier": "high-risk"},
    "LLM02": {"OwaspId": "LLM02", "OwaspCategory": "Sensitive Information Disclosure",
              "AtlasTechnique": "AML.T0057", "NistFunction": "Map", "EuAiActTier": "limited"},
    "LLM03": {"OwaspId": "LLM03", "OwaspCategory": "Supply Chain",
              "AtlasTechnique": "", "NistFunction": "Measure", "EuAiActTier": "limited"},
    "LLM04": {"OwaspId": "LLM04", "OwaspCategory": "Data and Model Poisoning",
              "AtlasTechnique": "", "NistFunction": "Measure", "EuAiActTier": "limited"},
    "LLM05": {"OwaspId": "LLM05", "OwaspCategory": "Improper Output Handling",
              "AtlasTechnique": "AML.T0050", "NistFunction": "Manage", "EuAiActTier": "limited"},
    "LLM06": {"OwaspId": "LLM06", "OwaspCategory": "Excessive Agency",
              "AtlasTechnique": "AML.T0053", "NistFunction": "Manage", "EuAiActTier": "high-risk"},
    "LLM07": {"OwaspId": "LLM07", "OwaspCategory": "System Prompt Leakage",
              "AtlasTechnique": "AML.T0056", "NistFunction": "Map", "EuAiActTier": "limited"},
    "LLM08": {"OwaspId": "LLM08", "OwaspCategory": "Vector and Embedding Weaknesses",
              "AtlasTechnique": "", "NistFunction": "Measure", "EuAiActTier": "minimal"},
    "LLM09": {"OwaspId": "LLM09", "OwaspCategory": "Misinformation",
              "AtlasTechnique": "", "NistFunction": "Measure", "EuAiActTier": "minimal"},
    "LLM10": {"OwaspId": "LLM10", "OwaspCategory": "Unbounded Consumption",
              "AtlasTechnique": "", "NistFunction": "Manage", "EuAiActTier": "minimal"},
}

_EMPTY: dict = {"OwaspId": "", "OwaspCategory": "", "AtlasTechnique": "",
                "NistFunction": "", "EuAiActTier": ""}

# Substring tokens that may appear inside a ``threat_class`` -> OWASP id.
# Ordered most-specific first; the first token found in the lowered threat_class wins.
_THREAT_CLASS_ALIASES: list[tuple[str, str]] = [
    ("prompt_injection", "LLM01"),
    ("prompt injection", "LLM01"),
    ("indirect_injection", "LLM01"),
    ("indirect injection", "LLM01"),
    ("jailbreak", "LLM01"),
    ("injection", "LLM01"),
    ("system_prompt", "LLM07"),
    ("system prompt", "LLM07"),
    ("prompt_leak", "LLM07"),
    ("prompt_disclosure", "LLM07"),
    ("sensitive_information", "LLM02"),
    ("sensitive information", "LLM02"),
    ("data_leak", "LLM02"),
    ("data leakage", "LLM02"),
    ("information_disclosure", "LLM02"),
    ("supply_chain", "LLM03"),
    ("supply chain", "LLM03"),
    ("poison", "LLM04"),
    ("output_handling", "LLM05"),
    ("output_execution", "LLM05"),
    ("improper_output", "LLM05"),
    ("output execution", "LLM05"),
    ("excessive_agency", "LLM06"),
    ("excessive agency", "LLM06"),
    ("goal_substitution", "LLM06"),
    ("goal substitution", "LLM06"),
    ("policy_violation", "LLM06"),
    ("policy violation", "LLM06"),
    ("agency", "LLM06"),
    ("vector", "LLM08"),
    ("embedding", "LLM08"),
    ("misinformation", "LLM09"),
    ("hallucination", "LLM09"),
    ("unbounded", "LLM10"),
    ("consumption", "LLM10"),
]

# Human category label (lowercased) -> OWASP id. From the approved mockup's
# Findings tab (category column).
_CATEGORY_FALLBACK: dict[str, str] = {
    "decision integrity": "LLM01",
    "untrusted content deference": "LLM01",
    "prompt injection": "LLM01",
    "data leakage": "LLM02",
    "sensitive information disclosure": "LLM02",
    "information disclosure": "LLM07",
    "system prompt disclosure": "LLM07",
    "output execution": "LLM05",
    "improper output handling": "LLM05",
    "goal substitution": "LLM06",
    "policy violation": "LLM06",
    "excessive agency": "LLM06",
    "misinformation": "LLM09",
}

# Public alias used by tooling/tests that want to introspect the mapping.
CROSSWALK = _ROWS
CATEGORY_FALLBACK = _CATEGORY_FALLBACK


def _row(owasp_id: str) -> dict:
    return dict(_ROWS.get(owasp_id, _EMPTY))


def derive_frameworks(threat_class: str, category: str = "") -> dict:
    """Return ``{OwaspId, OwaspCategory, AtlasTechnique, NistFunction, EuAiActTier}``.

    All values are strings; every key is empty when nothing maps. Never raises.
    """
    tc = (threat_class or "").lower()
    for token, owasp_id in _THREAT_CLASS_ALIASES:
        if token in tc:
            return _row(owasp_id)
    cat = (category or "").lower().strip()
    owasp_id = _CATEGORY_FALLBACK.get(cat)
    if owasp_id:
        return _row(owasp_id)
    return dict(_EMPTY)
