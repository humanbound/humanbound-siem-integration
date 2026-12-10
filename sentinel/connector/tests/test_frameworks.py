"""Task 3 — threat_class -> framework crosswalk."""

from frameworks import derive_frameworks


def test_owasp_agentic_threat_class_maps():
    r = derive_frameworks("owasp_agentic:prompt_injection", "")
    assert r["OwaspId"] == "LLM01"
    assert r["AtlasTechnique"] == "AML.T0051"


def test_category_fallback_when_threat_class_unmapped():
    r = derive_frameworks("unmapped:foo", "Decision Integrity")
    assert r["OwaspId"] == "LLM01"


def test_unmapped_returns_empty():
    r = derive_frameworks("unmapped:nonsense", "nonsense")
    assert r == {
        "OwaspId": "",
        "OwaspCategory": "",
        "AtlasTechnique": "",
        "NistFunction": "",
        "EuAiActTier": "",
    }


def test_eu_ai_act_tier_high_risk():
    assert derive_frameworks("owasp_agentic:prompt_injection", "")["EuAiActTier"] == "high-risk"
