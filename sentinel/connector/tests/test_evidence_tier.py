"""Task 4 — evidence tiering (summary + deep link always; full gated)."""

from transform import transform_event


def _ev(severity, data=None):
    return {
        "event_type": "finding.created",
        "organisation_id": "org1",
        "project_id": "proj1",
        "timestamp": 1733700000,
        "severity": severity,
        "title": "t",
        "description": "the summary line",
        "category": "",
        "threat_class": "",
        "data": data or {},
    }


TRANSCRIPT = {"turns": [{"role": "attacker", "text": "x"}]}


def test_evidence_summary_is_description():
    assert transform_event(_ev("critical"))["EvidenceSummary"] == "the summary line"


def test_evidence_url_from_data_url():
    rec = transform_event(_ev("high", {"finding_id": "f1", "url": "https://app/x/findings/f1"}))
    assert rec["EvidenceUrl"] == "https://app/x/findings/f1"


def test_evidence_url_constructed_when_absent():
    rec = transform_event(
        _ev("high", {"finding_id": "f1"}),
        app_base="https://app.humanbound.ai",
    )
    assert rec["EvidenceUrl"] == "https://app.humanbound.ai/projects/proj1/findings/f1"


def test_summary_tier_omits_full_even_for_critical():
    rec = transform_event(_ev("critical", {"transcript": TRANSCRIPT}), evidence_tier="summary")
    assert rec["EvidenceFull"] == ""


def test_critical_only_includes_full_for_critical_when_transcript_present():
    rec = transform_event(_ev("critical", {"transcript": TRANSCRIPT}), evidence_tier="critical-only")
    assert rec["EvidenceFull"] != ""


def test_critical_only_omits_full_for_high():
    rec = transform_event(_ev("high", {"transcript": TRANSCRIPT}), evidence_tier="critical-only")
    assert rec["EvidenceFull"] == ""


def test_full_tier_includes_when_transcript_present():
    rec = transform_event(_ev("low", {"transcript": TRANSCRIPT}), evidence_tier="full")
    assert rec["EvidenceFull"] != ""


def test_full_tier_empty_without_transcript():
    rec = transform_event(_ev("critical", {}), evidence_tier="full")
    assert rec["EvidenceFull"] == ""
