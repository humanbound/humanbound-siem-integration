"""Task 2 — platform transform: source, entity, score, campaign/posture keys."""

from transform import transform_event


def _ev(**kw):
    base = {
        "event_type": "finding.created",
        "organisation_id": "org1",
        "project_id": "proj1",
        "timestamp": 1733700000,
        "severity": "high",
        "title": "t",
        "description": "d",
        "category": "",
        "threat_class": "",
        "data": {},
    }
    base.update(kw)
    return base


def test_source_defaults_to_platform():
    assert transform_event(_ev())["Source"] == "platform"


def test_posture_score_reads_posture_key():
    rec = transform_event(_ev(
        event_type="posture.grade_changed",
        data={"old_grade": "B", "new_grade": "D", "posture": 42.0},
    ))
    assert rec["PostureScore"] == 42.0


def test_campaign_before_after_keys():
    rec = transform_event(_ev(
        event_type="campaign.completed",
        data={"posture_before": 30, "posture_after": 48},
    ))
    assert rec["BeforeScore"] == 30
    assert rec["AfterScore"] == 48


def test_agent_resource_id_falls_back_to_project():
    assert transform_event(_ev())["AgentResourceId"] == "proj1"


def test_agent_resource_id_uses_customer_map():
    rec = transform_event(_ev(), agent_map={"proj1": "/subscriptions/x/rg/y/agent"})
    assert rec["AgentResourceId"] == "/subscriptions/x/rg/y/agent"


def test_account_host_empty_for_platform():
    rec = transform_event(_ev())
    assert rec["Account"] == ""
    assert rec["Host"] == ""


def test_unknown_event_type_no_crash():
    rec = transform_event(_ev(event_type="mystery.thing", data={}))
    assert rec["EventType"] == "mystery.thing"
