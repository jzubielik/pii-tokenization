import json

import pytest

from agent.scripted_model import ScriptedModel
from scripts.flow import run

SPECS = [{"name": "Claims___get_claim"}, {"name": "Policies___find_by_national_id"}]
TOKEN = "NATIONAL_ID_0a1b2c3d-4e5f6a7b"


def user(text):
    return {"role": "user", "content": [{"text": text}]}


def result(payload, status="success"):
    text = payload if isinstance(payload, str) else json.dumps(payload)
    block = {"toolResult": {"toolUseId": "x", "status": status, "content": [{"text": text}]}}
    return {"role": "user", "content": [block]}


def tool_use(events):
    start = events[1]["contentBlockStart"]["start"]["toolUse"]
    args = json.loads(events[2]["contentBlockDelta"]["delta"]["toolUse"]["input"])
    assert events[-1] == {"messageStop": {"stopReason": "tool_use"}}
    return start["name"], args


def text(events):
    assert events[-1] == {"messageStop": {"stopReason": "end_turn"}}
    return events[1]["contentBlockDelta"]["delta"]["text"]


def test_flow_keeps_plain_values_away_from_agent_and_model():
    hops, answer = run()
    assert len(hops.rows) == 18
    assert hops.plain_receivers() == {"user", "app-gateway", "Gateway", "tools"}
    assert answer == "Jane Doe holds POL-77. Claim CLM-1001 is theirs."


def test_script_order():
    model = ScriptedModel()
    question = user(f"Does {TOKEN} hold a policy, and is claim CLM-1001 theirs?")
    assert tool_use(model.next_events([question], SPECS)) == (
        "Claims___get_claim",
        {"claimId": "CLM-1001"},
    )
    claim = result({"claimId": "CLM-1001", "claimantName": "PERSON_a"})
    assert tool_use(model.next_events([question, claim], SPECS)) == (
        "Policies___find_by_national_id",
        {"nationalId": TOKEN},
    )
    policies = result({"policies": [{"policyId": "POL-77", "holderName": "PERSON_b"}]})
    answer = text(model.next_events([question, claim, policies], SPECS))
    assert answer == "PERSON_b holds POL-77. Claim CLM-1001 is not theirs."


def test_question_without_claim_or_id():
    model = ScriptedModel()
    assert "no claim" in text(model.next_events([user("Hello")], SPECS))
    claim = result({"claimId": "CLM-1001", "claimantName": "PERSON_a"})
    assert "no national ID" in text(model.next_events([user("CLM-1001"), claim], SPECS))


def test_tool_errors_are_reported():
    model = ScriptedModel()
    question = user(f"{TOKEN} CLM-9999")
    missing = result({"error": "claim not found", "claimId": "CLM-9999"})
    policies = result({"policies": []})
    assert "Claim lookup failed" in text(model.next_events([question, missing, policies], SPECS))
    rejected = result("Tool call rejected", status="error")
    claim = result({"claimId": "CLM-1001", "claimantName": "PERSON_a"})
    assert "Policy lookup failed" in text(model.next_events([question, claim, rejected], SPECS))


def test_missing_tool_is_a_configuration_error():
    with pytest.raises(LookupError):
        ScriptedModel().next_events([user("CLM-1001")], [{"name": "Other___tool"}])
