import copy
import json
import logging
from types import SimpleNamespace

import pytest

from lambdas.interceptor import (
    REJECTED,
    WITHHELD,
    guardrail_detector,
    guardrail_masker,
    make_handler,
)
from piitoken.identifiers import Identifiers
from piitoken.tokenizer import Tokenizer
from piitoken.vault import MemoryStore, Vault, local_mac

CLAIM = {
    "claimId": "CLM-1001",
    "claimantName": "Jane Doe",
    "claimantAddress": "12 Example Street, Springfield",
    "description": "Warehouse flooding. Claimant gave ID 12345678903 and phone 12025550143.",
    "deductible": 500,
}
PLAIN = ["Jane Doe", "12 Example Street", "12345678903", "12025550143"]
CONTEXT = SimpleNamespace(aws_request_id="req-1")


class FakeGuardrail:
    """Stands in for ApplyGuardrail: masks the phone number, records what it was given."""

    def __init__(self, fail=False):
        self.seen: list[str] = []
        self.fail = fail

    def __call__(self, text):
        self.seen.append(text)
        if self.fail:
            raise RuntimeError("ThrottlingException")
        return text.replace("12025550143", "{PHONE}")


@pytest.fixture
def guardrail():
    return FakeGuardrail()


@pytest.fixture
def vault():
    return Vault(local_mac(b"k" * 32), MemoryStore())


@pytest.fixture
def handler(vault, guardrail):
    return make_handler(Tokenizer(Identifiers.load(), vault, guardrail))


def call_body(rpc_id, name, arguments):
    return {
        "jsonrpc": "2.0",
        "id": rpc_id,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    }


def response_event(request_body, result):
    return {
        "interceptorInputVersion": "1.0",
        "mcp": {
            "rawGatewayRequest": {"body": json.dumps(request_body)},
            "gatewayRequest": {"path": "/mcp", "httpMethod": "POST", "body": request_body},
            "gatewayResponse": {
                "statusCode": 200,
                "body": {"jsonrpc": "2.0", "id": request_body["id"], "result": result},
            },
        },
    }


def request_event(request_body):
    return {
        "interceptorInputVersion": "1.0",
        "mcp": {
            "rawGatewayRequest": {"body": json.dumps(request_body)},
            "gatewayRequest": {"path": "/mcp", "httpMethod": "POST", "body": request_body},
        },
    }


def claim_response():
    body = call_body(1, "Claims___get_claim", {"claimId": "CLM-1001"})
    return response_event(body, {"content": [{"type": "text", "text": json.dumps(CLAIM)}]})


def returned_claim(output):
    response = output["mcp"]["transformedGatewayResponse"]
    assert response["statusCode"] == 200
    return json.loads(response["body"]["result"]["content"][0]["text"])


def test_response_tokenizes_claim(handler, guardrail):
    out = returned_claim(handler(claim_response(), CONTEXT))
    assert out["claimantName"].startswith("NAME_")
    assert out["claimantAddress"].startswith("ADDRESS_")
    assert out["deductible"] == 500
    assert out["claimId"] == "CLM-1001"
    assert "NATIONAL_ID_" in out["description"]
    assert "{PHONE}" in out["description"]
    assert not [v for v in PLAIN if v in json.dumps(out)]
    [seen] = guardrail.seen
    assert "12345678903" not in seen and "NATIONAL_ID_" in seen


def test_guardrail_failure_withholds_result(vault):
    handler = make_handler(Tokenizer(Identifiers.load(), vault, FakeGuardrail(fail=True)))
    body = handler(claim_response(), CONTEXT)["mcp"]["transformedGatewayResponse"]["body"]
    assert body["result"] == {"content": [{"type": "text", "text": WITHHELD}], "isError": True}
    assert body["id"] == 1


def test_request_restores_value(handler, vault):
    token = vault.tokenize("NATIONAL_ID", "12345678903")
    body = call_body(2, "Policies___find_by_national_id", {"nationalId": token})
    out = handler(request_event(body), CONTEXT)
    assert set(out["mcp"]) == {"transformedGatewayRequest"}
    args = out["mcp"]["transformedGatewayRequest"]["body"]["params"]["arguments"]
    assert args == {"nationalId": "12345678903"}


def test_tools_list_passes_unchanged(handler, guardrail):
    body = {"jsonrpc": "2.0", "id": 3, "method": "tools/list"}
    tools = {"tools": [{"name": "Claims___get_claim", "description": "Get claim 12345678903"}]}
    event = response_event(body, tools)
    out = handler(copy.deepcopy(event), CONTEXT)
    assert (
        out["mcp"]["transformedGatewayResponse"]["body"] == event["mcp"]["gatewayResponse"]["body"]
    )
    assert handler(request_event(body), CONTEXT)["mcp"]["transformedGatewayRequest"]["body"] == body
    assert guardrail.seen == []


def test_repeated_event_gives_same_result(handler, vault):
    first = handler(claim_response(), CONTEXT)
    stored = dict(vault.store.items)
    assert handler(claim_response(), CONTEXT) == first
    assert vault.store.items == stored


def test_logs_contain_no_plain_values(handler, vault, caplog):
    token = vault.tokenize("NATIONAL_ID", "12345678903")
    with caplog.at_level(logging.INFO):
        handler(claim_response(), CONTEXT)
        handler(request_event(call_body(2, "x", {"nationalId": token})), CONTEXT)
    assert len(caplog.records) == 2
    assert not [v for v in PLAIN if v in caplog.text]
    assert json.loads(caplog.records[0].getMessage()) == {
        "requestId": "req-1",
        "direction": "tool-response",
        "replacements": 3,
    }


class FakeBedrock:
    def __init__(self, response):
        self.response = response
        self.kwargs = None

    def apply_guardrail(self, **kwargs):
        self.kwargs = kwargs
        return self.response


TYPES = ["PHONE", "EMAIL", "NAME", "ADDRESS"]


def evaluated(text: str, detected: dict[str, str] | None = None, output: str | None = None):
    """An ApplyGuardrail response with outputScope FULL: the whole text covered, an entry for
    every configured type, and the detections among them."""
    detected = detected or {}
    entities = [
        {"type": t, "match": detected.get(t, ""), "detected": t in detected,
         "action": "ANONYMIZED" if t in detected else "NONE"}
        for t in TYPES
    ]  # fmt: skip
    return {
        "action": "GUARDRAIL_INTERVENED" if detected else "NONE",
        "outputs": [{"text": output}] if output else [],
        "assessments": [{"sensitiveInformationPolicy": {"piiEntities": entities}}],
        "guardrailCoverage": {"textCharacters": {"guarded": len(text), "total": len(text)}},
    }


def test_guardrail_masker_handles_none_and_intervened():
    none = FakeBedrock(evaluated("plain text"))
    assert guardrail_masker(none, "gid", "1", TYPES)("plain text") == "plain text"
    assert none.kwargs["content"] == [{"text": {"text": "plain text"}}]
    assert none.kwargs["outputScope"] == "FULL"
    text = "call 12025550143"
    masked = FakeBedrock(evaluated(text, {"PHONE": "12025550143"}, "call {PHONE}"))
    assert guardrail_masker(masked, "gid", "1", TYPES)(text) == "call {PHONE}"


def not_evaluated(text: str) -> list[dict]:
    """Responses of a guardrail that did not assess the text, or not all of it, or not for
    every configured type: each reads as "nothing found" without the check."""
    partial = evaluated(text)
    partial["guardrailCoverage"]["textCharacters"]["guarded"] = len(text) - 1
    fewer = evaluated(text)
    fewer["assessments"][0]["sensitiveInformationPolicy"]["piiEntities"].pop()
    return [{"action": "NONE", "outputs": []}, {"action": "NONE", "assessments": [{}]},
            partial, fewer]  # fmt: skip


@pytest.mark.parametrize("make", [guardrail_masker, guardrail_detector])
def test_a_guardrail_that_did_not_evaluate_the_text_stops(make):
    for response in not_evaluated("plain text"):
        with pytest.raises(ValueError, match="did not evaluate"):
            make(FakeBedrock(response), "gid", "1", TYPES)("plain text")


@pytest.mark.parametrize("make", [guardrail_masker, guardrail_detector])
def test_an_empty_text_is_not_sent_to_the_guardrail(make):
    bedrock = FakeBedrock(None)
    assert make(bedrock, "gid", "1", TYPES)("  ") in ("  ", [])
    assert bedrock.kwargs is None


class BrokenStore(MemoryStore):
    def get_many(self, tokens):
        raise ConnectionError("dynamodb unreachable")


def test_restore_failure_rejects_call_without_invoking_tool(caplog):
    vault = Vault(local_mac(b"k" * 32), BrokenStore())
    handler = make_handler(Tokenizer(Identifiers.load(), vault, FakeGuardrail()))
    token = vault.tokenize("NATIONAL_ID", "12345678903")
    body = call_body(4, "Policies___find_by_national_id", {"nationalId": token})
    with caplog.at_level(logging.INFO):
        out = handler(request_event(body), CONTEXT)
    assert set(out["mcp"]) == {"transformedGatewayResponse"}
    response = out["mcp"]["transformedGatewayResponse"]
    assert response["statusCode"] == 200
    assert response["body"]["id"] == 4
    assert response["body"]["result"] == {
        "content": [{"type": "text", "text": REJECTED}],
        "isError": True,
    }
    assert json.loads(caplog.records[0].getMessage())["error"] == "ConnectionError"


def test_request_with_null_gateway_response_is_a_request(handler):
    """The gateway sends "gatewayResponse": null in the request phase (seen on the deployed
    gateway, 2026-12-06)."""
    body = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
    event = request_event(body)
    event["mcp"]["gatewayResponse"] = None
    out = handler(event, CONTEXT)
    assert out["mcp"]["transformedGatewayRequest"]["body"] == body


def test_notification_response_without_body_passes_unchanged(handler, guardrail):
    """A JSON-RPC notification gets no answer, so the gateway's response has no body (KeyError
    'body' in the deployed gateway's log on every MCP connection, 2026-12-06)."""
    body = {"jsonrpc": "2.0", "method": "notifications/initialized"}
    event = request_event(body)
    event["mcp"]["gatewayResponse"] = {
        "statusCode": 202,
        "headers": {},
        "httpMethod": "POST",
        "path": "/mcp",
        "isStreamingResponse": False,
    }
    out = handler(event, CONTEXT)
    assert out["mcp"]["transformedGatewayResponse"] == {"statusCode": 202}
    assert guardrail.seen == []


def test_notification_response_logs_status_and_keys_only(handler, caplog):
    body = {"jsonrpc": "2.0", "method": "notifications/initialized"}
    event = request_event(body)
    event["mcp"]["gatewayResponse"] = {"statusCode": 202, "headers": {"x": "1"}}
    with caplog.at_level(logging.INFO):
        handler(event, CONTEXT)
    [record] = caplog.records
    logged = json.loads(record.getMessage())
    assert logged["direction"] == "notification-response"
    assert logged["status"] == 202
    assert logged["keys"] == ["headers", "statusCode"]


def test_free_text_keeps_guardrail_markers_and_masks_what_it_leaves(vault, guardrail):
    tokenizer = Tokenizer(Identifiers.load(), vault, guardrail)
    text = "Phone 12025550143, typo ID 12345678901, ID 12345678903."
    out, _ = tokenizer.tokenize({"description": text})
    assert out["description"].startswith("Phone {PHONE}, typo ID {NATIONAL_ID}, ID NATIONAL_ID_")
    [seen] = guardrail.seen
    assert "12345678903" not in seen


def test_free_text_holding_json_is_masked_inside(vault, guardrail):
    tokenizer = Tokenizer(Identifiers.load(), vault, guardrail)
    inner = {"note": "Call 12025550143", "claimantName": "Jane Doe"}
    out, _ = tokenizer.tokenize({"description": json.dumps(inner)})
    parsed = json.loads(out["description"])
    assert parsed["note"] == "Call {PHONE}"
    assert parsed["claimantName"].startswith("NAME_")


def test_object_under_a_free_text_field_is_masked_inside(vault, guardrail):
    tokenizer = Tokenizer(Identifiers.load(), vault, guardrail)
    nested = {"note": "Call 12025550143", "lines": ["Call 12025550143"], "claimantName": "Jane Doe"}
    out, _ = tokenizer.tokenize({"description": nested})
    assert out["description"]["note"] == "Call {PHONE}"
    assert out["description"]["lines"] == ["Call {PHONE}"]
    assert out["description"]["claimantName"].startswith("NAME_")


def test_text_outside_free_text_fields_is_not_sent_to_the_guardrail(vault, guardrail):
    tokenizer = Tokenizer(Identifiers.load(), vault, guardrail)
    out, _ = tokenizer.tokenize({"note": "Call 12025550143"})
    assert out["note"] == "Call {NATIONAL_ID}"
    assert guardrail.seen == []


def test_guardrail_detector_returns_the_type_and_text_of_every_detection():
    text = "Jane Doe, 12025550143"
    bedrock = FakeBedrock(evaluated(text, {"NAME": "Jane Doe", "PHONE": "12025550143"}))
    found = guardrail_detector(bedrock, "gid", "1", TYPES)(text)
    # Only the detected entries: the full scope lists every type, the others with no match.
    assert sorted(found) == [("NAME", "Jane Doe"), ("PHONE", "12025550143")]
    assert bedrock.kwargs["source"] == "INPUT"
    assert guardrail_detector(FakeBedrock(evaluated("plain")), "gid", "1", TYPES)("plain") == []


def test_guardrail_detector_stops_on_an_intervention_without_a_detection():
    response = evaluated("text")
    response["action"] = "GUARDRAIL_INTERVENED"
    with pytest.raises(ValueError):
        guardrail_detector(FakeBedrock(response), "gid", "1", TYPES)("text")
