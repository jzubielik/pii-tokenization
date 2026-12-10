import json
from types import SimpleNamespace

from piitoken.identifiers import Identifiers
from piitoken.tokenizer import Tokenizer
from piitoken.vault import MemoryStore, Vault, local_mac
from scripts.smoke_interceptor import (
    CLAIM,
    INVALID_PAIR,
    NATIONAL_ID,
    call,
    check_invalid_pair,
    check_response,
    function_for,
    mcp_event,
)
from tests.test_interceptor_agent import make_handler


def test_a_tool_result_goes_to_the_tokenizer_and_a_tool_call_to_the_restorer():
    body = call(1, "Claims___get_claim", {"claimId": "CLM-1001"})
    result = {"content": [{"type": "text", "text": "{}"}]}
    assert function_for("pr-7", mcp_event(body, result)) == "pii-token-pr-7-tokenizer"
    assert function_for("pr-7", mcp_event(body)) == "pii-token-pr-7-restorer"


def test_events_round_trip_through_the_local_handler():
    """The smoke events are the ones the local interceptor accepts."""
    mask = lambda text: text.replace("12025550143", "{PHONE}")  # noqa: E731
    vault = Vault(local_mac(b"k" * 32), MemoryStore())
    handler = make_handler(Tokenizer(Identifiers.load(), vault, mask))
    ctx = SimpleNamespace(aws_request_id="r")
    body = call(1, "Claims___get_claim", {"claimId": "CLM-1001"})
    result = {"content": [{"type": "text", "text": json.dumps(CLAIM)}]}
    _, token = check_response(handler(mcp_event(body, result), ctx)["mcp"])
    out = handler(mcp_event(call(2, "Policies___find_by_national_id", {"nationalId": token})), ctx)
    args = out["mcp"]["transformedGatewayRequest"]["body"]["params"]["arguments"]
    assert args == {"nationalId": NATIONAL_ID}


def test_invalid_pair_both_masked_by_the_local_handler():
    """Guardrail stand-in that masks nothing: the interceptor alone must mask both IDs."""
    vault = Vault(local_mac(b"k" * 32), MemoryStore())
    handler = make_handler(Tokenizer(Identifiers.load(), vault, lambda text: text))
    body = call(3, "Claims___get_claim", {"claimId": "CLM-1002"})
    text = json.dumps({"description": f"IDs {INVALID_PAIR} on file."})
    result = {"content": [{"type": "text", "text": text}]}
    mcp = handler(mcp_event(body, result), SimpleNamespace(aws_request_id="r"))["mcp"]
    assert check_invalid_pair(mcp) == []


def test_invalid_pair_check_reports_a_leftover():
    text = "IDs {INVALID_NATIONAL_ID},12345678902 on file."
    mcp = {"transformedGatewayResponse": {"body": {"result": {"content": [{"text": text}]}}}}
    assert check_invalid_pair(mcp) == [
        "1 {INVALID_NATIONAL_ID} markers, expected 2",
        "a run of 11 digits is left",
    ]
