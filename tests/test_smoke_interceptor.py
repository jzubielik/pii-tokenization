import json
from types import SimpleNamespace

from lambdas.interceptor import make_handler
from piitoken.identifiers import Identifiers
from piitoken.tokenizer import Tokenizer
from piitoken.vault import MemoryStore, Vault
from scripts.smoke_interceptor import CLAIM, NATIONAL_ID, call, check_response, mcp_event


def test_events_round_trip_through_the_local_handler():
    """The smoke events are the ones the local interceptor accepts."""
    mask = lambda text: text.replace("12025550143", "{PHONE}")  # noqa: E731
    handler = make_handler(Tokenizer(Identifiers.load(), Vault(b"k" * 32, MemoryStore()), mask))
    ctx = SimpleNamespace(aws_request_id="r")
    body = call(1, "Claims___get_claim", {"claimId": "CLM-1001"})
    result = {"content": [{"type": "text", "text": json.dumps(CLAIM)}]}
    _, token = check_response(handler(mcp_event(body, result), ctx)["mcp"])
    out = handler(mcp_event(call(2, "Policies___find_by_national_id", {"nationalId": token})), ctx)
    args = out["mcp"]["transformedGatewayRequest"]["body"]["params"]["arguments"]
    assert args == {"nationalId": NATIONAL_ID}
