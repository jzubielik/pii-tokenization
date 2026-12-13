from types import SimpleNamespace

import pytest

from scripts.exchange import exchange_form
from scripts.mcp_call import DEFAULT_ARGS, call_arguments, gateway_url, parse, post


def outputs_session(outputs: dict):
    stacks = {"Stacks": [{"Outputs": [{"OutputKey": k, "OutputValue": v}
                                      for k, v in outputs.items()]}]}  # fmt: skip
    asked = []

    def describe_stacks(StackName):
        asked.append(StackName)
        return stacks

    client = SimpleNamespace(describe_stacks=describe_stacks)
    return SimpleNamespace(client=lambda name: client), asked


def test_questions_go_to_the_entry_gateway_and_tool_calls_to_the_tools_gateway():
    session, asked = outputs_session(
        {"EntryGatewayUrl": "https://entry.invalid", "ToolsGatewayUrl": "https://tools.invalid"}
    )
    assert gateway_url(session, "dev", "Entry") == "https://entry.invalid"
    assert gateway_url(session, "dev", "Tools") == "https://tools.invalid"
    assert asked == ["PiiToken-dev-Gateway"] * 2
    with pytest.raises(ValueError, match="Entry or Tools"):
        gateway_url(session, "dev", "Agent")


def test_exchange_asks_for_the_internal_audience():
    form = exchange_form("t", "https://pii-token-dev.invalid/internal")
    assert form["grant_type"] == "urn:ietf:params:oauth:grant-type:token-exchange"
    assert form["subject_token_type"] == "urn:ietf:params:oauth:token-type:access_token"
    assert form["audience"] == "https://pii-token-dev.invalid/internal"


def test_parse_reads_json_and_server_sent_events():
    assert parse('{"a": 1}') == {"a": 1}
    assert parse('event: message\ndata: {"a": 2}\n\n') == {"a": 2}
    assert parse("plain") == "plain"


def test_default_arguments_cover_both_tools():
    assert set(DEFAULT_ARGS) == {"Claims___get_claim", "Policies___find_by_national_id"}


def test_another_tool_is_called_with_the_given_arguments():
    assert call_arguments("Claims___close_claim", '{"claimId": "CLM-1"}') == {"claimId": "CLM-1"}
    assert call_arguments("Claims___get_claim", None) == {"claimId": "CLM-1001"}
    with pytest.raises(SystemExit, match="ARGS is required"):
        call_arguments("Claims___close_claim", None)


def test_a_tool_is_called_in_one_request_of_mcp_2026_07_28(monkeypatch):
    """No initialize: the version, method and tool name travel with the call (AgentCore guide,
    Call a tool in a gateway), and the header must match the version in _meta."""
    import scripts.mcp_call as m

    sent = []

    def fake_post(url, token, body, headers=None):
        sent.append((url, token, body, headers))
        return {"status": 200, "body": {"result": {}}, "session": None}

    monkeypatch.setattr(m, "post", fake_post)
    result = m.call_tool("https://tools.invalid/mcp", "t", "Claims___get_claim", {"claimId": "C"})
    [(url, token, body, headers)] = sent
    assert result["step"] == "tools/call"
    assert headers == {
        "MCP-Protocol-Version": "2026-07-28",
        "Mcp-Method": "tools/call",
        "Mcp-Name": "Claims___get_claim",
    }
    assert body["method"] == "tools/call"
    params = body["params"]
    assert (params["name"], params["arguments"]) == ("Claims___get_claim", {"claimId": "C"})
    meta = params["_meta"]
    assert meta["io.modelcontextprotocol/protocolVersion"] == "2026-07-28"
    assert set(meta) == {
        "io.modelcontextprotocol/protocolVersion",
        "io.modelcontextprotocol/clientInfo",
        "io.modelcontextprotocol/clientCapabilities",
    }


@pytest.mark.parametrize("url", ["http://example.invalid/mcp", "file:///etc/passwd", "ftp://x"])
def test_a_token_is_sent_over_https_only(url):
    with pytest.raises(ValueError):
        post(url, "token", {})


def test_the_response_of_a_refused_request_is_read_and_closed(monkeypatch):
    import io
    import urllib.error

    from scripts import mcp_call

    body = io.BytesIO(b'{"error": "question refused"}')

    def refuse(request, timeout):
        raise urllib.error.HTTPError(request.full_url, 400, "Bad Request", {}, body)

    monkeypatch.setattr(mcp_call.urllib.request, "urlopen", refuse)
    answer = post("https://gateway.example/Agent/invocations", "token", {"prompt": "x"})
    assert answer == {"status": 400, "body": {"error": "question refused"}, "session": None}
    assert body.closed
