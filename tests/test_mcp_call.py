import pytest

from scripts.exchange import exchange_form
from scripts.mcp_call import DEFAULT_ARGS, call_arguments, parse, post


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


@pytest.mark.parametrize("url", ["http://example.invalid/mcp", "file:///etc/passwd", "ftp://x"])
def test_a_token_is_sent_over_https_only(url):
    with pytest.raises(ValueError):
        post(url, "token", {})
