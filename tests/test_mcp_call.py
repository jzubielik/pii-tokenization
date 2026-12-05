from scripts.exchange import exchange_form
from scripts.mcp_call import DEFAULT_ARGS, parse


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
