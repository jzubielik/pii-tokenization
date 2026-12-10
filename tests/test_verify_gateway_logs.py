from types import SimpleNamespace

import pytest

from scripts.verify_gateway_logs import exit_code, gateway_groups

PREFIX = "/aws/vendedlogs/bedrock-agentcore/gateway/APPLICATION_LOGS/"


def test_a_plain_value_or_a_logged_body_fails_the_check():
    assert exit_code([], 0) == 0
    assert exit_code(["Jane Doe"], 0) == 1
    assert exit_code([], 2) == 1


def logs_client(names: list[str]):
    def describe_log_groups(logGroupNamePrefix):
        found = [n for n in names if n.startswith(logGroupNamePrefix)]
        return {"logGroups": [{"logGroupName": n} for n in found]}

    return SimpleNamespace(describe_log_groups=describe_log_groups)


def test_the_log_group_of_each_gateway_by_its_name():
    names = [
        f"{PREFIX}pii-token-qa-gateway-entry-ab12",
        f"{PREFIX}pii-token-qa-gateway-tools-cd34",
        # Another environment whose name extends this one.
        f"{PREFIX}pii-token-qa-2-gateway-entry-ef56",
    ]
    assert gateway_groups(logs_client(names), "qa") == {
        "Entry": f"{PREFIX}pii-token-qa-gateway-entry-ab12",
        "Tools": f"{PREFIX}pii-token-qa-gateway-tools-cd34",
    }


def test_a_missing_gateway_log_group_stops_the_check():
    names = [f"{PREFIX}pii-token-qa-gateway-entry-ab12"]
    with pytest.raises(SystemExit, match="gateway-tools"):
        gateway_groups(logs_client(names), "qa")
