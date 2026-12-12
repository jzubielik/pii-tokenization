import json
from types import SimpleNamespace

import pytest

from scripts.verify_gateway_logs import (
    SETTLE,
    WAIT,
    entries_with_body,
    gateway_groups,
    plain_values,
    settled_entries,
)

PREFIX = "/aws/vendedlogs/bedrock-agentcore/gateway/APPLICATION_LOGS/"


def test_plain_values_are_found_in_any_field():
    entries = [{"body": {"log": "sent"}}, {"resource": "x", "body": {"note": "for Jane Doe"}}]
    assert plain_values(entries) == ["Jane Doe"]
    assert plain_values(entries[:1]) == []


def test_an_entry_with_a_body_is_counted_whatever_the_body_holds():
    entries = [
        {"body": {"requestBody": "NATIONAL_ID_0"}},
        {"body": {"responseBody": ""}},
        {"body": {"log": "sent"}},
        {},
    ]
    assert entries_with_body(entries) == 2


class Clock:
    def __init__(self):
        self.now = 0.0

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


def delivering(after: float, clock: Clock, events: list[dict]):
    """A logs client whose group is empty until the clock reaches after."""

    def paginate(**_):
        found = events if clock.now >= after else []
        return [{"events": [{"message": json.dumps(e)} for e in found]}]

    return SimpleNamespace(get_paginator=lambda _: SimpleNamespace(paginate=paginate))


def test_entries_are_read_again_after_delivery_has_settled():
    clock = Clock()
    logs = delivering(30, clock, [{"request_id": "1"}])
    assert settled_entries(logs, ["group"], 0, clock) == [{"request_id": "1"}]
    assert clock.now == 30 + SETTLE


def test_no_entry_within_the_wait_gives_none():
    clock = Clock()
    assert settled_entries(delivering(WAIT * 2, clock, [{}]), ["group"], 0, clock) == []
    assert clock.now <= WAIT + 15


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
