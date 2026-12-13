"""Whether the gateways' application logs hold plain values: what acceptance/test_logs.py reads
after a scripted question.

The question goes as adjuster through the Agent target of the entry gateway (the agent then
calls both tools through the tools gateway); the log groups of both gateways are read by
pii-token-<env>-auditor with unmask, so masking cannot hide a value. Expected, since the
delivery leaves out body: entries for the run, none with requestBody or responseBody, no plain
value of the example (national ID, name, address) anywhere in them.
"""

from __future__ import annotations

import json
import time
from typing import Any

import boto3

from infra.naming import PREFIX, Names

WAIT = 300
SETTLE = 90
PLAIN = ("12345678903", "Jane Doe", "12 Example Street")


def role_session(
    session: Any, account: str, env: str, name: str, session_name: str = "acceptance-tests"
) -> Any:
    """A session of pii-token-<env>-<name>; CloudTrail records session_name with it."""
    role = f"arn:aws:iam::{account}:role/{PREFIX}/{PREFIX}-{env}-{name}"
    c = session.client("sts").assume_role(RoleArn=role, RoleSessionName=session_name)["Credentials"]
    return boto3.Session(
        aws_access_key_id=c["AccessKeyId"],
        aws_secret_access_key=c["SecretAccessKey"],
        aws_session_token=c["SessionToken"],
        region_name=session.region_name,
    )


def gateway_groups(logs: Any, env: str) -> dict[str, str]:
    """The application log group of each gateway (Entry, Tools), named after its id."""
    n = Names(env, "", "", "")
    found = {}
    for kind, name in (("Entry", n.entry_gateway), ("Tools", n.tools_gateway)):
        prefix = f"/aws/vendedlogs/bedrock-agentcore/gateway/APPLICATION_LOGS/{name}-"
        groups = logs.describe_log_groups(logGroupNamePrefix=prefix)["logGroups"]
        if len(groups) != 1:
            raise SystemExit(f"expected one gateway log group under {prefix}, found {len(groups)}")
        found[kind] = groups[0]["logGroupName"]
    return found


def read_entries(logs: Any, groups: list[str], start_ms: int) -> list[dict[str, Any]]:
    entries = []
    for group in groups:
        for page in logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, startTime=start_ms, unmask=True
        ):
            for e in page["events"]:
                entries.append(json.loads(e["message"]))
    return entries


def settled_entries(
    logs: Any, groups: list[str], start_ms: int, clock: Any = time
) -> list[dict[str, Any]]:
    """The entries of both gateways from start_ms on, read once delivery has caught up; none
    when the first has not arrived within WAIT seconds."""
    deadline = clock.monotonic() + WAIT
    while not read_entries(logs, groups, start_ms):
        if clock.monotonic() > deadline:
            return []
        clock.sleep(15)
    # The tool calls follow the first entry by seconds; delivery batches them.
    clock.sleep(SETTLE)
    return read_entries(logs, groups, start_ms)


def plain_values(entries: list[dict[str, Any]]) -> list[str]:
    text = json.dumps(entries, ensure_ascii=False)
    return [v for v in PLAIN if v in text]


def entries_with_body(entries: list[dict[str, Any]]) -> int:
    """An entry that holds a body is a finding even with tokens only: it would hold a value the
    day the interceptor misses one."""
    return sum(1 for e in entries if {"requestBody", "responseBody"} & set(e.get("body", {})))
