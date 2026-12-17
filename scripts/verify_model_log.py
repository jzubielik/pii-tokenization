"""Plain values where a model run leaves a trace: what acceptance/test_logs.py reads after a
question answered by the model.

Three places are searched:
- the agent's log group (spans and Runtime logs), read by pii-token-<env>-auditor with unmask;
- the model invocation log, the same way, only entries of this run (from its start, made by the
  agent's role);
- Memory, the run's session, read by pii-token-<env>-developer (the only role of a person
  that reads it).

Expected: no plain value of the example in any place, and the run's NATIONAL_ID_ token in every
place (the positive control: zero hits only count when the search finds what is there).

Outcomes per place: a plain value or a missing control is a failure; so is an error of AWS,
recorded in the place. The invocation log missing the token while the spans have it is a result
(geographic inference profile), noted with the regions of the entries. Missing invocation log
entries after WAIT seconds are a failure.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from typing import Any

from botocore.exceptions import ClientError

from infra.naming import INVOCATION_LOG_GROUP
from scripts.run import readable, session_events
from scripts.verify_gateway_logs import role_session

WAIT = 300
PLACES = ("agent log group", "invocation log", "Memory")
TOKEN_MARK = "NATIONAL_ID_"  # noqa: S105 - the prefix of a vault token
PLAIN = {
    "name": "Jane Doe",
    "address": "12 Example Street",
    "national ID": "12345678903",
    "phone": "12025550143",
}


def scan(texts: list[str]) -> dict[str, Any]:
    """Which kinds of plain value occur, and how many texts carry the token."""
    return {
        "entries": len(texts),
        "plain": sorted(kind for kind, value in PLAIN.items() if any(value in t for t in texts)),
        "withToken": sum(TOKEN_MARK in t for t in texts),
    }


def judge(place: str, found: dict[str, Any], spans_have_token: bool) -> tuple[list[str], list[str]]:
    """Failures and notes for one place."""
    failures: list[str] = []
    notes: list[str] = []
    if "error" in found:
        return [f"{place}: {found['error']}"], notes
    if found["plain"]:
        failures.append(f"{place}: plain values {found['plain']}")
    if not found["entries"]:
        failures.append(f"{place}: no entries for the run")
    elif not found["withToken"]:
        if place == "invocation log" and spans_have_token:
            notes.append("invocation log without the token while the spans have it")
        else:
            failures.append(f"{place}: no {TOKEN_MARK} token (the positive control)")
    return failures, notes


def log_texts(logs: Any, group: str, start_ms: int) -> list[str]:
    return [
        e["message"]
        for page in logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, startTime=start_ms, unmask=True
        )
        for e in page["events"]
    ]


def invocation_entries(logs: Any, start_ms: int, role_name: str) -> list[dict[str, Any]]:
    deadline = time.monotonic() + WAIT
    while True:
        entries = [
            entry
            for entry in map(json.loads, log_texts(logs, INVOCATION_LOG_GROUP, start_ms))
            if f"/{role_name}/" in entry.get("identity", {}).get("arn", "")
        ]
        if entries or time.monotonic() > deadline:
            return entries
        time.sleep(15)


def guarded(fn: Callable[[], dict[str, Any]]) -> dict[str, Any]:
    try:
        return fn()
    except ClientError as e:
        return {"error": f"error: {e.response['Error']['Code']}"}


def usage(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """The model calls of the run as the invocation log counts them."""
    return {
        "calls": len(entries),
        "inputTokens": sum(e.get("input", {}).get("inputTokenCount", 0) for e in entries),
        "outputTokens": sum(e.get("output", {}).get("outputTokenCount", 0) for e in entries),
        "models": sorted({e.get("modelId", "") for e in entries}),
        "regions": sorted({e.get("region", "") for e in entries}),
    }


def runtime_role_name(session: Any, agent: dict[str, Any]) -> str:
    """The name of the Runtime's role, which the invocation log names in identity.arn. agent is
    the outputs of the Agent stack."""
    runtime_id = agent["RuntimeArn"].rsplit("/", 1)[1]
    role_arn = session.client("bedrock-agentcore-control").get_agent_runtime(
        agentRuntimeId=runtime_id
    )["roleArn"]
    return str(role_arn).rsplit("/", 1)[1]


def places_of_run(
    session: Any, account: str, env: str, agent: dict[str, Any], session_id: str, start_ms: int
) -> dict[str, dict[str, Any]]:
    """What each place holds of the run: scan() of its texts, or the error of AWS. agent is the
    outputs of the Agent stack. The invocation log also gets the usage of its entries."""
    role_name = runtime_role_name(session, agent)
    auditor = role_session(session, account, env, "auditor").client("logs")
    memory = role_session(session, account, env, "developer").client("bedrock-agentcore")

    def invocation_log() -> dict[str, Any]:
        entries = invocation_entries(auditor, start_ms, role_name)
        found = scan([json.dumps(e, ensure_ascii=False) for e in entries])
        return {**found, "usage": usage(entries)}

    def memory_events() -> dict[str, Any]:
        events = session_events(memory, agent["MemoryId"], session_id)
        return scan([readable(ev) for ev in events])

    return {
        "agent log group": guarded(
            lambda: scan(log_texts(auditor, agent["AgentLogGroup"], start_ms))
        ),
        "invocation log": guarded(invocation_log),
        "Memory": guarded(memory_events),
    }
