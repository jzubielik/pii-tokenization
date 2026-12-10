"""Plain values where a model run leaves a trace, run by make
verify-model-log after make run USER=adjuster MODE=model.

The run's session and start time come from results/run-adjuster-model.json, so the check can be
repeated without another paid run. Three places are searched:
- the agent's log group (spans and Runtime logs), read by pii-token-<env>-auditor with unmask;
- the model invocation log, the same way, only entries of this run (from its start, made by the
  agent's role);
- Memory, the run's session, read by pii-token-<env>-developer (its only reader).

Expected: no plain value of the example in any place, and the run's NATIONAL_ID_ token in every
place (the positive control: zero hits only count when the search finds what is there).

Outcomes per place: a plain value or a missing control is a failure (exit code 1); so is an
error of AWS, recorded in the place. The invocation log missing the token while the spans have it
is a result (geographic inference profile), exit code 0, with the regions of the
entries recorded. Missing invocation log entries after WAIT seconds are a failure.

Results: results/model-log.json with counts, kinds of value and token usage; never an entry.
"""

from __future__ import annotations

import json
import os
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

from infra.naming import INVOCATION_LOG_GROUP, validate_env
from scripts.mcp_call import stack_outputs
from scripts.verify_gateway_logs import role_session

ROOT = Path(__file__).resolve().parents[1]
RUN = ROOT / "results" / "run-adjuster-model.json"
WAIT = 300
TOKEN_MARK = "NATIONAL_ID_"  # noqa: S105 - the prefix of a vault token
PLAIN = {
    "name": "Jane Doe",
    "address": "12 Example Street",
    "national ID": "12345678903",
    "phone": "12025550143",
}


def scan(texts: list[str]) -> dict:
    """Which kinds of plain value occur, and how many texts carry the token."""
    return {
        "entries": len(texts),
        "plain": sorted(kind for kind, value in PLAIN.items() if any(value in t for t in texts)),
        "withToken": sum(TOKEN_MARK in t for t in texts),
    }


def judge(place: str, found: dict, spans_have_token: bool) -> tuple[list[str], list[str]]:
    """Failures and notes for one place."""
    failures, notes = [], []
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


def log_texts(logs, group: str, start_ms: int) -> list[str]:
    return [
        e["message"]
        for page in logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, startTime=start_ms, unmask=True
        )
        for e in page["events"]
    ]


def invocation_entries(logs, start_ms: int, role_name: str) -> list[dict]:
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


def guarded(fn) -> dict:
    try:
        return fn()
    except ClientError as e:
        return {"error": f"error: {e.response['Error']['Code']}"}


def main() -> int:
    env = validate_env(os.environ["ENV"])
    session = boto3.Session()
    account = session.client("sts").get_caller_identity()["Account"]
    if account != os.environ["ACCOUNT"]:
        raise SystemExit(f"profile is not in ACCOUNT_{env}; nothing done")
    try:
        run = json.loads(RUN.read_text())
    except (OSError, ValueError):
        run = {}
    if run.get("status") != 200 or run.get("mode") != "model":
        raise SystemExit(
            f"no answered model run in {RUN.relative_to(ROOT)}: "
            f"make run ENV={env} USER=adjuster MODE=model"
        )
    session_id = run["sessionIdSent"]
    start_ms = int(datetime.fromisoformat(run["start"]).timestamp() * 1000)
    agent = stack_outputs(session, f"PiiToken-{env}-Agent")
    runtime_id = agent["RuntimeArn"].rsplit("/", 1)[1]
    role_arn = session.client("bedrock-agentcore-control").get_agent_runtime(
        agentRuntimeId=runtime_id
    )["roleArn"]
    role_name = role_arn.rsplit("/", 1)[1]

    auditor = role_session(session, account, env, "auditor").client("logs")
    memory = role_session(session, account, env, "developer").client("bedrock-agentcore")

    places: dict[str, dict] = {}
    places["agent log group"] = guarded(
        lambda: scan(log_texts(auditor, agent["AgentLogGroup"], start_ms))
    )
    print(f"waiting up to {WAIT}s for the invocation log...", flush=True)
    usage: dict = {}

    def invocation_log() -> dict:
        entries = invocation_entries(auditor, start_ms, role_name)
        usage.update(
            calls=len(entries),
            inputTokens=sum(e.get("input", {}).get("inputTokenCount", 0) for e in entries),
            outputTokens=sum(e.get("output", {}).get("outputTokenCount", 0) for e in entries),
            models=sorted({e.get("modelId", "") for e in entries}),
            regions=sorted({e.get("region", "") for e in entries}),
        )
        return scan([json.dumps(e, ensure_ascii=False) for e in entries])

    places["invocation log"] = guarded(invocation_log)

    def memory_events() -> dict:
        actors = memory.list_actors(memoryId=agent["MemoryId"])["actorSummaries"]
        events = [
            ev
            for a in actors
            for ev in memory.list_events(
                memoryId=agent["MemoryId"], actorId=a["actorId"], sessionId=session_id,
                includePayloads=True,
            )["events"]
        ]  # fmt: skip
        return scan([json.dumps(ev, ensure_ascii=False, default=str) for ev in events])

    places["Memory"] = guarded(memory_events)

    spans_have_token = bool(places["agent log group"].get("withToken"))
    failures, notes = [], []
    for place, found in places.items():
        f, n = judge(place, found, spans_have_token)
        failures += f
        notes += n

    out = ROOT / "results" / "model-log.json"
    out.write_text(json.dumps({
        "test": "verify-model-log",
        "time": datetime.now(UTC).isoformat(timespec="seconds"),
        "sessionId": session_id, "places": places, "usage": usage,
        "guardrailUnits": None,
        "notes": notes, "failures": failures,
    }, indent=2, ensure_ascii=False) + "\n")  # fmt: skip
    for place, found in places.items():
        print(f"  {place:<16} {json.dumps(found)}")
    print(f"  usage            {json.dumps(usage)}")
    for n in notes:
        print(f"  NOTE {n}")
    print(f"verify-model-log: {out.relative_to(ROOT)}; failures: {len(failures)}")
    for f in failures:
        print(f"  FAIL {f}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
