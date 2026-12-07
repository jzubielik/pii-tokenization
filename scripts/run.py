"""One question to the agent through the gateway's Agent target, run by make run
and make run-direct:

  USER    whose saved login (make login) is sent; the gateway exchanges it for the internal one
  MODE    scripted (no model call) or model
  DIRECT  1: the same request straight to the Runtime, bypassing the gateway, with the token
          already exchanged (internal audience), so that only the gateway-only rule can refuse it

The question carries a plain national ID; the interceptor turns it into a token before the agent
sees it. Results go to results/run-<user>-<mode>[-direct].json.

Exit code 0 only for the expected status: DIRECT 401 (the Runtime only through the gateway);
through the gateway 200 for a user in REQUIRED_GROUP, 403 (Cedar) for any other. Any other
status is a failure. For an answered call
(200) every check must hold, otherwise exit code 1: the scripted answer, the session id the
agent got equal to the one sent, two Memory events for the session, a NATIONAL_ID_ token in the
agent's spans within SPANS_WAIT seconds.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.parse
import uuid
from datetime import UTC, datetime
from pathlib import Path

import boto3

from infra.config import REQUIRED_GROUP
from infra.naming import validate_env
from scripts.exchange import claims, exchanged_token
from scripts.flow import QUESTION
from scripts.mcp_call import TOKENS, post, stack_outputs
from scripts.users import USERS

ROOT = Path(__file__).resolve().parents[1]
SESSION_HEADER = "X-Amzn-Bedrock-AgentCore-Runtime-Session-Id"
SCRIPTED_ANSWER = "Jane Doe holds POL-77. Claim CLM-1001 is theirs."
TOKEN_MARK = "NATIONAL_ID_"
SPANS_WAIT = 300


def expected_status(user: str, direct: bool) -> int:
    if direct:
        return 401
    return 200 if USERS.get(user) == REQUIRED_GROUP else 403


def memory_events(session, memory_id: str, session_id: str) -> int:
    client = session.client("bedrock-agentcore")
    actors = client.list_actors(memoryId=memory_id)["actorSummaries"]
    return sum(
        len(client.list_events(memoryId=memory_id, actorId=a["actorId"], sessionId=session_id)[
            "events"
        ])
        for a in actors
    )  # fmt: skip


def spans_with_token(session, group: str, start_ms: int) -> int:
    logs = session.client("logs")
    deadline = time.monotonic() + SPANS_WAIT
    while True:
        found = sum(
            len(page["events"])
            for page in logs.get_paginator("filter_log_events").paginate(
                logGroupName=group,
                logStreamNames=["spans"],
                startTime=start_ms,
                filterPattern=f'"{TOKEN_MARK}"',
            )
        )
        if found or time.monotonic() > deadline:
            return found
        time.sleep(15)


def main() -> int:
    env = validate_env(os.environ["ENV"])
    user, mode = os.environ["RUN_USER"], os.environ["MODE"]
    direct = os.environ.get("DIRECT") == "1"
    if mode not in ("scripted", "model"):
        raise SystemExit("MODE must be scripted or model")
    session = boto3.Session()
    account = session.client("sts").get_caller_identity()["Account"]
    if account != os.environ["ACCOUNT"]:
        raise SystemExit(f"profile is not in ACCOUNT_{env}; nothing done")
    agent = stack_outputs(session, f"PiiToken-{env}-Agent")
    if direct:
        arn = urllib.parse.quote(agent["RuntimeArn"], safe="")
        url = (f"https://bedrock-agentcore.{session.region_name}.amazonaws.com/runtimes/{arn}"
               "/invocations?qualifier=DEFAULT")  # fmt: skip
    else:
        url = f"{stack_outputs(session, f'PiiToken-{env}-Gateway')['GatewayUrl']}/Agent/invocations"

    token = json.loads((TOKENS / env / f"{user}.json").read_text())["access_token"]
    if direct:
        users = stack_outputs(session, f"PiiToken-{env}-Users")
        token = exchanged_token(session, account, env, users, token)
    print(f"token aud: {claims(token).get('aud')}")
    session_id = str(uuid.uuid4())
    start_ms = int(time.time() * 1000)
    reply = post(url, token, {"prompt": QUESTION, "mode": mode}, {SESSION_HEADER: session_id})
    status, body = reply["status"], reply["body"]
    print(f"{'Runtime directly' if direct else 'gateway Agent target'}: HTTP {status}")
    print(json.dumps(body, indent=2, ensure_ascii=False))

    checks: dict[str, object] = {}
    failures: list[str] = []
    expected = expected_status(user, direct)
    if status != expected:
        failures.append(f"HTTP {status}, expected {expected}")
    elif status == 200:
        answer = body.get("answer") if isinstance(body, dict) else None
        returned = body.get("sessionId") if isinstance(body, dict) else None
        checks["sessionIdReturned"] = returned
        if returned != session_id:
            failures.append(f"session id: sent {session_id}, agent got {returned}")
        if mode == "scripted" and answer != SCRIPTED_ANSWER:
            failures.append(f"answer: {answer!r}, expected {SCRIPTED_ANSWER!r}")
        events = memory_events(session, agent["MemoryId"], session_id)
        checks["memoryEvents"] = events
        if events != 2:
            failures.append(f"Memory events for the session: {events}, expected 2")
        print(f"waiting up to {SPANS_WAIT}s for spans with {TOKEN_MARK}...", flush=True)
        spans = spans_with_token(session, agent["AgentLogGroup"], start_ms)
        checks["spansWithToken"] = spans
        if not spans:
            failures.append(f"no span with {TOKEN_MARK} in {SPANS_WAIT}s")

    name = f"run-{user}-{mode}{'-direct' if direct else ''}.json"
    out = ROOT / "results" / name
    out.parent.mkdir(exist_ok=True)
    out.write_text(
        json.dumps(
            {
                "test": "run-direct" if direct else "run",
                "time": datetime.now(UTC).isoformat(timespec="seconds"),
                "start": datetime.fromtimestamp(start_ms / 1000, UTC).isoformat(),
                "user": user,
                "mode": mode,
                "sessionIdSent": session_id,
                "status": status,
                "body": body,
                "checks": checks,
                "failures": failures,
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n"
    )
    for key, value in checks.items():
        print(f"  {key}: {value}")
    print(f"run: {out.relative_to(ROOT)}; failures: {len(failures)}")
    for f in failures:
        print(f"  FAIL {f}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
