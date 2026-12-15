"""One question to the agent through the gateway's Agent target, run by make run
and make run-direct:

  USER    whose saved login (make login) is sent; the gateway exchanges it for the internal one
  MODE    scripted (no model call) or model
  DIRECT  1: the same request straight to the Runtime, bypassing the gateway, with the token
          already exchanged (internal audience), so that only the gateway-only rule can refuse it
  PROMPT  a question of your own in place of the built-in one. The question as Memory holds it
          is printed, which shows what the agent received in place of each value; the checks
          of the built-in question's answer and of its token in the spans are left out, and
          the result goes to results/run-<user>-<mode>-custom.json
  SESSION the session id of an earlier run, printed by it: the question continues that
          conversation, and the agent answers with its earlier messages in the model's context

The question carries a plain national ID; the interceptor turns it into a token before the agent
sees it. Results go to results/run-<user>-<mode>[-direct].json.

Exit code 0 only for the expected status: DIRECT 401 (the Runtime only through the gateway);
through the gateway 200 for a user in REQUIRED_GROUP, 403 (Cedar) for any other. Any other
status is a failure. For an answered call
(200) every check must hold, otherwise exit code 1: the scripted answer, the session id the
agent got equal to the one sent, the question and the answer among the session's messages in
Memory, a NATIONAL_ID_ token in the agent's spans within SPANS_WAIT seconds.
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
from typing import Any

import boto3

from infra.config import REQUIRED_GROUP
from infra.naming import validate_env
from scripts.exchange import claims, exchanged_token
from scripts.flow import QUESTION
from scripts.mcp_call import TOKENS, gateway_url, post, stack_outputs
from scripts.users import USERS

ROOT = Path(__file__).resolve().parents[1]
SESSION_HEADER = "X-Amzn-Bedrock-AgentCore-Runtime-Session-Id"
SCRIPTED_ANSWER = "Jane Doe holds POL-77. Claim CLM-1001 is theirs."
TOKEN_MARK = "NATIONAL_ID_"  # noqa: S105 - the prefix of a vault token
SPANS_WAIT = 300


def expected_status(user: str, direct: bool) -> int:
    if direct:
        return 401
    return 200 if USERS.get(user) == REQUIRED_GROUP else 403


def message_texts(events: list[dict[str, Any]]) -> list[tuple[str, str]]:
    """(role, text) of the text blocks in the messages the session manager stored, oldest
    first. A message is the JSON of a conversational payload (bedrock-agentcore 1.27.0,
    bedrock_converter.py); tool calls and tool results have no text block, and the session's
    and the agent's state are blob payloads."""
    found = []
    for event in sorted(events, key=lambda e: e["eventTimestamp"]):
        for part in event.get("payload", []):
            if "conversational" not in part:
                continue
            message = json.loads(part["conversational"]["content"]["text"])["message"]
            found += [(message["role"], b["text"]) for b in message["content"] if "text" in b]
    return found


def session_events(client: Any, memory_id: str, session_id: str) -> list[dict[str, Any]]:
    """Every event of the session, of every actor, with its payloads."""
    actors = client.list_actors(memoryId=memory_id)["actorSummaries"]
    pages = client.get_paginator("list_events")
    return [
        event
        for a in actors
        for page in pages.paginate(
            memoryId=memory_id, actorId=a["actorId"], sessionId=session_id, includePayloads=True
        )
        for event in page["events"]
    ]


def readable(event: dict[str, Any]) -> str:
    """The event as text in which a value can be searched for: a stored message is JSON inside
    a JSON string, where characters outside ASCII are escaped."""

    def opened(value: Any) -> Any:
        if isinstance(value, dict):
            return {k: opened(v) for k, v in value.items()}
        if isinstance(value, list):
            return [opened(v) for v in value]
        if isinstance(value, str):
            try:
                inner = json.loads(value)
            except ValueError:
                return value
            return opened(inner) if isinstance(inner, dict | list) else value
        return value

    return json.dumps(opened(event), ensure_ascii=False, default=str)


def memory_texts(session: Any, memory_id: str, session_id: str) -> list[tuple[str, str]]:
    client = session.client("bedrock-agentcore")
    return message_texts(session_events(client, memory_id, session_id))


def spans_with_token(session: Any, group: str, start_ms: int) -> int:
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
        raise SystemExit(f"profile is not in ACCOUNT of [env.{env}] (local.toml); nothing done")
    agent = stack_outputs(session, f"PiiToken-{env}-Agent")
    if direct:
        arn = urllib.parse.quote(agent["RuntimeArn"], safe="")
        url = (f"https://bedrock-agentcore.{session.region_name}.amazonaws.com/runtimes/{arn}"
               "/invocations?qualifier=DEFAULT")  # fmt: skip
    else:
        url = f"{gateway_url(session, env, 'Entry')}/Agent/invocations"

    token = json.loads((TOKENS / env / f"{user}.json").read_text())["access_token"]
    if direct:
        users = stack_outputs(session, f"PiiToken-{env}-Users")
        token = exchanged_token(session, account, env, users, token)
    print(f"token aud: {claims(token).get('aud')}")
    session_id = os.environ.get("SESSION") or str(uuid.uuid4())
    print(f"session: {session_id}")
    start_ms = int(time.time() * 1000)
    custom = os.environ.get("PROMPT", "")
    question = custom or QUESTION
    reply = post(url, token, {"prompt": question, "mode": mode}, {SESSION_HEADER: session_id})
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
        if mode == "scripted" and not custom and answer != SCRIPTED_ANSWER:
            failures.append(f"answer: {answer!r}, expected {SCRIPTED_ANSWER!r}")
        texts = memory_texts(session, agent["MemoryId"], session_id)
        checks["memoryTexts"] = len(texts)
        roles = [role for role, _ in texts]
        if roles[:1] != ["user"] or roles[-1:] != ["assistant"]:
            failures.append(f"Memory texts of the session: {roles}, expected question to answer")
        if custom:
            asked = [text for role, text in texts if role == "user"]
            if asked:
                print(f"question as the agent received it (Memory): {asked[-1]}")
        else:
            print(f"waiting up to {SPANS_WAIT}s for spans with {TOKEN_MARK}...", flush=True)
            spans = spans_with_token(session, agent["AgentLogGroup"], start_ms)
            checks["spansWithToken"] = spans
            if not spans:
                failures.append(f"no span with {TOKEN_MARK} in {SPANS_WAIT}s")

    suffix = ("-direct" if direct else "") + ("-custom" if custom else "")
    name = f"run-{user}-{mode}{suffix}.json"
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
