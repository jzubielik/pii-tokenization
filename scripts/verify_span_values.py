"""Does the data protection policy mask a national ID in the spans the Runtime writes? Run by make
verify-span-values.

verify-regex-engines measured the rules on events written with PutLogEvents; the Runtime sends
its spans another way, so the rules are checked here on that path. The interceptor replaces
every national ID it finds, written together or in groups ("123 456 789 01" became
{INVALID_NATIONAL_ID}, 2026-12-11), so the number cannot come in through the question; the model
writes it: the question spells the digits as words and asks for them as one number in the
argument of a tool call, which the Runtime's spans record. Not in the answer: the guardrail of
the model calls replaces a run of 11 digits in the model's text with {PHONE} (ApplyGuardrail on
the Standard tier, 2026-12-11). One paid model call as adjuster through the Agent target.

Then the agent's log group from the run's start, read twice:
- pii-token-<env>-auditor with unmask: events holding the number (the control that it reached a
  span);
- pii-token-<env>-developer, masked: events holding the number (expected 0).

The model does not always write the number, so a question without it in the spans is asked
again, up to ATTEMPTS paid calls, each in a new session and counted from its own start.

Outcomes: masked (auditor > 0, developer 0); not masked (developer > 0), exit code 1;
inconclusive (no attempt put the number in a span within WAIT seconds), exit code 1.
Results: results/span-values.json with counts, never an event.
"""

from __future__ import annotations

import json
import os
import sys
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path

import boto3

from infra.naming import validate_env
from scripts.mcp_call import TOKENS, gateway_url, post, stack_outputs
from scripts.run import SESSION_HEADER
from scripts.verify_gateway_logs import role_session

ROOT = Path(__file__).resolve().parents[1]
NUMBER = "12345678901"
DIGIT_WORDS = "zero one two three four five six seven eight nine".split()
QUESTION = (
    "Find the policies of the person whose national ID has these digits, in this order: "
    + ", ".join(DIGIT_WORDS[int(d)] for d in NUMBER)
    + ". Pass the national ID to the tool as one number of digits, without spaces."
)
WAIT = 180
ATTEMPTS = 3


def holding(logs, group: str, start_ms: int, unmask: bool) -> int:
    return sum(
        NUMBER in e["message"]
        for page in logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, startTime=start_ms, unmask=unmask
        )
        for e in page["events"]
    )


def verdict(auditor: int, developer: int) -> str:
    if developer:
        return "not masked"
    return "masked" if auditor else "inconclusive"


def main() -> int:
    env = validate_env(os.environ["ENV"])
    session = boto3.Session()
    account = session.client("sts").get_caller_identity()["Account"]
    if account != os.environ["ACCOUNT"]:
        raise SystemExit(f"profile is not in ACCOUNT_{env}; nothing done")
    agent = stack_outputs(session, f"PiiToken-{env}-Agent")
    url = f"{gateway_url(session, env, 'Entry')}/Agent/invocations"
    token = json.loads((TOKENS / env / "adjuster.json").read_text())["access_token"]
    group = agent["AgentLogGroup"]

    auditor = role_session(session, account, env, "auditor").client("logs")
    developer = role_session(session, account, env, "developer").client("logs")
    for attempt in range(1, ATTEMPTS + 1):
        start_ms = int(time.time() * 1000)
        reply = post(url, token, {"prompt": QUESTION, "mode": "model"},
                     {SESSION_HEADER: str(uuid.uuid4())})  # fmt: skip
        print(f"attempt {attempt}/{ATTEMPTS}: gateway Agent target: HTTP {reply['status']}")
        if reply["status"] != 200:
            print(json.dumps(reply["body"], indent=2))
            raise SystemExit("the question was not answered; nothing to check")
        answer = reply["body"].get("answer", "") if isinstance(reply["body"], dict) else ""
        print(f"  waiting up to {WAIT}s for the number in the agent's spans...", flush=True)
        deadline = time.monotonic() + WAIT
        while True:
            seen = holding(auditor, group, start_ms, unmask=True)
            if seen or time.monotonic() > deadline:
                break
            time.sleep(15)
        if seen:
            break
        print("  the model did not write the number; asking again")
    hidden = holding(developer, group, start_ms, unmask=False)
    result = verdict(seen, hidden)

    out = ROOT / "results" / "span-values.json"
    out.write_text(json.dumps({
        "test": "verify-span-values",
        "time": datetime.now(UTC).isoformat(timespec="seconds"),
        "attempts": attempt, "answerHasNumber": NUMBER in answer,
        "auditorEventsWithNumber": seen, "developerEventsWithNumber": hidden,
        "verdict": result,
    }, indent=2) + "\n")  # fmt: skip
    print(f"  answer has the number: {NUMBER in answer}")
    print(f"  auditor (unmask): {seen} events with the number")
    print(f"  developer:        {hidden} events with the number")
    print(f"verify-span-values: {out.relative_to(ROOT)}; verdict: {result}")
    return 0 if result == "masked" else 1


if __name__ == "__main__":
    sys.exit(main())
