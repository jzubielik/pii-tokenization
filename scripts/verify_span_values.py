"""Does the data protection policy mask a national ID in the spans the Runtime writes? What
acceptance/test_logs.py measures with a question to the model.

verify-regex-engines measured the rules on events written with PutLogEvents; the Runtime sends
its spans another way, so the rules are checked here on that path. The interceptor replaces
every national ID it finds, written together or in groups ("123 456 789 01" became
{INVALID_NATIONAL_ID}, 2026-12-11), so the number cannot come in through the question; the model
writes it: the question spells the digits as words and asks for them as one number in the
argument of a tool call, which the Runtime's spans record. One paid model call as adjuster
through the Agent target.

Then the agent's log group from the run's start, read twice:
- pii-token-<env>-auditor with unmask: events holding the number (the control that it reached a
  span);
- pii-token-<env>-developer, masked: events holding the number (expected 0).

The model does not always write the number, so a question without it in the spans is asked
again, up to ATTEMPTS paid calls, each in a new session and counted from its own start.

Verdicts: masked (auditor > 0, developer 0); not masked (developer > 0); inconclusive (no
attempt put the number in a span within WAIT seconds).
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable
from typing import Any

from scripts.run import SESSION_HEADER
from scripts.verify_gateway_logs import role_session

NUMBER = "12345678901"
DIGIT_WORDS = "zero one two three four five six seven eight nine".split()
QUESTION = (
    "Find the policies of the person whose national ID has these digits, in this order: "
    + ", ".join(DIGIT_WORDS[int(d)] for d in NUMBER)
    + ". Pass the national ID to the tool as one number of digits, without spaces."
)
WAIT = 180
ATTEMPTS = 3


def holding(logs: Any, group: str, start_ms: int, unmask: bool) -> int:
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


def measure(
    session: Any,
    account: str,
    env: str,
    group: str,
    ask: Callable[[str, dict[str, Any]], dict[str, Any]],
    clock: Any = time,
) -> dict[str, Any]:
    """Asks until the number is in a span of group, then counts the events that show it to each
    reader. ask(question, headers) posts a question to the model as adjuster and returns the
    reply of scripts.mcp_call.post. A question that is not answered ends the measurement with
    its status and no counts."""
    auditor = role_session(session, account, env, "auditor").client("logs")
    developer = role_session(session, account, env, "developer").client("logs")
    for attempt in range(1, ATTEMPTS + 1):
        start_ms = int(clock.time() * 1000)
        reply = ask(QUESTION, {SESSION_HEADER: str(uuid.uuid4())})
        if reply["status"] != 200:
            return {"attempts": attempt, "status": reply["status"]}
        deadline = clock.monotonic() + WAIT
        while True:
            seen = holding(auditor, group, start_ms, unmask=True)
            if seen or clock.monotonic() > deadline:
                break
            clock.sleep(15)
        if seen:
            break
    hidden = holding(developer, group, start_ms, unmask=False)
    answer = reply["body"].get("answer", "") if isinstance(reply["body"], dict) else ""
    return {
        "attempts": attempt,
        "status": 200,
        "answerHasNumber": NUMBER in answer,
        "auditorEventsWithNumber": seen,
        "developerEventsWithNumber": hidden,
        "verdict": verdict(seen, hidden),
    }
