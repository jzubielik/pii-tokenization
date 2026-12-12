"""What the acceptance tests share besides their fixtures: the preconditions that stop a run,
the cases of the access matrix, the records of the functions' logs and the record of a run.

A missing precondition (a stack, a login, a profile of another account) stops the whole run with
the message of the script that found it. Raised from a fixture instead, it would be reported
once for every test that uses the fixture.
"""

from __future__ import annotations

import json
import time
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass

import pytest

from scripts.verify_read_access import MATRIX

STOPPED = 2


def stop_unless_ready[T](call: Callable[[], T]) -> T:
    try:
        return call()
    except SystemExit as refused:
        pytest.exit(str(refused), returncode=STOPPED)


def require_account(actual: str, expected: str | None, env: str) -> None:
    if actual != expected:
        pytest.exit(f"profile is not in the account of {env}; nothing done", returncode=STOPPED)


@dataclass(frozen=True)
class Asked:
    """One question to the agent through the entry gateway, and its reply."""

    status: int
    body: object
    session_id: str
    start_ms: int

    @property
    def answer(self) -> str:
        return self.body.get("answer") or "" if isinstance(self.body, dict) else ""


def matrix_cases() -> list[tuple[str, str]]:
    return [(operation, identity) for operation, row in MATRIX.items() for identity in row]


def case_id(case: tuple[str, str]) -> str:
    return " / ".join(case)


def json_record(message: str) -> dict | None:
    """The record an interceptor function logged in this log event, or None. The record is one
    JSON object; the Lambda runtime puts its own columns before it in the text format and wraps
    it in a message field in the JSON format."""
    at = message.find("{")
    if at < 0:
        return None
    try:
        record = json.loads(message[at:])
    except ValueError:
        return None
    if not isinstance(record, dict):
        return None
    if "direction" not in record and isinstance(record.get("message"), str):
        return json_record(record["message"])
    return record


def matching(messages: Iterable[str], fields: dict) -> list[dict]:
    """The records that have every field with the given value."""
    records = filter(None, map(json_record, messages))
    return [r for r in records if all(r.get(k) == v for k, v in fields.items())]


def wait_for[T](read: Callable[[], T], seconds: int, clock=time, pause: int = 15) -> T:
    """What read returns once it is not empty, or its last result after the given seconds."""
    deadline = clock.monotonic() + seconds
    while True:
        found = read()
        if found or clock.monotonic() > deadline:
            return found
        clock.sleep(pause)


def recorded_detail(detail: str) -> str:
    """The detail of a cell as the record keeps it. An error cell holds the error code and then
    the message of AWS, which can quote an ARN with the account ID; the record is committed, so
    it keeps the code alone."""
    return " ".join(detail.split()[:2]) if detail.startswith("error: ") else detail


def recorded_outcome(when: str, outcome: str) -> str | None:
    """The outcome one phase of a test adds to the record, or None. pytest reports setup, call
    and teardown separately: a skip arrives in setup, and a failure outside the call is an error
    of a fixture, not of what the test checks."""
    if when == "call":
        return outcome
    if outcome == "skipped":
        return "skipped"
    return "error" if outcome == "failed" else None


def record(nodeid: str, outcome: str, properties: Iterable[tuple[str, object]]) -> dict:
    return {"test": nodeid, "outcome": outcome, **dict(properties)}


def summary(time: str, target: str, records: list[dict]) -> dict:
    """target is the environment of the run, or the account for the tests of the account."""
    return {
        "time": time,
        "target": target,
        "counts": dict(Counter(r["outcome"] for r in records)),
        "tests": records,
    }
