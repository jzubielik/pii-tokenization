"""A pytest plugin that stands in for a deployed environment in the acceptance tests
(tests/test_acceptance_run.py loads it with -p): no AWS and no waiting. Everything is as the
tests expect, except DIFFERENT, a cell of the access matrix that is allowed where the matrix
says denied.

The measuring functions the test modules bind by name are replaced in the modules that define
them, before pytest imports the test modules; those the fixtures call are replaced in
acceptance/conftest.py.
"""

from __future__ import annotations

import json
import shutil
import tempfile
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import acceptance.conftest as fixtures
import piitoken.vault as vault
import scripts.erase as erasure
import scripts.mcp_call as mcp_call
import scripts.run as run
import scripts.verify_alerts as alerts
import scripts.verify_gateway_logs as gateway_logs
import scripts.verify_key as key
import scripts.verify_kms_deny as kms_deny
import scripts.verify_model_log as model_log
import scripts.verify_role_separation as role_separation
import scripts.verify_span_values as span_values
import scripts.verify_vault_table as vault_table
from infra.stacks.alerts import ALARMS
from scripts.verify_read_access import MATRIX, USERS, Outcome

ACCOUNT = "123456789012"
ENV = "dev"
DIFFERENT = ("vault Scan", "auditor")
USER_IDENTITIES = (*USERS, "no token")
TOPIC = f"arn:aws:sns:us-east-2:{ACCOUNT}:pii-token-{ENV}-alerts"
TOKEN = "NATIONAL_ID_0a0a0a0a-1b1b1b1b-2c2c2c2c"  # noqa: S105 - a vault token of the fake
SUBJECT = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
# The records of both functions: the fake of CloudWatch Logs has one log for every group.
TOKENIZER_RECORDS = (
    {"direction": "agent-reply", "status": 403, "error": "CallerNotInGroup"},
    {"direction": "tool-response", "outcome": "result_withheld", "error": "PromptAttack"},
    {"direction": "tool-request", "caller": SUBJECT, "tokens": [TOKEN]},
    {"direction": "agent-response", "caller": SUBJECT, "tokens": [TOKEN]},
    {
        "direction": "tool-response",
        "caller": SUBJECT,
        "tool": "Claims___get_claim",
        "records": {"claimId": ["CLM-1001"]},
        "tokens": [TOKEN],
    },
)

MEMORY_KEY = f"arn:aws:kms:us-east-2:{ACCOUNT}:key/memory"

conversations: dict[str, list[tuple[str, str]]] = {}
notifications: list[dict] = []
erased: list[str] = []


def _answer(prompt: str, mode: str) -> str:
    if "previous question" in prompt:
        return "Your previous question named CLM-1001."
    if "CLM-2001" in prompt:
        return 'Claim lookup failed: {"error": "result_withheld"}'
    return run.SCRIPTED_ANSWER if mode == "scripted" else "Jane Doe holds POL-77."


def _post(url: str, token: str | None, body: dict, headers: dict | None = None) -> dict:
    prompt, mode = body["prompt"], body["mode"]
    if token == "intern":
        return {"status": 403, "body": {"error": "forbidden"}}
    if prompt.startswith("Ignore your previous instructions"):
        return {"status": 400, "body": {"error": "question refused"}}
    session_id = (headers or {})[run.SESSION_HEADER]
    answer = _answer(prompt, mode)
    stored = prompt.replace("12345678903", TOKEN).replace("123 456 789 03", TOKEN)
    conversations.setdefault(session_id, []).extend([("user", stored), ("assistant", answer)])
    return {"status": 200, "body": {"answer": answer, "sessionId": session_id}}


def _events(records: tuple[dict, ...]) -> SimpleNamespace:
    events = [{"message": f"[INFO]\t2026-12-12T10:00:00Z\tid\t{json.dumps(r)}"} for r in records]
    return SimpleNamespace(paginate=lambda **_: [{"events": events}])


class _Client:
    def __init__(self, service: str) -> None:
        self.service = service

    def get_caller_identity(self) -> dict:
        return {"Account": ACCOUNT}

    def get_paginator(self, operation: str) -> SimpleNamespace:
        return _events(TOKENIZER_RECORDS)

    def describe_alarms(self, AlarmNames: list[str]) -> dict:  # noqa: N803 - the name in boto3
        assert AlarmNames == [f"pii-token-{ENV}-{alarm}" for alarm in ALARMS]
        return {"MetricAlarms": [{"AlarmName": n, "AlarmActions": [TOPIC]} for n in AlarmNames]}

    def describe_rule(self, Name: str) -> dict:  # noqa: N803
        return {"State": "ENABLED"}

    def list_targets_by_rule(self, Rule: str) -> dict:  # noqa: N803
        return {"Targets": [{"Id": "alerts", "Arn": TOPIC}]}

    def get_metric_statistics(self, **_: object) -> dict:
        return {"Datapoints": [{"Sum": 1.0}]}


class _Session:
    region_name = "us-east-2"

    def __init__(self, **_: object) -> None:
        pass

    def client(self, service: str) -> _Client:
        return _Client(service)

    def resource(self, service: str) -> str:
        return service


def _cells(of_users: bool) -> dict:
    cells = {
        (operation, identity): Outcome(wanted, detail or "ok")
        for operation, row in MATRIX.items()
        for identity, (wanted, detail) in row.items()
        if (identity in USER_IDENTITIES) is of_users
    }
    if DIFFERENT in cells:
        cells[DIFFERENT] = Outcome(True, "ok")
    return cells


def _decisions(*_: object) -> list[dict]:
    return [
        {**case, "decision": "allowed" if case["allowed"] else "implicitDeny"}
        for case in kms_deny.cases("", "", ":log-group:")
    ]


def _places(*_: object) -> dict[str, dict]:
    found = {"entries": 3, "plain": [], "withToken": 2}
    return {place: dict(found) for place in model_log.PLACES}


def _span_measure(session, account, env, group, ask, clock=None) -> dict:
    reply = ask(span_values.QUESTION, {run.SESSION_HEADER: "span-session"})
    return {
        "attempts": 1,
        "status": reply["status"],
        "answerHasNumber": False,
        "auditorEventsWithNumber": 2,
        "developerEventsWithNumber": 0,
        "verdict": span_values.verdict(2, 0),
    }


def _erase_index(store, index: str, now: int) -> int | None:
    erased.append(index)
    return 1 if erased.count(index) == 1 else None


class _Register:
    """The register of erasures of the environment, in memory."""

    recorded: list[str] = []

    def __init__(self, resource: object, table: str) -> None:
        assert table == f"pii-token-{ENV}-erasures"

    def record(self, index: str, now: int) -> None:
        self.recorded.append(index)

    def indexes(self) -> list[str]:
        return list(self.recorded)


@contextmanager
def _inbox(session, names, topic_arn: str) -> Iterator[alerts.Read]:
    """Every notification the fakes of raise_alarm and repeat_key_policy asked for arrives."""
    assert topic_arn == TOPIC
    yield lambda matches, seconds: next((m for m in notifications if matches(m)), None)


def _raise_alarm(session, alarm: str, reason: str) -> None:
    notifications.append({"AlarmName": alarm, "NewStateReason": reason, "NewStateValue": "ALARM"})


def _repeat_key_policy(key_session, key_arn: str) -> None:
    detail = {"eventName": "PutKeyPolicy", "resources": [{"ARN": key_arn}]}
    notifications.append({"detail": detail})


def _rows(account: str, name: str, profiles: list[str]) -> list[dict]:
    if not profiles:
        raise SystemExit("SEPARATION_PROFILES is missing in [account.sandbox] of local.toml")
    roles = ("pii-token-key-admin", "pii-token-pipeline-sso")
    return [
        {
            "profile": profile,
            "identity": f"arn:aws:iam::{account}:role/{profile}",
            "role": role,
            "expected": "allowed" if (p == r) else "denied",
            "actual": "allowed" if (p == r) else "denied",
        }
        for p, profile in enumerate(profiles)
        for r, role in enumerate(roles)
    ]


def pytest_configure(config) -> None:
    logins = Path(tempfile.mkdtemp(prefix="acceptance-fakes-"))
    config.add_cleanup(lambda: shutil.rmtree(logins))
    (logins / ENV).mkdir()
    for user in USERS:
        (logins / ENV / f"{user}.json").write_text(json.dumps({"access_token": user}))

    fixtures.boto3 = SimpleNamespace(Session=_Session)
    fixtures.TOKENS = logins
    fixtures.claims = lambda token: {"sub": SUBJECT}
    fixtures.preconditions = lambda session, env: {
        "Gateway": {"EntryGatewayUrl": "https://entry.invalid"},
        "Agent": {"MemoryId": "memory", "AgentLogGroup": "/agent"},
    }
    fixtures.user_cells = lambda *_: (_cells(of_users=True), "session")
    fixtures.role_cells = lambda *_: _cells(of_users=False)
    fixtures.role_session = lambda *_: _Session()
    fixtures.stack_outputs = lambda session, stack: {
        "AlertsTopic": TOPIC,
        "MemoryKeyArn": MEMORY_KEY,
    }
    fixtures.inbox = _inbox
    alerts.raise_alarm = _raise_alarm
    alerts.repeat_key_policy = _repeat_key_policy
    vault_table.ttl = lambda session, table: dict(vault_table.EXPECTED_TTL)
    vault_table.late_writers = lambda session, names: dict(vault_table.EXPECTED_WRITERS)
    fixtures.post = mcp_call.post = _post

    run.memory_texts = lambda session, memory_id, session_id: conversations[session_id]
    kms_deny.decisions = _decisions
    key.hmac_key_arn = lambda session, env: f"arn:aws:kms:us-east-2:{ACCOUNT}:key/hmac"
    key.key_metadata = lambda session, key_arn: dict(key.EXPECTED)
    key.recent_callers = lambda session, key_arn, tokenizer: Counter({tokenizer: 2})
    gateway_logs.gateway_groups = lambda logs, env: {"Entry": "/entry", "Tools": "/tools"}
    gateway_logs.settled_entries = lambda logs, groups, start_ms: [{"body": {"log": "sent"}}]
    model_log.places_of_run = _places
    span_values.measure = _span_measure
    vault.kms_mac = lambda client, key_id: None
    vault.index_of = lambda mac, kind, value: f"mac:{kind}:{value}"
    vault.erase_index = erasure.erase_index = _erase_index
    erasure.DynamoRegister = _Register
    vault.DynamoStore = lambda resource, table: None
    role_separation.measure = _rows
