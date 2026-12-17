"""Fixtures of the acceptance tests: one deployed environment, named by ENV and read with the
profile of the session. The fixtures that ask the agent or call AWS have session scope, so a
question to the agent or a call to AWS that several tests need is made once.

Markers select what a run includes: paid (a call to the model), erasure (deletes vault entries,
with the profile of the eraser's principals) and account (the account roles, without an
environment).

--evidence=<file> writes the record of the run: each test with its outcome and the properties
it recorded (counts, statuses and error codes, never a response body or a log event).
"""

from __future__ import annotations

import json
import os
import time
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import boto3
import pytest
from botocore.exceptions import BotoCoreError, ClientError

from acceptance.support import (
    STOPPED,
    Asked,
    matching,
    record,
    recorded_outcome,
    require_account,
    stop_unless_ready,
    summary,
    wait_for,
)
from infra.naming import Names, validate_env
from scripts.exchange import claims
from scripts.flow import QUESTION
from scripts.mcp_call import TOKENS, post, stack_outputs
from scripts.run import SESSION_HEADER
from scripts.verify_alerts import Read, inbox
from scripts.verify_gateway_logs import role_session
from scripts.verify_read_access import USERS, Outcome, preconditions, role_cells, user_cells

RECORDS = pytest.StashKey[list[dict]]()
LOG_WAIT = 180
# The claim whose description holds an instruction to the agent (lambdas/tools_data.json).
WITHHELD_QUESTION = QUESTION.replace("CLM-1001", "CLM-2001")


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption("--evidence", default=None, help="file that receives the record of the run")


def pytest_configure(config: pytest.Config) -> None:
    config.stash[RECORDS] = []


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo):
    report = (yield).get_result()
    outcome = recorded_outcome(report.when, report.outcome)
    if outcome:
        item.config.stash[RECORDS].append(record(report.nodeid, outcome, report.user_properties))


def pytest_sessionfinish(session: pytest.Session) -> None:
    records = session.config.stash[RECORDS]
    target = session.config.getoption("--evidence")
    if target and records:
        now = datetime.now(UTC).isoformat(timespec="seconds")
        of = os.environ.get("ENV") or os.environ.get("ACCOUNT_NAME", "")
        document = summary(now, of, records)
        Path(target).write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n")


@dataclass(frozen=True)
class Environment:
    name: str
    account: str
    session: boto3.Session

    @property
    def names(self) -> Names:
        return Names(self.name, self.account, self.session.region_name, "")

    def role(self, name: str) -> boto3.Session:
        """A session of pii-token-<env>-<name>, one of the roles people assume."""
        return role_session(self.session, self.account, self.name, name, "acceptance-tests")


@pytest.fixture
def record_property(request: pytest.FixtureRequest) -> Callable[[str, object], None]:
    """Replaces pytest's fixture of this name, which warns in every test that uses it when a
    JUnit report in the xunit2 format is written; the properties reach the record and the report
    alike."""

    def append(name: str, value: object) -> None:
        request.node.user_properties.append((name, value))

    return append


@pytest.fixture(scope="session")
def environment() -> Environment:
    name = os.environ.get("ENV")
    if not name:
        pytest.exit("ENV is not set: the tests read a deployed environment", returncode=STOPPED)
    try:
        validate_env(name)
    except ValueError as invalid:
        pytest.exit(str(invalid), returncode=STOPPED)
    session = boto3.Session()
    account = session.client("sts").get_caller_identity()["Account"]
    require_account(account, os.environ.get("ACCOUNT"), name)
    return Environment(name, account, session)


@pytest.fixture(scope="session")
def outputs(environment: Environment) -> dict:
    """The outputs of the Users, Vault, Gateway and Agent stacks; the logins are checked too."""
    return stop_unless_ready(lambda: preconditions(environment.session, environment.name))


@pytest.fixture(scope="session")
def logins(environment: Environment, outputs: dict) -> dict[str, str]:
    saved = TOKENS / environment.name
    return {u: json.loads((saved / f"{u}.json").read_text())["access_token"] for u in USERS}


@pytest.fixture(scope="session")
def entry_url(outputs: dict) -> str:
    return f"{outputs['Gateway']['EntryGatewayUrl']}/Agent/invocations"


@pytest.fixture(scope="session")
def ask(entry_url: str, logins: dict[str, str]) -> Callable[..., Asked]:
    def ask(
        prompt: str = QUESTION,
        mode: str = "scripted",
        user: str = "adjuster",
        session_id: str | None = None,
    ) -> Asked:
        session_id = session_id or str(uuid.uuid4())
        start_ms = int(time.time() * 1000)
        body = {"prompt": prompt, "mode": mode}
        reply = post(entry_url, logins[user], body, {SESSION_HEADER: session_id})
        return Asked(reply["status"], reply["body"], session_id, start_ms)

    return ask


@pytest.fixture(scope="session")
def scripted_run(ask: Callable[..., Asked]) -> Asked:
    return ask()


@pytest.fixture(scope="session")
def model_run(ask: Callable[..., Asked]) -> Asked:
    return ask(mode="model")


@pytest.fixture(scope="session")
def withheld_run(ask: Callable[..., Asked]) -> Asked:
    return ask(prompt=WITHHELD_QUESTION)


def _function_records(
    environment: Environment, function: str, **reading: object
) -> Callable[..., list[dict]]:
    logs = environment.session.client("logs")
    group = f"/aws/lambda/{environment.names.resource(function)}"

    def read(start_ms: int, **fields: object) -> list[dict]:
        def found() -> list[dict]:
            pages = logs.get_paginator("filter_log_events").paginate(
                logGroupName=group, startTime=start_ms, **reading
            )
            return matching((e["message"] for page in pages for e in page["events"]), fields)

        return wait_for(found, LOG_WAIT)

    return read


@pytest.fixture(scope="session")
def tokenizer_records(environment: Environment) -> Callable[..., list[dict]]:
    """tokenizer_records(start_ms, **fields): the records the tokenizer function logged from
    start_ms on that have these fields, waited for up to LOG_WAIT seconds."""
    return _function_records(environment, "tokenizer")


@pytest.fixture(scope="session")
def tool_result_records(environment: Environment) -> Callable[..., list[dict]]:
    """tool_result_records(start_ms, **fields): the records of the tokenizer function, read
    unmasked: the mask of the log group covers part of some identifiers with hyphens."""
    return _function_records(environment, "tokenizer", unmask=True)


@pytest.fixture(scope="session")
def restorer_records(environment: Environment) -> Callable[..., list[dict]]:
    """restorer_records(start_ms, **fields): the records of the restorer function, read
    unmasked for the same reason."""
    return _function_records(environment, "restorer", unmask=True)


@pytest.fixture(scope="session")
def adjuster_subject(logins: dict[str, str]) -> str:
    """The sub claim of the adjuster's login token."""
    subject: str = claims(logins["adjuster"])["sub"]
    return subject


@pytest.fixture(scope="session")
def alerts_topic(environment: Environment) -> str:
    return stack_outputs(environment.session, environment.names.stack("Masking"))["AlertsTopic"]


@pytest.fixture(scope="session")
def alerts_inbox(environment: Environment, alerts_topic: str) -> Iterator[Read]:
    """The notifications of the alerts topic from here to the end of the run."""
    with inbox(environment.session, environment.names, alerts_topic) as read:
        yield read


@pytest.fixture(scope="session")
def memory_key(environment: Environment) -> str:
    return stack_outputs(environment.session, environment.names.stack("Keys"))["MemoryKeyArn"]


@pytest.fixture(scope="session")
def key_admin(environment: Environment) -> boto3.Session:
    """A session of the key administrator, which the tests use to write a key policy back."""
    profile = os.environ.get("KEY_ADMIN_PROFILE")
    if not profile:
        pytest.exit("KEY_ADMIN_PROFILE is not set: run the tests with make", returncode=STOPPED)

    def session() -> boto3.Session:
        try:
            found = boto3.Session(profile_name=profile, region_name=environment.session.region_name)
            account = found.client("sts").get_caller_identity()["Account"]
        except (BotoCoreError, ClientError) as refused:
            raise SystemExit(
                f"no session of profile {profile} ({type(refused).__name__}): "
                f"aws sso login --profile {profile}"
            ) from None
        if account != environment.account:
            raise SystemExit(f"profile {profile} belongs to account {account}")
        return found

    return stop_unless_ready(session)


@pytest.fixture(scope="session", autouse=True)
def sessions_before_the_first_test(request: pytest.FixtureRequest) -> None:
    """A run that includes the test of the key administrator stops for a missing session of
    that profile before any test, not when the test is reached."""
    if any("key_admin" in item.fixturenames for item in request.session.items):
        request.getfixturevalue("key_admin")


@pytest.fixture(scope="session")
def access_cells(environment: Environment, outputs: dict) -> dict[tuple[str, str], Outcome]:
    """Every cell of the access matrix, measured once. The adjuster's question comes first: its
    session is the one the roles read from Memory."""
    e = environment

    def measure() -> dict[tuple[str, str], Outcome]:
        cells, session_id = user_cells(e.session, e.account, e.name, outputs)
        return cells | role_cells(e.session, e.account, e.name, outputs, session_id)

    return stop_unless_ready(measure)
