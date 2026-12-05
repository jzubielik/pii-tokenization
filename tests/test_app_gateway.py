import base64
import json
import logging
from types import SimpleNamespace

import pytest

from lambdas.app_gateway import make_handler
from piitoken.identifiers import Identifiers
from piitoken.vault import MemoryStore, Vault

QUESTION = "Does the person with ID 12345678903 hold a policy, and is claim CLM-1001 theirs?"
CONTEXT = SimpleNamespace(aws_request_id="req-1")


def jwt(claims: dict) -> str:
    def part(data: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()

    return f"{part({'alg': 'RS256'})}.{part(claims)}.signature"


def event(token: str | None, body: dict, encoded: bool = False) -> dict:
    raw = json.dumps(body)
    return {
        "version": "2.0",
        "headers": {"authorization": f"Bearer {token}"} if token else {},
        "body": base64.b64encode(raw.encode()).decode() if encoded else raw,
        "isBase64Encoded": encoded,
    }


class FakeAgent:
    """Answers with the tokens it was given, as the real agent would."""

    def __init__(self, vault: Vault):
        self.vault = vault
        self.calls: list[tuple[str, str, str]] = []

    def __call__(self, question: str, token: str, mode: str) -> str:
        self.calls.append((question, token, mode))
        person = self.vault.tokenize("PERSON", "Jane Doe")
        [national_id] = [w for w in question.split() if w.startswith("NATIONAL_ID_")]
        return f"{national_id} belongs to {person}, holder of POL-77."


@pytest.fixture
def vault():
    return Vault(b"k" * 32, MemoryStore())


@pytest.fixture
def agent(vault):
    return FakeAgent(vault)


@pytest.fixture
def handler(vault, agent):
    return make_handler(Identifiers.load(), vault, agent)


ADJUSTER = jwt({"sub": "u-1", "cognito:groups": ["adjusters"]})
INTERN = jwt({"sub": "u-2"})


@pytest.mark.parametrize("encoded", [False, True])
def test_adjuster_gets_plain_answer(handler, agent, encoded):
    out = handler(event(ADJUSTER, {"question": QUESTION}, encoded), CONTEXT)
    assert out["statusCode"] == 200
    [(question, token, mode)] = agent.calls
    assert "12345678903" not in question and "NATIONAL_ID_" in question
    assert "CLM-1001" in question
    assert (token, mode) == (ADJUSTER, "scripted")
    assert json.loads(out["body"]) == {
        "answer": "12345678903 belongs to Jane Doe, holder of POL-77."
    }


def test_user_without_group_is_refused(handler, agent):
    out = handler(event(INTERN, {"question": QUESTION}), CONTEXT)
    assert out["statusCode"] == 403
    assert agent.calls == []


def test_other_group_is_refused(handler, agent):
    token = jwt({"sub": "u-3", "cognito:groups": ["adjusters-readonly"]})
    assert handler(event(token, {"question": QUESTION}), CONTEXT)["statusCode"] == 403
    assert agent.calls == []


def test_missing_token(handler, agent):
    assert handler(event(None, {"question": QUESTION}), CONTEXT)["statusCode"] == 401
    assert agent.calls == []


def test_mode_is_passed_and_validated(handler, agent):
    handler(event(ADJUSTER, {"question": QUESTION, "mode": "model"}), CONTEXT)
    assert agent.calls[0][2] == "model"
    assert (
        handler(event(ADJUSTER, {"question": QUESTION, "mode": "x"}), CONTEXT)["statusCode"] == 400
    )


def test_logs_contain_no_plain_values(handler, caplog):
    with caplog.at_level(logging.INFO):
        handler(event(ADJUSTER, {"question": QUESTION}), CONTEXT)
    assert "12345678903" not in caplog.text and "Jane Doe" not in caplog.text
    assert json.loads(caplog.records[0].getMessage()) == {"requestId": "req-1", "status": 200}


@pytest.mark.parametrize(
    "body",
    ["not json", "[1, 2]", json.dumps({"mode": "scripted"}), json.dumps({"question": 5})],
)
def test_bad_body_is_400(handler, agent, body):
    raw = {"version": "2.0", "headers": {"authorization": f"Bearer {ADJUSTER}"}, "body": body}
    assert handler(raw, CONTEXT)["statusCode"] == 400
    assert agent.calls == []


def test_agent_failure_is_502(vault, caplog):
    def failing(question, token, mode):
        raise ConnectionError("runtime unreachable 12345678903")

    handler = make_handler(Identifiers.load(), vault, failing)
    with caplog.at_level(logging.INFO):
        out = handler(event(ADJUSTER, {"question": QUESTION}), CONTEXT)
    assert out["statusCode"] == 502
    assert json.loads(out["body"]) == {"error": "agent unavailable"}
    assert json.loads(caplog.records[0].getMessage())["error"] == "ConnectionError"
    assert "12345678903" not in caplog.text
