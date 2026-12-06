"""The interceptor on the Agent target: http events with base64 bodies."""

import base64
import json
import logging
from types import SimpleNamespace

import pytest

from lambdas.interceptor import make_handler
from piitoken.identifiers import Identifiers
from piitoken.tokenizer import Tokenizer
from piitoken.vault import MemoryStore, Vault, local_mac

QUESTION = "Does the person with ID 12345678903 hold a policy, and is claim CLM-1001 theirs?"
CONTEXT = SimpleNamespace(aws_request_id="req-1")


def encode(document) -> str:
    raw = document if isinstance(document, str) else json.dumps(document)
    return base64.b64encode(raw.encode()).decode()


def decode(body: str) -> dict:
    return json.loads(base64.b64decode(body))


def request_event(body: str | None) -> dict:
    return {
        "interceptorInputVersion": "1.0",
        "http": {
            "gatewayRequest": {"path": "/Agent/invocations", "httpMethod": "POST", "body": body}
        },
    }


def response_event(status: int, body: str | None) -> dict:
    event = request_event(encode({"prompt": "x"}))
    event["http"]["gatewayResponse"] = {
        "statusCode": status,
        "headers": {"Content-Type": "application/json"},
        "isStreamingResponse": False,
        "body": body,
        "contentType": "application/json",
    }
    return event


class BrokenStore(MemoryStore):
    def put(self, token, kind, value):
        raise ConnectionError("dynamodb unreachable 12345678903")

    def get_many(self, tokens):
        raise ConnectionError("dynamodb unreachable")


@pytest.fixture
def vault():
    return Vault(local_mac(b"k" * 32), MemoryStore())


@pytest.fixture
def handler(vault):
    return make_handler(Tokenizer(Identifiers.load(), vault, lambda text: text))


def reply(out: dict) -> tuple[int, dict]:
    response = out["http"]["transformedGatewayResponse"]
    assert response["contentType"] == "application/json"
    return response["statusCode"], decode(response["body"])


def test_question_reaches_agent_with_tokens(handler):
    out = handler(request_event(encode({"prompt": QUESTION, "mode": "model"})), CONTEXT)
    assert set(out["http"]) == {"transformedGatewayRequest"}
    request = decode(out["http"]["transformedGatewayRequest"]["body"])
    assert "12345678903" not in request["prompt"]
    assert "NATIONAL_ID_" in request["prompt"] and "CLM-1001" in request["prompt"]
    assert request["mode"] == "model"


def test_mode_defaults_to_scripted(handler):
    out = handler(request_event(encode({"prompt": QUESTION})), CONTEXT)
    assert decode(out["http"]["transformedGatewayRequest"]["body"])["mode"] == "scripted"


def test_answer_returns_with_values(handler, vault):
    person = vault.tokenize("PERSON", "Jane Doe")
    national_id = vault.tokenize("NATIONAL_ID", "12345678903")
    body = encode({"answer": f"{person} ({national_id}) holds POL-77."})
    status, answer = reply(handler(response_event(200, body), CONTEXT))
    assert status == 200
    assert answer == {"answer": "Jane Doe (12345678903) holds POL-77."}


@pytest.mark.parametrize(
    "body",
    [
        encode("not json"),
        encode([1, 2]),
        encode({"mode": "scripted"}),
        encode({"prompt": 5}),
        "%%% not base64 %%%",
        None,
    ],
)
def test_bad_request_is_400_without_calling_agent(handler, body):
    status, error = reply(handler(request_event(body), CONTEXT))
    assert status == 400 and "error" in error


def test_unknown_mode_is_400(handler):
    status, _ = reply(handler(request_event(encode({"prompt": QUESTION, "mode": "x"})), CONTEXT))
    assert status == 400


def test_tokenization_failure_is_503_and_question_is_not_forwarded(caplog):
    vault = Vault(local_mac(b"k" * 32), BrokenStore())
    handler = make_handler(Tokenizer(Identifiers.load(), vault, lambda text: text))
    with caplog.at_level(logging.INFO):
        out = handler(request_event(encode({"prompt": QUESTION})), CONTEXT)
    assert set(out["http"]) == {"transformedGatewayResponse"}
    status, error = reply(out)
    assert (status, error) == (503, {"error": "tokenization unavailable"})
    assert "12345678903" not in caplog.text
    assert json.loads(caplog.records[0].getMessage())["error"] == "ConnectionError"


def test_detokenization_failure_is_502():
    vault = Vault(local_mac(b"k" * 32), BrokenStore())
    handler = make_handler(Tokenizer(Identifiers.load(), vault, lambda text: text))
    body = encode({"answer": "PERSON_0a1b2c3d-4e5f6a7b holds POL-77."})
    assert reply(handler(response_event(200, body), CONTEXT)) == (
        502,
        {"error": "answer unavailable"},
    )


@pytest.mark.parametrize(
    "status, body",
    [
        (500, encode({"answer": "PERSON_0a1b2c3d-4e5f6a7b"})),
        (200, None),
        (200, encode("plain text")),
        (200, encode({"result": "no answer field"})),
    ],
)
def test_other_responses_pass_unchanged(handler, status, body):
    out = handler(response_event(status, body), CONTEXT)
    assert out == {"interceptorOutputVersion": "1.0", "http": {}}


def test_logs_contain_no_plain_values(handler, vault, caplog):
    person = vault.tokenize("PERSON", "Jane Doe")
    with caplog.at_level(logging.INFO):
        handler(request_event(encode({"prompt": QUESTION})), CONTEXT)
        handler(response_event(200, encode({"answer": f"{person} holds POL-77."})), CONTEXT)
    assert "12345678903" not in caplog.text and "Jane Doe" not in caplog.text
    assert [json.loads(r.getMessage())["direction"] for r in caplog.records] == [
        "agent-request",
        "agent-response",
    ]
