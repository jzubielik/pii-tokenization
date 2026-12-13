"""The interceptor's log record counts the calls to KMS and to the detector and their time."""

import json
import logging

import pytest

from infra.config import REQUIRED_GROUP
from lambdas.interceptor import CALLS, TOKENIZE, Calls, make_handler
from piitoken.identifiers import Identifiers
from piitoken.tokenizer import Tokenizer
from piitoken.vault import MemoryStore, Vault, local_mac
from tests.test_interceptor import CONTEXT, PLAIN, FakeGuardrail, claim_response


def test_a_meter_counts_each_call_and_adds_up_its_time():
    ticks = iter([0.0, 0.004, 1.0, 1.0061])
    calls = Calls(clock=lambda: next(ticks))
    double = calls.measured("kms", lambda n: n * 2)
    assert [double(1), double(2)] == [2, 4]
    assert calls.fields() == {"kmsCalls": 2, "kmsMs": 10}


def test_a_failed_call_is_counted_too():
    calls = Calls()

    def fail(_: str) -> str:
        raise RuntimeError("ThrottlingException")

    with pytest.raises(RuntimeError):
        calls.measured("detector", fail)("text")
    assert calls.fields()["detectorCalls"] == 1


def test_a_meter_without_calls_adds_no_field():
    assert Calls().fields() == {}


def records(caplog) -> list[dict]:
    return [json.loads(r.getMessage()) for r in caplog.records]


def test_the_log_record_holds_the_calls_of_its_own_invocation_only(caplog):
    vault = Vault(CALLS.measured("kms", local_mac(b"k" * 32)), MemoryStore())
    detector = CALLS.measured("detector", FakeGuardrail())
    handler = make_handler(Tokenizer(Identifiers.load(), vault, detector), REQUIRED_GROUP, TOKENIZE)
    with caplog.at_level(logging.INFO):
        handler(claim_response(), CONTEXT)
        handler(claim_response(), CONTEXT)
    first, second = records(caplog)
    assert first["kmsCalls"] == second["kmsCalls"] > 0
    assert first["detectorCalls"] == second["detectorCalls"] == 1
    assert {"kmsMs", "detectorMs"} <= set(first)
    assert not [v for v in PLAIN if v in caplog.text]
