"""The HMAC key of the vault index: its kind in KMS, and who computed a MAC with it
(scripts/verify_key.py). The second test waits for CloudTrail, up to 15 minutes."""

from __future__ import annotations

from collections.abc import Callable

import pytest

from acceptance.conftest import Environment
from acceptance.support import Asked
from scripts.verify_key import (
    caller_failures,
    hmac_key_arn,
    key_failures,
    key_metadata,
    recent_callers,
)


@pytest.fixture(scope="module")
def key_arn(environment: Environment) -> str:
    return hmac_key_arn(environment.session, environment.name)


def test_hmac_key_is_enabled_hmac_256(environment: Environment, key_arn: str) -> None:
    assert key_failures(key_metadata(environment.session, key_arn)) == []


def test_only_tokenizer_and_eraser_generate_mac(
    environment: Environment,
    key_arn: str,
    scripted_run: Asked,
    record_property: Callable[[str, object], None],
) -> None:
    assert scripted_run.status == 200
    tokenizer = environment.names.resource("tokenizer")
    eraser = environment.names.resource("eraser")
    found = recent_callers(environment.session, key_arn, tokenizer)
    record_property("generateMacByCaller", dict(found))
    assert caller_failures(found, tokenizer, eraser) == []
