"""Erasure of a person's data (docs/adr/0004-vault-retention-and-erasure.md; docs/runbook.md,
section 18.2), as pii-token-<env>-eraser, which only the profile of the eraser's principals may
assume. The test deletes the vault entries of the example's name, which a question to the agent
creates: it runs after the tests of the environment, and the next question creates them again."""

from __future__ import annotations

import time
from collections.abc import Callable

import pytest

from acceptance.conftest import Environment
from piitoken.vault import DynamoStore, erase, kms_mac
from scripts.verify_key import hmac_key_arn

pytestmark = pytest.mark.erasure

KIND, VALUE = "NAME", "Jane Doe"


def test_erase_removes_entries_then_reports_no_entry(
    environment: Environment, record_property: Callable[[str, object], None]
) -> None:
    eraser = environment.role("eraser")
    mac = kms_mac(eraser.client("kms"), hmac_key_arn(environment.session, environment.name))
    store = DynamoStore(eraser.resource("dynamodb"), environment.names.resource("vault"))
    restorable = erase(mac, store, KIND, VALUE, int(time.time()))
    record_property("tokensRestorableBefore", restorable)
    assert restorable, "no live entry of the example's name: a question to the agent creates it"
    assert erase(mac, store, KIND, VALUE, int(time.time())) is None
