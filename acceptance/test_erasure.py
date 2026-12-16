"""Erasure of a person's data (docs/adr/0004-vault-retention-and-erasure.md,
docs/adr/0015-a-register-of-erasures-replayed-after-a-restore.md; docs/runbook.md, Erase a
person's data), as pii-token-<env>-eraser, which only the profile of the eraser's principals may
assume, through the functions of make erase and make erase-replay. The test records the index key of
the example's name in the register of erasures and deletes the name's vault entries, which a
question to the agent creates: it runs after the tests of the environment, and the next question
creates them again. The replay also deletes the entries of the other recorded erasures of the
environment, as make erase-replay does."""

from __future__ import annotations

import time
from collections.abc import Callable

import pytest

from acceptance.conftest import Environment
from piitoken.vault import DynamoStore, erase_index, index_of, kms_mac
from scripts.erase import DynamoRegister, erase_recorded, replay
from scripts.verify_key import hmac_key_arn

pytestmark = pytest.mark.erasure

KIND, VALUE = "NAME", "Jane Doe"


def test_erase_records_the_value_deletes_its_entries_and_replay_reads_the_register(
    environment: Environment, record_property: Callable[[str, object], None]
) -> None:
    eraser = environment.role("eraser")
    mac = kms_mac(eraser.client("kms"), hmac_key_arn(environment.session, environment.name))
    store = DynamoStore(eraser.resource("dynamodb"), environment.names.resource("vault"))
    register = DynamoRegister(eraser.resource("dynamodb"), environment.names.resource("erasures"))
    index = index_of(mac, KIND, VALUE)

    restorable = erase_recorded(register, store, index, int(time.time()))
    record_property("tokensRestorableBefore", restorable)
    assert restorable, "no live entry of the example's name: a question to the agent creates it"
    assert index in register.indexes()

    recorded, _, interrupted = replay(register, store, int(time.time()))
    record_property("recordedErasures", recorded)
    assert recorded >= 1 and not interrupted
    assert erase_index(store, index, int(time.time())) is None
