"""The vault table on the account (scripts/verify_vault_table.py, ADR 0004): expired entries
are deleted by the attribute the tokenizer writes, and DynamoDB answers a late writer of a value
in the form the store reads."""

from __future__ import annotations

from collections.abc import Callable

from acceptance.conftest import Environment
from scripts.verify_vault_table import EXPECTED_TTL, EXPECTED_WRITERS, late_writers, ttl


def test_vault_table_expires_entries_by_the_attribute_the_tokenizer_writes(
    environment: Environment,
) -> None:
    assert ttl(environment.session, environment.names.resource("vault")) == EXPECTED_TTL


def test_late_writer_of_a_value_is_told_and_leaves_no_token(
    environment: Environment, record_property: Callable[[str, object], None]
) -> None:
    found = late_writers(environment.session, environment.names)
    for name, value in found.items():
        record_property(name, value)
    assert found == EXPECTED_WRITERS
