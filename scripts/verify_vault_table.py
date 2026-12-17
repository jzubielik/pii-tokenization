"""Two properties of the vault table on an account (ADR 0004): the table deletes expired
entries by the attribute the tokenizer writes, and DynamoDB answers a writer whose index entry
another writer bound first in the form DynamoStore reads.

The vault table accepts new entries from the tokenizer's role only, so the writers are tried on a
table of the test's own with the same partition key, deleted afterwards. No two writers run at once:
the late writer is a second write with what the first writer has made out of date.

The functions are called by the acceptance tests (acceptance/test_vault_table.py).
"""

from __future__ import annotations

import time
from typing import Any

from infra.naming import PROJECT, Names
from piitoken.vault import EXPIRES_AT, DynamoStore, TokenTaken
from scripts.probe_support import Cleanup

INDEX = "mac:late-writer-test"
KIND, VALUE = "NAME", "Late Writer"
FIRST, LATE, STALE, NEXT = (f"NAME_{n:08x}-00000000-00000000" for n in range(1, 5))
EXPECTED_TTL = {"status": "ENABLED", "attribute": EXPIRES_AT}
EXPECTED_WRITERS = {
    "first": True,
    "late": False,
    "lateWithStaleToken": False,
    "replacingCurrentToken": True,
    "takenTokenRefused": True,
    "indexToken": NEXT,
    "tokensOfLateWriters": [],
}


def ttl(session: Any, table: str) -> dict[str, Any]:
    found = session.client("dynamodb").describe_time_to_live(TableName=table)
    description = found["TimeToLiveDescription"]
    return {
        "status": description["TimeToLiveStatus"],
        "attribute": description.get("AttributeName"),
    }


def late_writers(session: Any, names: Names) -> dict[str, Any]:
    """What DynamoStore.add returns to each writer of one value, on a table of this account."""
    client = session.client("dynamodb")
    table = names.resource("vault-writers-test")
    with Cleanup() as cleanup:
        client.create_table(
            TableName=table,
            AttributeDefinitions=[{"AttributeName": "token", "AttributeType": "S"}],
            KeySchema=[{"AttributeName": "token", "KeyType": "HASH"}],
            BillingMode="PAY_PER_REQUEST",
            Tags=[{"Key": "project", "Value": PROJECT}, {"Key": "env", "Value": names.env}],
        )
        cleanup.add(f"table {table}", lambda: client.delete_table(TableName=table))
        client.get_waiter("table_exists").wait(TableName=table)
        store = DynamoStore(session.resource("dynamodb"), table)
        expires_at = int(time.time()) + 3600

        def add(index: str, token: str, replacing: str | None = None) -> bool:
            return store.add(index, token, KIND, VALUE, expires_at, replacing)

        found: dict[str, Any] = {
            "first": add(INDEX, FIRST),
            "late": add(INDEX, LATE),
            "lateWithStaleToken": add(INDEX, STALE, replacing=LATE),
            "replacingCurrentToken": add(INDEX, NEXT, replacing=FIRST),
        }
        try:
            add("mac:another-value", FIRST)
            found["takenTokenRefused"] = False
        except TokenTaken:
            found["takenTokenRefused"] = True
        entry = store.find(INDEX)
        found["indexToken"] = entry.token if entry else None
        found["tokensOfLateWriters"] = sorted(store.get_many({LATE, STALE}, 0))
    return found
