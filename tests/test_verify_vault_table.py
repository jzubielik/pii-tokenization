from types import SimpleNamespace

import pytest

from infra.naming import PROJECT, Names
from piitoken.vault import EXPIRES_AT, MemoryStore
from scripts import verify_vault_table
from scripts.verify_vault_table import EXPECTED_TTL, EXPECTED_WRITERS, late_writers, ttl

NAMES = Names("dev", "123456789012", "us-east-2", "")
TABLE = "pii-token-dev-vault-writers-test"


class Account:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []

    def client(self, service: str) -> SimpleNamespace:
        def call(name: str):
            return lambda **arguments: self.calls.append((name, arguments))

        waiter = SimpleNamespace(wait=call("wait"))
        return SimpleNamespace(
            create_table=call("create_table"),
            delete_table=call("delete_table"),
            get_waiter=lambda name: waiter,
        )

    def resource(self, service: str) -> str:
        return service


def test_ttl_is_the_status_and_the_attribute_of_the_table():
    description = {"TimeToLiveStatus": "ENABLED", "AttributeName": EXPIRES_AT}
    dynamodb = SimpleNamespace(
        describe_time_to_live=lambda TableName: {"TimeToLiveDescription": description}  # noqa: N803
    )
    assert ttl(SimpleNamespace(client=lambda service: dynamodb), "table") == EXPECTED_TTL


def test_a_table_without_ttl_has_no_attribute():
    dynamodb = SimpleNamespace(
        describe_time_to_live=lambda TableName: {  # noqa: N803
            "TimeToLiveDescription": {"TimeToLiveStatus": "DISABLED"}
        }
    )
    found = ttl(SimpleNamespace(client=lambda service: dynamodb), "table")
    assert found == {"status": "DISABLED", "attribute": None}


def test_the_writers_are_tried_on_a_table_with_the_key_of_the_vault_deleted_afterwards(
    monkeypatch,
):
    store = MemoryStore()
    monkeypatch.setattr(verify_vault_table, "DynamoStore", lambda resource, table: store)
    account = Account()
    assert late_writers(account, NAMES) == EXPECTED_WRITERS
    (name, created), *_, (last, deleted) = account.calls
    assert name == "create_table"
    assert created["TableName"] == TABLE
    assert created["KeySchema"] == [{"AttributeName": "token", "KeyType": "HASH"}]
    assert {"Key": "project", "Value": PROJECT} in created["Tags"]
    assert {"Key": "env", "Value": "dev"} in created["Tags"]
    assert (last, deleted) == ("delete_table", {"TableName": TABLE})


def test_the_table_is_deleted_when_a_write_fails(monkeypatch):
    def refuse(resource, table):
        raise RuntimeError("no table")

    monkeypatch.setattr(verify_vault_table, "DynamoStore", refuse)
    account = Account()
    with pytest.raises(RuntimeError):
        late_writers(account, NAMES)
    assert account.calls[-1] == ("delete_table", {"TableName": TABLE})
