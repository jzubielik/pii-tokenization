import io
import time

import pytest

from infra.naming import names
from infra.retention import DAY
from infra.stacks.backup import RETENTION_DAYS
from piitoken.identifiers import Identifiers
from piitoken.vault import ErasureInterrupted, MemoryStore, Vault, local_mac
from scripts.erase import (
    REGISTER_SECONDS,
    DynamoRegister,
    checked_kind,
    erase_recorded,
    erase_spellings,
    hmac_key_arn,
    main,
    read_value,
    replay,
)


def test_only_a_kind_a_token_can_have_is_accepted():
    kinds = Identifiers.load().kinds()
    assert checked_kind("NAME", kinds) == "NAME"
    with pytest.raises(SystemExit, match="KIND must be one of"):
        checked_kind("name", kinds)
    with pytest.raises(SystemExit):
        checked_kind("", kinds)


def test_the_value_is_the_whole_input_without_its_final_line_break():
    assert read_value(io.StringIO("Jane Doe\n"), interactive=False) == "Jane Doe"
    assert read_value(io.StringIO(" 12 Example Street "), interactive=False) == (
        " 12 Example Street "
    )
    for empty in ("", "\n", "  \n"):
        with pytest.raises(SystemExit, match="no value"):
            read_value(io.StringIO(empty), interactive=False)


def test_a_typed_value_is_not_echoed(monkeypatch):
    monkeypatch.setattr("scripts.erase.getpass.getpass", lambda prompt: "Jane Doe")
    assert read_value(io.StringIO("ignored"), interactive=True) == "Jane Doe"


class FakeCfn:
    def describe_stacks(self, StackName):
        assert StackName == "PiiToken-dev-Keys"
        return {"Stacks": [{"Outputs": [
            {"OutputKey": "VaultKeyArn", "OutputValue": "arn:vault"},
            {"OutputKey": "HmacKeyArn", "OutputValue": "arn:hmac"},
        ]}]}  # fmt: skip


def test_the_hmac_key_comes_from_the_keys_stack():
    n = names("dev", "111122223333", "us-east-2", "abcdef12", "test")
    assert hmac_key_arn(FakeCfn(), n) == "arn:hmac"


class MemoryRegister:
    def __init__(self) -> None:
        self.recorded: list[str] = []

    def record(self, index: str, now: int) -> None:
        self.recorded.append(index)

    def indexes(self) -> list[str]:
        return list(self.recorded)


NOW = 1_800_000_000


def restored_copy(store: MemoryStore) -> MemoryStore:
    """The store as a restore from a recovery point taken now would return it."""
    copy = MemoryStore()
    copy.items, copy.previous = dict(store.items), {k: dict(v) for k, v in store.previous.items()}
    return copy


def test_a_replay_deletes_what_a_restore_returned_and_keeps_the_rest():
    vault = Vault(local_mac(b"k" * 32), MemoryStore())
    jane, john = vault.tokenize("NAME", "Jane Doe"), vault.tokenize("NAME", "John Roe")
    backup = restored_copy(vault.store)
    register, now = MemoryRegister(), int(time.time())
    assert erase_recorded(register, vault.store, vault.index("NAME", "Jane Doe"), now) == 1
    restored = Vault(local_mac(b"k" * 32), backup)
    assert restored.detokenize(jane) == "Jane Doe"
    assert replay(register, restored.store, now) == (1, 1, [])
    assert restored.detokenize(f"{jane} {john}") == f"{jane} John Roe"
    # Nothing left to delete: the key stays recorded, and a second replay finds no entry.
    assert replay(register, restored.store, now) == (1, 0, [])


def test_a_national_id_entered_in_groups_erases_the_digits_that_free_text_stored():
    """The free-text search stores an identifier written in groups as its digits
    (piitoken/identifiers.py), while the runbook asks for the spelling in the person's data."""
    vault = Vault(local_mac(b"k" * 32), MemoryStore())
    token = vault.tokenize("NATIONAL_ID", "44051401359")
    register = MemoryRegister()
    erased = erase_spellings(
        register, vault.store, local_mac(b"k" * 32), Identifiers.load(), "NATIONAL_ID",
        "440514 01359", NOW,
    )  # fmt: skip
    assert erased == 1
    assert vault.detokenize(token) == token
    assert register.recorded == [
        vault.index("NATIONAL_ID", "440514 01359"),
        vault.index("NATIONAL_ID", "44051401359"),
    ]


def test_a_value_with_no_entry_under_any_spelling_reports_none():
    vault = Vault(local_mac(b"k" * 32), MemoryStore())
    erased = erase_spellings(
        MemoryRegister(), vault.store, local_mac(b"k" * 32), Identifiers.load(), "NAME",
        "Jane Doe", NOW,
    )  # fmt: skip
    assert erased is None


def test_an_erasure_is_recorded_before_the_delete_also_when_the_vault_holds_no_entry():
    calls: list[str] = []
    register, store = MemoryRegister(), MemoryStore()
    register.record = lambda index, now: calls.append(f"record {index}")
    store.find = lambda index: calls.append(f"find {index}")
    assert erase_recorded(register, store, "mac:ab", NOW) is None
    assert calls == ["record mac:ab", "find mac:ab"]


def test_a_replay_reports_the_keys_whose_entries_kept_changing():
    register = MemoryRegister()
    register.recorded = ["mac:ab", "mac:cd"]
    store = MemoryStore()

    def find(index):
        if index == "mac:cd":
            raise ErasureInterrupted
        return None

    store.find = find
    assert replay(register, store, NOW) == (2, 0, ["mac:cd"])


def test_a_register_entry_outlives_every_recovery_point_taken_before_the_erasure():
    assert REGISTER_SECONDS > RETENTION_DAYS * DAY


class FakeTable:
    def __init__(self, pages):
        self.pages, self.requests, self.items = pages, [], []

    def scan(self, **request):
        self.requests.append(dict(request))
        return self.pages[len(self.requests) - 1]

    def put_item(self, Item):
        self.items.append(Item)


class FakeResource:
    def __init__(self, table):
        self.table = table

    def Table(self, name):
        assert name == "pii-token-dev-erasures"
        return self.table


def test_the_register_reads_every_page_and_writes_no_value():
    table = FakeTable([
        {"Items": [{"index": "mac:ab"}], "LastEvaluatedKey": {"index": "mac:ab"}},
        {"Items": [{"index": "mac:cd"}]},
    ])  # fmt: skip
    register = DynamoRegister(FakeResource(table), "pii-token-dev-erasures")
    assert register.indexes() == ["mac:ab", "mac:cd"]
    assert table.requests[1]["ExclusiveStartKey"] == {"index": "mac:ab"}
    assert all(r["ConsistentRead"] for r in table.requests)
    register.record("mac:ab", NOW)
    assert table.items == [
        {"index": "mac:ab", "erasedAt": NOW, "expiresAt": NOW + REGISTER_SECONDS}
    ]


def test_an_unknown_command_does_nothing():
    with pytest.raises(SystemExit, match="unknown command"):
        main(["drop"])
