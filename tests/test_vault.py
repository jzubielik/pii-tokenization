import re

import pytest

from piitoken.identifiers import Identifiers
from piitoken.vault import TOKEN, DynamoStore, MemoryStore, Vault, kms_mac, local_mac

KEY = b"k" * 32


@pytest.fixture
def vault():
    return Vault(local_mac(KEY), MemoryStore())


def test_same_value_same_token(vault):
    assert vault.tokenize("NAME", "Jane Doe") == vault.tokenize("NAME", "Jane Doe")


def test_token_depends_on_value_kind_and_key(vault):
    a = vault.tokenize("NAME", "Jane Doe")
    assert a != vault.tokenize("NAME", "John Roe")
    assert a != vault.tokenize("ADDRESS", "Jane Doe")
    assert a != Vault(local_mac(b"x" * 32), MemoryStore()).tokenize("NAME", "Jane Doe")


def test_token_format(vault):
    token = vault.tokenize("NATIONAL_ID", "12345678903")
    assert re.fullmatch(r"NATIONAL_ID_[0-9a-f]{8}-[0-9a-f]{8}", token)
    assert TOKEN.fullmatch(token)


def test_no_token_matches_fallback_pattern(vault):
    tokens = [vault.tokenize("NATIONAL_ID", f"{i:011d}") for i in range(10_000)]
    assert not [t for t in tokens if re.search(r"[0-9]{11}", t)]


def test_the_identifier_patterns_leave_every_token_as_it_is(vault):
    """Also a token whose digest has eleven decimal digits around its hyphen."""
    ids = Identifiers.load()
    tokens = [vault.tokenize("NAME", f"{i}") for i in range(20_000)]
    tokens += ["NAME_abcde123-45678903", "NAME_12345678-90123456", "NAME_a1234567-8903bcde"]
    texts = [f"who is {token}?" for token in tokens]
    assert [text for text in texts if ids.replace(text, lambda *_: "<ID>") != text] == []


def test_detokenize_restores_known_and_keeps_unknown(vault):
    token = vault.tokenize("NAME", "Jane Doe")
    unknown = "NAME_00000000-00000000"
    assert vault.detokenize(f"{token} and {unknown}.") == f"Jane Doe and {unknown}."


class FakeTable:
    def __init__(self, items):
        self.items = items

    def put_item(self, Item):
        self.items[Item["token"]] = Item


class FakeResource:
    """Answers the first BatchGetItem with one key left unprocessed, as DynamoDB may."""

    def __init__(self):
        self.items = {}
        self.calls = 0

    def Table(self, name):
        return FakeTable(self.items)

    def batch_get_item(self, RequestItems):
        self.calls += 1
        [(name, request)] = RequestItems.items()
        keys = request["Keys"]
        served, rest = (keys[:-1], keys[-1:]) if self.calls == 1 else (keys, [])
        found = [self.items[k["token"]] for k in served if k["token"] in self.items]
        unprocessed = {name: {"Keys": rest}} if rest else {}
        return {"Responses": {name: found}, "UnprocessedKeys": unprocessed}


def test_dynamo_store_retries_unprocessed_keys():
    resource = FakeResource()
    vault = Vault(local_mac(KEY), DynamoStore(resource, "vault"))
    a = vault.tokenize("NAME", "Jane Doe")
    b = vault.tokenize("ADDRESS", "12 Example Street")
    assert vault.detokenize(f"{a} / {b}") == "Jane Doe / 12 Example Street"
    assert resource.calls == 2


class FakeKms:
    def __init__(self) -> None:
        self.calls: list[dict] = []

    def generate_mac(self, **kwargs) -> dict:
        self.calls.append(kwargs)
        return {"Mac": local_mac(KEY)(kwargs["Message"])}


def test_kms_mac_sends_kind_and_value_to_the_key():
    kms = FakeKms()
    token = Vault(kms_mac(kms, "key-arn"), MemoryStore()).tokenize("NAME", "Jane Doe")
    assert kms.calls == [
        {"KeyId": "key-arn", "Message": b"NAME:Jane Doe", "MacAlgorithm": "HMAC_SHA_256"}
    ]
    assert token == Vault(local_mac(KEY), MemoryStore()).tokenize("NAME", "Jane Doe")
