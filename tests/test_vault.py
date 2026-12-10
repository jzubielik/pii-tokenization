import re

import pytest

from piitoken.identifiers import Identifiers
from piitoken.vault import (
    TOKEN,
    DynamoStore,
    MemoryStore,
    TokenTaken,
    Vault,
    kms_mac,
    local_mac,
    token_kind,
)

KEY = b"k" * 32


@pytest.fixture
def vault():
    return Vault(local_mac(KEY), MemoryStore())


def test_same_value_same_token(vault):
    assert vault.tokenize("NAME", "Jane Doe") == vault.tokenize("NAME", "Jane Doe")


@pytest.mark.parametrize(
    ("kind", "first", "second"),
    [
        ("NAME", "Jane Doe", "JANE DOE"),
        ("NAME", "Jane  Doe", " Jane\tDoe "),
        ("NAME", "Zoë Roe", "Zoë Roe"),
        ("ADDRESS", "12 Example Street", "12 example  street"),
        ("EMAIL", "Jane.Doe@Example.com", "jane.doe@example.com"),
        ("PHONE", "+1 202-555-0143", "+12025550143"),
        ("PHONE", "(202) 555.0143", "202/555 0143"),
    ],
)
def test_spellings_of_one_value_share_a_token(vault, kind, first, second):
    assert vault.tokenize(kind, first) == vault.tokenize(kind, second)


@pytest.mark.parametrize(
    ("kind", "first", "second"),
    [
        ("PHONE", "202 555 0143", "+1 202 555 0143"),
        ("NAME", "Zoe Roe", "Zoë Roe"),
        ("NAME", "Strauss", "Strauß"),
        ("EMAIL", "janedoe@example.com", "jane.doe@example.com"),
        ("EMAIL", "jane@example.com", "jane+claims@example.com"),
        ("ADDRESS", "12 Example St.", "12 Example Street"),
        ("NAME", "Jane Doe", "JaneDoe"),
    ],
)
def test_spellings_that_may_be_different_values_keep_their_own_tokens(vault, kind, first, second):
    assert vault.tokenize(kind, first) != vault.tokenize(kind, second)


def test_a_token_restores_the_spelling_seen_first(vault):
    token = vault.tokenize("NAME", "JANE DOE")
    assert vault.tokenize("NAME", "Jane Doe") == token
    assert vault.detokenize(token) == "JANE DOE"


def test_each_value_and_kind_gets_its_own_token(vault):
    a = vault.tokenize("NAME", "Jane Doe")
    assert a != vault.tokenize("NAME", "John Roe")
    assert a != vault.tokenize("ADDRESS", "Jane Doe")


def test_a_token_is_random_and_carries_nothing_of_the_mac():
    """Two vaults with the same key and empty stores give different tokens for one value: the
    MAC only finds the token already issued."""
    first = Vault(local_mac(KEY), MemoryStore()).tokenize("NAME", "Jane Doe")
    second = Vault(local_mac(KEY), MemoryStore()).tokenize("NAME", "Jane Doe")
    assert first != second
    digest = local_mac(KEY)(b"NAME:jane doe").hex()
    assert first.split("_")[-1].replace("-", "") not in digest


def test_restoring_a_token_needs_no_mac_key():
    store = MemoryStore()
    token = Vault(local_mac(KEY), store).tokenize("NAME", "Jane Doe")
    assert Vault(local_mac(b"x" * 32), store).detokenize(token) == "Jane Doe"


def test_token_format(vault):
    token = vault.tokenize("NATIONAL_ID", "12345678903")
    assert re.fullmatch(r"NATIONAL_ID_[0-9a-f]{8}-[0-9a-f]{8}-[0-9a-f]{8}", token)
    assert TOKEN.fullmatch(token)
    assert token_kind(token) == "NATIONAL_ID"


def test_the_index_holds_no_value_and_no_index_entry_looks_like_a_token(vault):
    vault.tokenize("NAME", "Jane Doe")
    index = {k: v for k, v in vault.store.items.items() if not TOKEN.fullmatch(k)}
    assert len(index) == 1
    assert "Jane Doe" not in str(index)


def test_a_drawn_token_that_is_taken_is_drawn_again(monkeypatch):
    store = MemoryStore()
    store.items["NAME_00000000-00000000-00000000"] = ("NAME", "John Roe")
    draws = iter(["000000000000000000000000", "0123456789abcdef01234567"])
    monkeypatch.setattr("piitoken.vault.secrets.token_hex", lambda n: next(draws))
    token = Vault(local_mac(KEY), store).tokenize("NAME", "Jane Doe")
    assert token == "NAME_01234567-89abcdef-01234567"
    assert store.get_many({"NAME_00000000-00000000-00000000"}) == {
        "NAME_00000000-00000000-00000000": "John Roe"
    }


def test_a_value_bound_meanwhile_by_another_call_gets_that_token():
    class Racing(MemoryStore):
        """Another call binds the value between this call's lookup and its write."""

        def find(self, index):
            found = super().find(index)
            if found is None and not self.raced:
                self.raced = True
                super().add(index, "NAME_aaaaaaaa-bbbbbbbb-cccccccc", "NAME", "Jane Doe")
                return None
            return found

    store = Racing()
    store.raced = False
    assert Vault(local_mac(KEY), store).tokenize("NAME", "Jane Doe") == (
        "NAME_aaaaaaaa-bbbbbbbb-cccccccc"
    )
    assert len(store.items) == 2


def test_a_store_that_always_refuses_stops_the_tokenization(monkeypatch):
    class Full(MemoryStore):
        def add(self, index, token, kind, value):
            raise TokenTaken(token)

    with pytest.raises(RuntimeError):
        Vault(local_mac(KEY), Full()).tokenize("NAME", "Jane Doe")


def test_no_token_matches_fallback_pattern(vault):
    tokens = [vault.tokenize("NATIONAL_ID", f"{i:011d}") for i in range(10_000)]
    assert not [t for t in tokens if re.search(r"[0-9]{11}", t)]


def test_the_identifier_patterns_leave_every_token_as_it_is(vault):
    """Also a token whose digest has eleven decimal digits around its hyphen."""
    ids = Identifiers.load()
    tokens = [vault.tokenize("NAME", f"{i}") for i in range(20_000)]
    tokens += [
        "NAME_abcde123-45678903-abcdef12",
        "NAME_12345678-90123456-78901234",
        "NAME_a1234567-8903bcde-12345678",
    ]
    texts = [f"who is {token}?" for token in tokens]
    assert [text for text in texts if ids.replace(text, lambda *_: "<ID>") != text] == []


def test_detokenize_restores_known_and_keeps_unknown(vault):
    token = vault.tokenize("NAME", "Jane Doe")
    unknown = "NAME_00000000-00000000-00000000"
    assert vault.detokenize(f"{token} and {unknown}.") == f"Jane Doe and {unknown}."


class Cancelled(Exception):
    def __init__(self, codes):
        self.response = {"CancellationReasons": [{"Code": c} for c in codes]}


class FakeClient:
    """TransactWriteItems with conditions, in the client's attribute-value form."""

    def __init__(self, items):
        self.items = items
        self.requests = []
        self.exceptions = type("Exceptions", (), {"TransactionCanceledException": Cancelled})

    def transact_write_items(self, TransactItems):
        self.requests.append(TransactItems)
        puts = [t["Put"] for t in TransactItems]
        codes = [
            "ConditionalCheckFailed" if p["Item"]["token"]["S"] in self.items else "None"
            for p in puts
        ]
        if "ConditionalCheckFailed" in codes:
            raise Cancelled(codes)
        for p in puts:
            self.items[p["Item"]["token"]["S"]] = {k: v["S"] for k, v in p["Item"].items()}


class FakeTable:
    def __init__(self, items):
        self.items = items
        self.reads = []

    def get_item(self, Key, ConsistentRead):
        self.reads.append(ConsistentRead)
        found = self.items.get(Key["token"])
        return {"Item": found} if found else {}


class FakeResource:
    """Answers the first BatchGetItem with one key left unprocessed, as DynamoDB may."""

    def __init__(self):
        self.items = {}
        self.calls = 0
        self.client = FakeClient(self.items)
        self.meta = type("Meta", (), {"client": self.client})
        self.table = FakeTable(self.items)

    def Table(self, name):
        return self.table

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


def test_dynamo_store_writes_the_token_and_its_index_together_and_only_once():
    resource = FakeResource()
    vault = Vault(local_mac(KEY), DynamoStore(resource, "vault"))
    token = vault.tokenize("NAME", "Jane Doe")
    assert vault.tokenize("NAME", "Jane Doe") == token
    [request] = resource.client.requests
    assert [t["Put"]["ConditionExpression"] for t in request] == [
        "attribute_not_exists(#k)",
        "attribute_not_exists(#k)",
    ]
    assert {t["Put"]["TableName"] for t in request} == {"vault"}
    assert resource.table.reads == [True, True]
    index = next(v for k, v in resource.items.items() if k != token)
    assert set(index) == {"token", "ref"} and index["ref"] == token


def test_dynamo_store_tells_a_taken_token_from_a_bound_value():
    resource = FakeResource()
    store = DynamoStore(resource, "vault")
    assert store.add("mac:1", "NAME_a", "NAME", "Jane Doe") is True
    with pytest.raises(TokenTaken):
        store.add("mac:2", "NAME_a", "NAME", "John Roe")
    assert store.add("mac:1", "NAME_b", "NAME", "Jane Doe") is False
    assert store.find("mac:1") == "NAME_a"


def test_dynamo_store_passes_on_other_cancellations():
    resource = FakeResource()

    def throttled(TransactItems):
        raise Cancelled(["ThrottlingError", "None"])

    resource.client.transact_write_items = throttled
    with pytest.raises(Cancelled):
        DynamoStore(resource, "vault").add("mac:1", "NAME_a", "NAME", "Jane Doe")


class FakeKms:
    def __init__(self) -> None:
        self.calls: list[dict] = []

    def generate_mac(self, **kwargs) -> dict:
        self.calls.append(kwargs)
        return {"Mac": local_mac(KEY)(kwargs["Message"])}


def test_kms_mac_sends_kind_and_normalized_value_to_the_key():
    kms = FakeKms()
    store = MemoryStore()
    token = Vault(kms_mac(kms, "key-arn"), store).tokenize("NAME", "Jane Doe")
    assert kms.calls == [
        {"KeyId": "key-arn", "Message": b"NAME:jane doe", "MacAlgorithm": "HMAC_SHA_256"}
    ]
    assert Vault(local_mac(KEY), store).tokenize("NAME", "Jane Doe") == token
