import json
import re

import boto3
import pytest
from botocore import UNSIGNED
from botocore.awsrequest import AWSResponse
from botocore.config import Config

from piitoken.identifiers import Identifiers
from piitoken.vault import (
    INDEX,
    KEPT_AFTER_EXPIRY,
    TOKEN,
    DynamoStore,
    ErasureInterrupted,
    MemoryStore,
    TokenTaken,
    Vault,
    VaultReadIncomplete,
    VaultWriteCancelled,
    erase,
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
        ("INVALID_NATIONAL_ID", "123 456 789 01", "12345678901"),
        ("INVALID_NATIONAL_ID", "123-456-789-01", "123.456.789.01"),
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


DAY = 86400
RETENTION, WINDOW = 30 * DAY, 7 * DAY + 28800


class Clock:
    def __init__(self, now: int = 1_000_000_000) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def timed(store=None, clock=None) -> Vault:
    return Vault(local_mac(KEY), store or MemoryStore(), RETENTION, WINDOW, clock or Clock())


def test_both_entries_are_written_with_the_expiry_of_the_retention():
    clock = Clock()
    vault = timed(clock=clock)
    token = vault.tokenize("NAME", "Jane Doe")
    assert {entry[2] for entry in vault.store.items.values()} == {clock.now + RETENTION}
    assert vault.store.find(vault.index("NAME", "Jane Doe")) == (
        token,
        clock.now + RETENTION,
        {},
    )


def test_a_token_with_more_than_the_window_left_is_kept():
    clock = Clock()
    vault = timed(clock=clock)
    token = vault.tokenize("NAME", "Jane Doe")
    clock.now += RETENTION - WINDOW - 1
    assert vault.tokenize("NAME", "Jane Doe") == token


def test_a_token_with_less_than_the_window_left_is_reissued_and_the_old_one_lives_on():
    """A Memory event written now can hold the token for the whole window: a token that would
    expire before that is replaced for new text, and the old one still restores until it ends."""
    clock = Clock()
    vault = timed(clock=clock)
    old = vault.tokenize("NAME", "Jane Doe")
    clock.now += RETENTION - WINDOW
    new = vault.tokenize("NAME", "Jane Doe")
    assert new != old
    assert vault.tokenize("NAME", "Jane Doe") == new
    assert vault.detokenize(f"{old} {new}") == "Jane Doe Jane Doe"
    clock.now += WINDOW
    assert vault.detokenize(f"{old} {new}") == f"{old} Jane Doe"


def test_the_index_entry_keeps_an_earlier_token_until_ttl_has_had_time_to_delete_it():
    """An expired entry holds its value until TTL deletes it, so it stays listed for an erasure."""
    clock = Clock()
    vault = timed(clock=clock)
    first = vault.tokenize("NAME", "Jane Doe")
    clock.now += RETENTION - WINDOW
    second = vault.tokenize("NAME", "Jane Doe")
    clock.now += RETENTION - WINDOW
    third = vault.tokenize("NAME", "Jane Doe")
    entry = vault.store.find(vault.index("NAME", "Jane Doe"))
    assert vault.detokenize(first) == first  # expired
    assert entry.token == third and set(entry.previous) == {first, second}
    clock.now = entry.previous[first] + KEPT_AFTER_EXPIRY - WINDOW
    fourth = vault.tokenize("NAME", "Jane Doe")
    clock.now = entry.previous[first] + KEPT_AFTER_EXPIRY + RETENTION - WINDOW
    fifth = vault.tokenize("NAME", "Jane Doe")
    entry = vault.store.find(vault.index("NAME", "Jane Doe"))
    assert entry.token == fifth and first not in entry.previous
    assert {third, fourth} <= set(entry.previous) | {entry.token}


def erased(vault, clock, value="Jane Doe"):
    return erase(local_mac(KEY), vault.store, "NAME", value, clock.now)


def test_erasing_a_value_removes_every_token_of_it_and_its_index_entry():
    clock = Clock()
    vault = timed(clock=clock)
    first = vault.tokenize("NAME", "Jane Doe")
    clock.now += RETENTION - WINDOW
    second = vault.tokenize("NAME", "Jane Doe")
    other = vault.tokenize("NAME", "John Roe")
    # Any spelling the normalization joins finds the entries. The number is of the tokens that
    # could still be restored.
    assert erased(vault, clock, "JANE  DOE") == 2
    assert vault.detokenize(f"{first} {second} {other}") == f"{first} {second} John Roe"
    assert len(vault.store.items) == 2
    assert erased(vault, clock) is None


def test_erasing_removes_an_expired_token_and_does_not_count_it():
    clock = Clock()
    vault = timed(clock=clock)
    vault.tokenize("NAME", "Jane Doe")
    clock.now += RETENTION - WINDOW
    vault.tokenize("NAME", "Jane Doe")
    clock.now += WINDOW  # the first token expired; TTL has not deleted its entry
    assert len(vault.store.items) == 3
    assert erased(vault, clock) == 1
    assert vault.store.items == {}


def reissuing(vault, clock, times: int) -> list[str]:
    """The store reissues the value's token after each of the next reads of the index entry,
    as a question that arrives between an erasure's read and its delete does."""
    read, issued = vault.store.find, []

    def find(index):
        found = read(index)
        if len(issued) < times:
            vault.store.find = read
            clock.now += RETENTION - WINDOW
            issued.append(vault.tokenize("NAME", "Jane Doe"))
            vault.store.find = find
        return found

    vault.store.find = find
    return issued


def test_a_token_reissued_during_an_erasure_is_erased_too():
    clock = Clock()
    vault = timed(clock=clock)
    first = vault.tokenize("NAME", "Jane Doe")
    issued = reissuing(vault, clock, 1)
    assert erased(vault, clock) is not None
    assert issued and vault.detokenize(f"{first} {issued[0]}") == f"{first} {issued[0]}"
    assert vault.store.items == {}


def test_an_erasure_that_never_reads_a_stable_entry_deletes_nothing_and_says_so():
    clock = Clock()
    vault = timed(clock=clock)
    vault.tokenize("NAME", "Jane Doe")
    issued = reissuing(vault, clock, 99)
    with pytest.raises(ErasureInterrupted):
        erased(vault, clock)
    assert vault.detokenize(issued[-1]) == "Jane Doe"


def test_an_expired_entry_is_neither_restored_nor_found_before_ttl_removes_it():
    """TTL deletes an expired item within days; until then it can still be read."""
    clock = Clock()
    vault = timed(clock=clock)
    old = vault.tokenize("NAME", "Jane Doe")
    clock.now += RETENTION
    assert vault.detokenize(old) == old
    assert vault.tokenize("NAME", "Jane Doe") != old


def test_an_entry_without_an_expiry_counts_as_expired():
    store = MemoryStore()
    vault = timed(store)
    index = INDEX + local_mac(KEY)(b"NAME:jane doe").hex()
    store.items["NAME_00000000-00000000-00000000"] = ("NAME", "Jane Doe", 0)
    store.items[index] = ("ref", "NAME_00000000-00000000-00000000", 0)
    store.previous[index] = {}
    assert vault.detokenize("NAME_00000000-00000000-00000000") == "NAME_00000000-00000000-00000000"
    assert vault.tokenize("NAME", "Jane Doe") != "NAME_00000000-00000000-00000000"


def test_a_reissue_that_another_call_made_meanwhile_returns_its_token():
    class Racing(MemoryStore):
        """Another call replaces the index entry between this call's lookup and its write."""

        raced = False

        def add(self, index, token, kind, value, expires_at, replacing=None, previous=None):
            if replacing and not self.raced:
                self.raced = True
                super().add(index, "NAME_aaaaaaaa-bbbbbbbb-cccccccc", kind, value, expires_at,
                            replacing, previous)  # fmt: skip
            return super().add(index, token, kind, value, expires_at, replacing, previous)

    clock = Clock()
    vault = timed(Racing(), clock)
    vault.tokenize("NAME", "Jane Doe")
    clock.now += RETENTION - WINDOW
    assert vault.tokenize("NAME", "Jane Doe") == "NAME_aaaaaaaa-bbbbbbbb-cccccccc"


def test_a_drawn_token_that_is_taken_is_drawn_again(monkeypatch):
    store = MemoryStore()
    store.items["NAME_00000000-00000000-00000000"] = ("NAME", "John Roe", 2_000_000_000)
    draws = iter(["000000000000000000000000", "0123456789abcdef01234567"])
    monkeypatch.setattr("piitoken.vault.secrets.token_hex", lambda n: next(draws))
    token = Vault(local_mac(KEY), store).tokenize("NAME", "Jane Doe")
    assert token == "NAME_01234567-89abcdef-01234567"
    assert store.get_many({"NAME_00000000-00000000-00000000"}, 1) == {
        "NAME_00000000-00000000-00000000": "John Roe"
    }


def test_a_value_bound_meanwhile_by_another_call_gets_that_token():
    class Racing(MemoryStore):
        """Another call binds the value between this call's lookup and its write."""

        def find(self, index):
            found = super().find(index)
            if found is None and not self.raced:
                self.raced = True
                super().add(index, "NAME_aaaaaaaa-bbbbbbbb-cccccccc", "NAME", "Jane Doe",
                            2_000_000_000)  # fmt: skip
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
        def add(self, index, token, kind, value, expires_at, replacing=None, previous=None):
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
    """TransactWriteItems with conditions, given Python values as the client of a resource is
    (its wire format: test_dynamo_store_writes_attribute_values_in_the_dynamodb_format)."""

    def __init__(self, items):
        self.items = items
        self.requests = []
        self.exceptions = type("Exceptions", (), {"TransactionCanceledException": Cancelled})

    def allowed(self, put: dict) -> bool:
        """attribute_not_exists(#k), or that OR #r = :old for a reissue."""
        found = self.items.get(put["Item"]["token"])
        old = put.get("ExpressionAttributeValues", {}).get(":old")
        return found is None or (old is not None and found.get("ref") == old)

    def deletable(self, delete: dict) -> bool:
        """No condition, or attribute_not_exists(#k) OR #r = :bound."""
        found = self.items.get(delete["Key"]["token"])
        if "ConditionExpression" not in delete or found is None:
            return True
        return found.get("ref") == delete["ExpressionAttributeValues"][":bound"]

    def transact_write_items(self, TransactItems):
        self.requests.append(TransactItems)
        if all("Delete" in t for t in TransactItems):
            deletes = [t["Delete"] for t in TransactItems]
            codes = ["None" if self.deletable(d) else "ConditionalCheckFailed" for d in deletes]
            if "ConditionalCheckFailed" in codes:
                raise Cancelled(codes)
            for d in deletes:
                self.items.pop(d["Key"]["token"], None)
            return
        puts = [t["Put"] for t in TransactItems]
        codes = ["None" if self.allowed(p) else "ConditionalCheckFailed" for p in puts]
        if "ConditionalCheckFailed" in codes:
            raise Cancelled(codes)
        for p in puts:
            self.items[p["Item"]["token"]] = dict(p["Item"])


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
        self.unprocessed_calls = 1
        self.consistent = []
        self.client = FakeClient(self.items)
        self.meta = type("Meta", (), {"client": self.client})
        self.table = FakeTable(self.items)

    def Table(self, name):
        return self.table

    def batch_get_item(self, RequestItems):
        self.calls += 1
        [(name, request)] = RequestItems.items()
        self.consistent.append(request.get("ConsistentRead"))
        keys = request["Keys"]
        held = self.calls <= self.unprocessed_calls
        served, rest = (keys[:-1], keys[-1:]) if held else (keys, [])
        found = [self.items[k["token"]] for k in served if k["token"] in self.items]
        unprocessed = {name: {**request, "Keys": rest}} if rest else {}
        return {"Responses": {name: found}, "UnprocessedKeys": unprocessed}


def test_dynamo_store_retries_unprocessed_keys():
    resource = FakeResource()
    vault = Vault(local_mac(KEY), DynamoStore(resource, "vault"))
    a = vault.tokenize("NAME", "Jane Doe")
    b = vault.tokenize("ADDRESS", "12 Example Street")
    assert vault.detokenize(f"{a} / {b}") == "Jane Doe / 12 Example Street"
    assert resource.calls == 2


def test_dynamo_store_reads_tokens_consistently_in_every_attempt():
    resource = FakeResource()
    store = DynamoStore(resource, "vault")
    store.add("mac:1", "NAME_a", "NAME", "Jane Doe", 2_000)
    store.add("mac:2", "NAME_b", "NAME", "John Roe", 2_000)
    store.get_many({"NAME_a", "NAME_b"}, 1_000)
    assert resource.consistent == [True, True]


def test_dynamo_store_waits_longer_before_each_retry_of_unprocessed_keys(monkeypatch):
    waits = []
    monkeypatch.setattr("piitoken.vault.time.sleep", waits.append)
    monkeypatch.setattr("piitoken.vault.random.uniform", lambda low, high: high)
    resource = FakeResource()
    resource.unprocessed_calls = 3
    store = DynamoStore(resource, "vault")
    store.add("mac:1", "NAME_a", "NAME", "Jane Doe", 2_000)
    assert store.get_many({"NAME_a"}, 1_000) == {"NAME_a": "Jane Doe"}
    assert waits == [0.05, 0.1, 0.2]


def test_dynamo_store_stops_reading_keys_that_stay_unprocessed(monkeypatch):
    waits = []
    monkeypatch.setattr("piitoken.vault.time.sleep", waits.append)
    resource = FakeResource()
    resource.unprocessed_calls = 1_000
    store = DynamoStore(resource, "vault")
    store.add("mac:1", "NAME_a", "NAME", "Jane Doe", 2_000)
    with pytest.raises(VaultReadIncomplete):
        store.get_many({"NAME_a"}, 1_000)
    assert resource.calls == 5 and len(waits) == 4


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
    assert set(index) == {"token", "ref", "expiresAt"} and index["ref"] == token
    assert request[1]["Put"]["Item"]["expiresAt"] == index["expiresAt"]


def test_dynamo_store_tells_a_taken_token_from_a_bound_value():
    resource = FakeResource()
    store = DynamoStore(resource, "vault")
    assert store.add("mac:1", "NAME_a", "NAME", "Jane Doe", 2_000_000_000) is True
    with pytest.raises(TokenTaken):
        store.add("mac:2", "NAME_a", "NAME", "John Roe", 2_000_000_000)
    assert store.add("mac:1", "NAME_b", "NAME", "Jane Doe", 2_000_000_000) is False
    assert store.find("mac:1") == ("NAME_a", 2_000_000_000, {})


def test_dynamo_store_replaces_an_index_entry_only_while_it_holds_the_old_token():
    resource = FakeResource()
    store = DynamoStore(resource, "vault")
    store.add("mac:1", "NAME_a", "NAME", "Jane Doe", 1_000)
    earlier = {"NAME_a": 1_000}
    assert store.add("mac:1", "NAME_b", "NAME", "Jane Doe", 2_000, "NAME_c", earlier) is False
    assert store.add("mac:1", "NAME_b", "NAME", "Jane Doe", 2_000, "NAME_a", earlier) is True
    index = resource.client.requests[-1][1]["Put"]
    assert index["ConditionExpression"] == "attribute_not_exists(#k) OR #r = :old"
    assert index["ExpressionAttributeValues"] == {":old": "NAME_a"}
    assert index["Item"]["previous"] == {"NAME_a": 1_000}
    assert store.find("mac:1") == ("NAME_b", 2_000, {"NAME_a": 1_000})
    assert store.get_many({"NAME_a", "NAME_b"}, 1_500) == {"NAME_b": "Jane Doe"}


def test_dynamo_store_removes_the_entries_in_one_transaction():
    resource = FakeResource()
    store = DynamoStore(resource, "vault")
    store.add("mac:1", "NAME_a", "NAME", "Jane Doe", 2_000)
    assert store.remove("mac:1", "NAME_a", ["NAME_a", "NAME_gone"]) is True
    assert resource.items == {}
    index, *tokens = resource.client.requests[-1]
    assert index["Delete"]["ConditionExpression"] == "attribute_not_exists(#k) OR #r = :bound"
    assert index["Delete"]["ExpressionAttributeValues"] == {":bound": "NAME_a"}
    assert [list(t["Delete"]) for t in tokens] == [["TableName", "Key"], ["TableName", "Key"]]


def test_dynamo_store_removes_nothing_when_the_index_entry_names_another_token():
    resource = FakeResource()
    store = DynamoStore(resource, "vault")
    store.add("mac:1", "NAME_a", "NAME", "Jane Doe", 2_000)
    store.add("mac:1", "NAME_b", "NAME", "Jane Doe", 3_000, "NAME_a", {"NAME_a": 2_000})
    assert store.remove("mac:1", "NAME_a", ["NAME_a"]) is False
    assert set(resource.items) == {"mac:1", "NAME_a", "NAME_b"}
    assert store.remove("mac:1", "NAME_b", ["NAME_b", "NAME_a"]) is True
    assert store.remove("mac:1", "NAME_b", ["NAME_b", "NAME_a"]) is True  # already gone


CONFLICTS = [["TransactionConflict", "None"], ["None", "TransactionConflict"]]


@pytest.mark.parametrize("codes", CONFLICTS)
def test_dynamo_store_reports_a_conflicting_write_as_nothing_removed(codes):
    resource = FakeResource()

    def conflict(TransactItems):
        raise Cancelled(codes)

    resource.client.transact_write_items = conflict
    assert DynamoStore(resource, "vault").remove("mac:1", "NAME_a", ["NAME_a"]) is False


def test_dynamo_store_passes_on_another_cancellation_of_a_removal_with_its_codes_only():
    resource = FakeResource()

    def throttled(TransactItems):
        raise Cancelled(["ThrottlingError", "None"])

    resource.client.transact_write_items = throttled
    with pytest.raises(VaultWriteCancelled) as raised:
        DynamoStore(resource, "vault").remove("mac:1", "NAME_a", ["NAME_a"])
    assert raised.value.reasons == ["ThrottlingError", "None"]


def test_dynamo_store_passes_on_other_cancellations_with_their_codes_only():
    resource = FakeResource()

    def throttled(TransactItems):
        cancelled = Cancelled(["ThrottlingError", "None"])
        cancelled.response["CancellationReasons"][0]["Message"] = "Jane Doe"
        raise cancelled

    resource.client.transact_write_items = throttled
    with pytest.raises(VaultWriteCancelled) as raised:
        DynamoStore(resource, "vault").add("mac:1", "NAME_a", "NAME", "Jane Doe", 2_000_000_000)
    assert raised.value.reasons == ["ThrottlingError", "None"]
    assert "Jane Doe" not in str(raised.value)
    assert raised.value.__cause__ is None and raised.value.__suppress_context__


class _Body:
    def stream(self, **_):
        yield b"{}"


def sent_transactions(call) -> list[list[dict]]:
    """The TransactItems a real boto3 resource client puts on the wire (no network): the
    resource layer serializes Python values itself, so it must not be given attribute values
    in the DynamoDB format."""
    resource = boto3.Session(region_name="us-east-2").resource(
        "dynamodb", config=Config(signature_version=UNSIGNED)
    )
    sent = []

    def answer(request, **_):
        sent.append(json.loads(request.body)["TransactItems"])
        return AWSResponse(request.url, 200, {}, _Body())

    resource.meta.client.meta.events.register("before-send.dynamodb.TransactWriteItems", answer)
    call(DynamoStore(resource, "vault"))
    return sent


def test_dynamo_store_writes_attribute_values_in_the_dynamodb_format():
    [items] = sent_transactions(
        lambda s: s.add("mac:1", "NAME_b", "NAME", "Jane Doe", 2_000, "NAME_a", {"NAME_a": 1_000})
    )
    token, index = (t["Put"] for t in items)
    assert token["Item"] == {
        "token": {"S": "NAME_b"},
        "kind": {"S": "NAME"},
        "value": {"S": "Jane Doe"},
        "expiresAt": {"N": "2000"},
    }
    assert index["Item"] == {
        "token": {"S": "mac:1"},
        "ref": {"S": "NAME_b"},
        "expiresAt": {"N": "2000"},
        "previous": {"M": {"NAME_a": {"N": "1000"}}},
    }
    assert index["ExpressionAttributeValues"] == {":old": {"S": "NAME_a"}}


def test_dynamo_store_removes_keys_in_the_dynamodb_format():
    [items] = sent_transactions(lambda s: s.remove("mac:1", "NAME_a", ["NAME_a"]))
    assert [t["Delete"]["Key"] for t in items] == [
        {"token": {"S": "mac:1"}},
        {"token": {"S": "NAME_a"}},
    ]
    assert items[0]["Delete"]["ExpressionAttributeValues"] == {":bound": {"S": "NAME_a"}}
    assert all("ReturnValuesOnConditionCheckFailure" not in t["Delete"] for t in items)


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
