import hashlib
import hmac
import random
import re
import secrets
import time
import unicodedata
from collections.abc import Callable
from typing import Any, NamedTuple, Protocol

# 96 random bits in three 8-character groups: a run of hex digits can never reach the 11 digits
# the NATIONAL_ID pattern [0-9]{11} matches, and no stretch of whole groups has 11 digits.
TOKEN = re.compile(r"\b[A-Z][A-Z_]*_[0-9a-f]{8}-[0-9a-f]{8}-[0-9a-f]{8}\b")
# Index entries share the vault table's key with tokens; TOKEN never matches one, so detokenize
# cannot be asked for an index entry.
INDEX = "mac:"
ATTEMPTS = 3
# Both entries carry expiresAt, the vault table's TTL attribute (seconds since the epoch). The
# defaults are the environment's (infra/retention.py); the tokenizer receives the configured ones.
EXPIRES_AT = "expiresAt"
PREVIOUS = "previous"
VAULT_RETENTION = 30 * 86400
REISSUE_WINDOW = 7 * 86400 + 28800
# An expired entry holds its value until TTL deletes it, "typically within a few days" and
# without a stated limit (DynamoDB Developer Guide, "Using time to live (TTL) in DynamoDB"). The
# index entry lists an earlier token for this long after its expiry, so an erasure deletes it.
KEPT_AFTER_EXPIRY = 30 * 86400
# TransactWriteItems takes 100 actions: the index entry, the bound token and the earlier ones.
MAX_PREVIOUS = 98
# BatchGetItem returns the keys it did not read (throttling, an internal failure); a retry at
# once meets the same throttling (DynamoDB Developer Guide, "Batch operations and error
# handling"). The wait before retry n is random up to READ_WAIT * 2**(n - 1) seconds.
READ_ATTEMPTS = 5
READ_WAIT = 0.05


def listed_tokens(retention: int, reissue_window: int) -> int:
    """The most earlier tokens an index entry can list: a token is reissued no sooner than
    retention - reissue_window after it was issued, and is listed until KEPT_AFTER_EXPIRY after
    its expiry."""
    return (retention + KEPT_AFTER_EXPIRY) // (retention - reissue_window) + 1


PHONE_SEPARATORS = re.compile(r"[\s().\-/]")
# The parts of an answer a client may fetch or follow when it renders the answer: a Markdown
# image or link with its destination, a reference definition, an HTML tag, a URL with a scheme,
# a www. or mailto: address. The agent has no task that needs one, so each is replaced with a
# notice of fixed text (docs/threat-model.md): an instruction in a tool result could otherwise
# send data to another host through it.
LINK = re.compile(
    # Every image: "![" starts one whatever follows, a destination or a reference.
    r"(?P<image>!\[(?:[^\]\n]*\](?:\(\S*|\[[^\]\n]*\])?)?)"
    r"|\[(?P<label>[^\[\]\n]*)\]\(\S*"
    # A destination whose label is not a plain bracket pair.
    r"|(?P<destination>\]\(\S*)"
    r"|(?P<markup><[A-Za-z/!][^>]*>)"
    # A reference definition wherever "]:" stands (in a quote or a list item, after a label
    # that spans lines or holds an escape), when its destination, on the same line or the
    # next, can name a host: it starts with a scheme, or holds "/" or "\" (a browser reads
    # "\" as "/"), or a character reference, which can stand for ":" or "/". "]:" before
    # any other text stays.
    r"|(?:\[[^\[\]\n]*)?\][ \t]*:[ \t]*(?:(?:\r\n?|\n)[ \t>*+\-0-9.)]*)?"
    r"(?=\S*[/\\]|\S*&[#A-Za-z0-9]+;|<?[A-Za-z][A-Za-z0-9+.-]*:\S)[^\r\n]*"
    r"|[A-Za-z][A-Za-z0-9+.-]*://\S*"
    r"|\bwww\.\S*"
    r"|\bmailto:\S*"
)
IMAGE_REMOVED = "[image removed]"
LINK_REMOVED = "[link removed]"
MARKUP_REMOVED = "[markup removed]"


def without_links(text: str) -> tuple[str, int]:
    """The text with every link (LINK) replaced by a notice, and the number replaced. A Markdown
    link keeps its label, which is text the reader was meant to see."""

    def notice(m: re.Match[str]) -> str:
        if m["image"]:
            return IMAGE_REMOVED
        if m["markup"]:
            return MARKUP_REMOVED
        if m["destination"]:
            return f" {LINK_REMOVED}"
        label = (m["label"] or "").strip()
        return f"{label} {LINK_REMOVED}" if label else LINK_REMOVED

    return LINK.subn(notice, text)


WORD = re.compile(r"\w")


def token_kind(token: str) -> str:
    return token.rsplit("_", 1)[0]


def set_apart(left: str, new: str, right: str) -> str:
    """new written between the character left and the character right, with a space wherever a
    word character of new would touch one of theirs: TOKEN needs a word boundary on both sides,
    so a token glued to a word would be neither restored nor kept out of the identifier search."""
    before = " " if left and new and WORD.match(left) and WORD.match(new[0]) else ""
    after = " " if right and new and WORD.match(right) and WORD.match(new[-1]) else ""
    return before + new + after


def normalize(kind: str, value: str) -> str:
    """The form under which spellings of one value find one token. Only changes that cannot make
    two different values equal: Unicode composition, white space, letter case (lower(), not
    casefold(), which would equate Strauß and Strauss) and, in a phone number, separators. No
    removal of diacritics, no country code, no expansion of abbreviations. A run that failed a
    check digit (INVALID_KIND) is digits in any grouping, as a phone number is."""
    text = " ".join(unicodedata.normalize("NFC", value).split()).lower()
    if kind == "PHONE" or kind.startswith("INVALID_"):
        text = PHONE_SEPARATORS.sub("", text)
    return text


class TokenTaken(Exception):
    """The drawn token is already issued for another value."""


class VaultReadIncomplete(Exception):
    """DynamoDB left keys unread in every attempt: no text is restored from a part of its
    values."""


class VaultWriteCancelled(Exception):
    """DynamoDB cancelled the write for a reason other than a taken token or a bound value.
    Carries the reason codes only: a reason's message may quote an item."""

    def __init__(self, reasons: list[str]):
        super().__init__(f"transaction cancelled: {', '.join(reasons)}")
        self.reasons = reasons


class ErasureInterrupted(Exception):
    """The entries of the value changed between the read and the delete in every attempt.
    Nothing was deleted by the last attempt; the erasure is to be run again."""


class Entry(NamedTuple):
    """An index entry: the token bound to it, its expiry (0 when it has none) and the earlier
    tokens of the value whose entries may still exist, each with its expiry."""

    token: str
    expires_at: int
    previous: dict[str, int]


class Store(Protocol):
    def find(self, index: str) -> Entry | None: ...

    def add(
        self, index: str, token: str, kind: str, value: str, expires_at: int,
        replacing: str | None = None, previous: dict[str, int] | None = None,
    ) -> bool:  # fmt: skip
        """Binds the index entry to a new token holding the value, both or neither, to expire at
        expires_at, with the earlier tokens previous. The index entry must be unbound, or still
        bound to replacing: False otherwise. TokenTaken when the token is."""

    def get_many(self, tokens: set[str], now: int) -> dict[str, str]:
        """The values of the tokens whose entries expire after now."""

    def remove(self, index: str, bound: str, tokens: list[str]) -> bool:
        """Deletes the index entry and the entries of the tokens, all or none. The index entry
        must be absent or still bound to bound: False otherwise, and nothing is deleted. A
        token without an entry is no error."""


class MemoryStore:
    def __init__(self) -> None:
        # token: (kind, value, expires_at); index: ("ref", token, expires_at)
        self.items: dict[str, tuple[str, str, int]] = {}
        self.previous: dict[str, dict[str, int]] = {}

    def find(self, index: str) -> Entry | None:
        found = self.items.get(index)
        return Entry(found[1], found[2], self.previous.get(index, {})) if found else None

    def add(
        self, index: str, token: str, kind: str, value: str, expires_at: int,
        replacing: str | None = None, previous: dict[str, int] | None = None,
    ) -> bool:  # fmt: skip
        if index in self.items and (replacing is None or self.items[index][1] != replacing):
            return False
        if token in self.items:
            raise TokenTaken(token)
        self.items[token] = (kind, value, expires_at)
        self.items[index] = ("ref", token, expires_at)
        self.previous[index] = dict(previous or {})
        return True

    def remove(self, index: str, bound: str, tokens: list[str]) -> bool:
        if index in self.items and self.items[index][1] != bound:
            return False
        for key in (index, *tokens):
            self.items.pop(key, None)
        self.previous.pop(index, None)
        return True

    def get_many(self, tokens: set[str], now: int) -> dict[str, str]:
        return {
            t: self.items[t][1]
            for t in tokens
            if t in self.items and not t.startswith(INDEX) and self.items[t][2] > now
        }


class DynamoStore:
    BATCH = 100  # BatchGetItem limit

    def __init__(self, resource: Any, table_name: str) -> None:
        self.resource = resource
        self.client = resource.meta.client
        self.table = resource.Table(table_name)
        self.table_name = table_name

    def find(self, index: str) -> Entry | None:
        # Consistent: an index entry written by a concurrent call a moment ago is found.
        item = self.table.get_item(Key={"token": index}, ConsistentRead=True).get("Item")
        if not item:
            return None
        previous = {t: int(e) for t, e in item.get(PREVIOUS, {}).items()}
        return Entry(item["ref"], int(item.get(EXPIRES_AT, 0)), previous)

    def add(
        self, index: str, token: str, kind: str, value: str, expires_at: int,
        replacing: str | None = None, previous: dict[str, int] | None = None,
    ) -> bool:  # fmt: skip
        # Python values: the client of a resource serializes them itself, and would turn
        # values already in the DynamoDB format ({"S": ...}) into maps.
        def put(item: dict[str, str], replaces: str | None = None) -> dict[str, Any]:
            put: dict[str, Any] = {
                "TableName": self.table_name,
                "Item": {**item, EXPIRES_AT: expires_at},
                "ConditionExpression": "attribute_not_exists(#k)",
                "ExpressionAttributeNames": {"#k": "token"},
            }
            if replaces:
                put["ConditionExpression"] += " OR #r = :old"
                put["ExpressionAttributeNames"]["#r"] = "ref"
                put["ExpressionAttributeValues"] = {":old": replaces}
            return {"Put": put}

        index_put = put({"token": index, "ref": token}, replacing)
        if previous:
            index_put["Put"]["Item"][PREVIOUS] = dict(previous)
        try:
            self.client.transact_write_items(
                TransactItems=[put({"token": token, "kind": kind, "value": value}), index_put]
            )
        except self.client.exceptions.TransactionCanceledException as cancelled:
            codes = [r.get("Code") for r in cancelled.response.get("CancellationReasons", [])]
            if codes[1:2] in (["ConditionalCheckFailed"], ["TransactionConflict"]):
                return False
            if codes[:1] == ["ConditionalCheckFailed"]:
                raise TokenTaken(token) from None
            raise VaultWriteCancelled([str(c) for c in codes]) from None
        return True

    def get_many(self, tokens: set[str], now: int) -> dict[str, str]:
        found: dict[str, str] = {}
        keys = [{"token": t} for t in sorted(tokens)]
        for i in range(0, len(keys), self.BATCH):
            # Consistent, as find: a token written a moment ago is read, not left in the text.
            batch = {"Keys": keys[i : i + self.BATCH], "ConsistentRead": True}
            request = {self.table_name: batch}
            for attempt in range(READ_ATTEMPTS):
                if attempt:
                    # A spread of waits between concurrent readers, no secret.
                    time.sleep(random.uniform(0, READ_WAIT * 2 ** (attempt - 1)))  # noqa: S311
                response = self.resource.batch_get_item(RequestItems=request)
                for item in response["Responses"].get(self.table_name, []):
                    # TTL deletes an expired item within days; until then it is still read.
                    if int(item.get(EXPIRES_AT, 0)) > now:
                        found[item["token"]] = item["value"]
                request = response.get("UnprocessedKeys") or {}
                if not request:
                    break
            else:
                raise VaultReadIncomplete
        return found

    def remove(self, index: str, bound: str, tokens: list[str]) -> bool:
        # Each Delete of a transaction is authorized as a DeleteItem on its own key. No item is
        # asked back, neither on success nor on a failed condition: the eraser's role is
        # denied a delete that returns one (infra/stacks/vault.py).
        def delete(key: str) -> dict[str, Any]:
            return {"TableName": self.table_name, "Key": {"token": key}}

        unchanged = {
            "ConditionExpression": "attribute_not_exists(#k) OR #r = :bound",
            "ExpressionAttributeNames": {"#k": "token", "#r": "ref"},
            "ExpressionAttributeValues": {":bound": bound},
        }
        try:
            self.client.transact_write_items(
                TransactItems=[
                    {"Delete": {**delete(index), **unchanged}},
                    *({"Delete": delete(token)} for token in tokens),
                ]
            )
        except self.client.exceptions.TransactionCanceledException as cancelled:
            codes = [r.get("Code") for r in cancelled.response.get("CancellationReasons", [])]
            # A reissue that finished (the condition) or is in progress (a conflict on any
            # entry): the index entry is read again.
            if codes[:1] == ["ConditionalCheckFailed"] or "TransactionConflict" in codes:
                return False
            raise VaultWriteCancelled([str(c) for c in codes]) from None
        return True


Mac = Callable[[bytes], bytes]


def index_of(mac: Mac, kind: str, value: str) -> str:
    """The key of the index entry of a value: the MAC of its kind and normalized form."""
    return INDEX + mac(f"{kind}:{normalize(kind, value)}".encode()).hex()


def erase(mac: Mac, store: Store, kind: str, value: str, now: int) -> int | None:
    """Deletes every entry that holds the value of the kind (erase_index)."""
    return erase_index(store, index_of(mac, kind, value), now)


def erase_index(store: Store, index: str, now: int) -> int | None:
    """Deletes the index entry, the token bound to it and the earlier tokens the index lists.
    Reads no value. The number of tokens that could still be restored at now; None when the
    vault holds no index entry.

    The delete applies only while the index entry names the token that was read: a token
    reissued in between has an entry the read did not list, so the entry is read again
    (DynamoDB Developer Guide, "Optimistic locking with version number"). ErasureInterrupted
    after ATTEMPTS."""
    for _ in range(ATTEMPTS):
        found = store.find(index)
        if not found:
            return None
        tokens = {found.token: found.expires_at, **found.previous}
        if store.remove(index, found.token, list(tokens)):
            return sum(expiry > now for expiry in tokens.values())
    raise ErasureInterrupted


def local_mac(key: bytes) -> Mac:
    """HMAC-SHA256 computed in process; for tests and local runs, where no KMS key exists."""
    return lambda message: hmac.new(key, message, hashlib.sha256).digest()


def kms_mac(client: Any, key_id: str) -> Mac:
    """HMAC-SHA256 computed by KMS with an HMAC_256 key; the key material never leaves KMS."""

    def mac(message: bytes) -> bytes:
        answer = client.generate_mac(KeyId=key_id, Message=message, MacAlgorithm="HMAC_SHA_256")
        computed: bytes = answer["Mac"]
        return computed

    return mac


class Vault:
    def __init__(
        self,
        mac: Mac,
        store: Store,
        retention: int = VAULT_RETENTION,
        reissue_window: int = REISSUE_WINDOW,
        now: Callable[[], float] = time.time,
    ) -> None:
        self._mac = mac
        self.store = store
        self.retention = retention
        self.reissue_window = reissue_window
        self._now = now

    def tokenize(self, kind: str, value: str) -> str:
        """The token issued for the value of the kind, or a new random one. The MAC finds an issued
        token and is no part of it. The MAC is of the normalized value; a token keeps the spelling
        it was issued for. Both entries expire retention seconds after they are written. A token is
        returned only while more than the reissue window is left, the time a Memory event written
        now can still hold it; otherwise a new token replaces it in the index, and the old one
        restores until it expires and stays listed in the index entry until KEPT_AFTER_EXPIRY after
        that."""
        index = self.index(kind, value)
        for _ in range(ATTEMPTS):
            now = int(self._now())
            found = self.store.find(index)
            if found and found.expires_at - now > self.reissue_window:
                return found.token
            digits = secrets.token_hex(12)
            token = f"{kind}_{digits[:8]}-{digits[8:16]}-{digits[16:]}"
            # The index entry lists the earlier tokens whose entries may still exist, so an
            # erasure finds every entry that holds the value.
            previous = {}
            if found:
                kept = now - KEPT_AFTER_EXPIRY
                previous = {t: e for t, e in found.previous.items() if e > kept}
                if found.expires_at > kept:
                    previous[found.token] = found.expires_at
            expires_at = now + self.retention
            replacing = found.token if found else None
            try:
                if self.store.add(index, token, kind, value, expires_at, replacing, previous):
                    return token
            except TokenTaken:
                continue
        raise RuntimeError("no token could be issued")

    def index(self, kind: str, value: str) -> str:
        return index_of(self._mac, kind, value)

    def detokenize(self, text: str) -> str:
        """Replace tokens with their values; a token absent from the store, or expired, stays
        as is."""
        return self.restored(text)[0]

    def restored(self, text: str) -> tuple[str, list[str]]:
        """The text of detokenize and the tokens replaced in it, one for each replacement: a
        token that stayed as is was not restored and is not among them."""
        found = TOKEN.findall(text)
        if not found:
            return text, []
        values = self.store.get_many(set(found), int(self._now()))
        replaced = [token for token in found if token in values]
        return TOKEN.sub(lambda m: values.get(m.group(), m.group()), text), replaced
