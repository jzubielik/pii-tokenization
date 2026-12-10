import hashlib
import hmac
import re
import secrets
import unicodedata
from collections.abc import Callable
from typing import Protocol

# 96 random bits in three 8-character groups: a run of hex digits can never reach the 11 digits
# the fallback pattern [0-9]{11} matches, and no stretch of whole groups has 11 digits.
TOKEN = re.compile(r"\b[A-Z][A-Z_]*_[0-9a-f]{8}-[0-9a-f]{8}-[0-9a-f]{8}\b")
# Index entries share the table's key with tokens; TOKEN never matches one, so detokenize
# cannot be asked for an index entry.
INDEX = "mac:"
ATTEMPTS = 3
PHONE_SEPARATORS = re.compile(r"[\s().\-/]")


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
    removal of diacritics, no country code, no expansion of abbreviations."""
    text = " ".join(unicodedata.normalize("NFC", value).split()).lower()
    if kind == "PHONE":
        text = PHONE_SEPARATORS.sub("", text)
    return text


class TokenTaken(Exception):
    """The drawn token is already issued for another value."""


class Store(Protocol):
    def find(self, index: str) -> str | None:
        """The token bound to an index entry."""

    def add(self, index: str, token: str, kind: str, value: str) -> bool:
        """Binds the index entry to a new token holding the value, both or neither. False when
        the index entry is already bound; TokenTaken when the token is."""

    def get_many(self, tokens: set[str]) -> dict[str, str]: ...


class MemoryStore:
    def __init__(self) -> None:
        self.items: dict[str, tuple[str, str]] = {}

    def find(self, index: str) -> str | None:
        found = self.items.get(index)
        return found[1] if found else None

    def add(self, index: str, token: str, kind: str, value: str) -> bool:
        if index in self.items:
            return False
        if token in self.items:
            raise TokenTaken(token)
        self.items[token] = (kind, value)
        self.items[index] = ("ref", token)
        return True

    def get_many(self, tokens: set[str]) -> dict[str, str]:
        return {t: self.items[t][1] for t in tokens if t in self.items and not t.startswith(INDEX)}


class DynamoStore:
    BATCH = 100  # BatchGetItem limit

    def __init__(self, resource, table_name: str) -> None:
        self.resource = resource
        self.client = resource.meta.client
        self.table = resource.Table(table_name)
        self.table_name = table_name

    def find(self, index: str) -> str | None:
        # Consistent: an index entry written by a concurrent call a moment ago is found.
        item = self.table.get_item(Key={"token": index}, ConsistentRead=True).get("Item")
        return item["ref"] if item else None

    def add(self, index: str, token: str, kind: str, value: str) -> bool:
        def put(item: dict[str, str]) -> dict:
            return {
                "Put": {
                    "TableName": self.table_name,
                    "Item": {k: {"S": v} for k, v in item.items()},
                    "ConditionExpression": "attribute_not_exists(#k)",
                    "ExpressionAttributeNames": {"#k": "token"},
                }
            }

        try:
            self.client.transact_write_items(
                TransactItems=[
                    put({"token": token, "kind": kind, "value": value}),
                    put({"token": index, "ref": token}),
                ]
            )
        except self.client.exceptions.TransactionCanceledException as cancelled:
            codes = [r.get("Code") for r in cancelled.response.get("CancellationReasons", [])]
            if codes[1:2] in (["ConditionalCheckFailed"], ["TransactionConflict"]):
                return False
            if codes[:1] == ["ConditionalCheckFailed"]:
                raise TokenTaken(token) from None
            raise
        return True

    def get_many(self, tokens: set[str]) -> dict[str, str]:
        found: dict[str, str] = {}
        keys = [{"token": t} for t in sorted(tokens)]
        for i in range(0, len(keys), self.BATCH):
            request = {self.table_name: {"Keys": keys[i : i + self.BATCH]}}
            while request:
                response = self.resource.batch_get_item(RequestItems=request)
                for item in response["Responses"].get(self.table_name, []):
                    found[item["token"]] = item["value"]
                request = response.get("UnprocessedKeys") or {}
        return found


Mac = Callable[[bytes], bytes]


def local_mac(key: bytes) -> Mac:
    """HMAC-SHA256 computed in process; for tests, where no KMS key exists."""
    return lambda message: hmac.new(key, message, hashlib.sha256).digest()


def kms_mac(client, key_id: str) -> Mac:
    """HMAC-SHA256 computed by KMS with an HMAC_256 key; the key material never leaves KMS."""

    def mac(message: bytes) -> bytes:
        return client.generate_mac(KeyId=key_id, Message=message, MacAlgorithm="HMAC_SHA_256")[
            "Mac"
        ]

    return mac


class Vault:
    def __init__(self, mac: Mac, store: Store) -> None:
        self._mac = mac
        self.store = store

    def tokenize(self, kind: str, value: str) -> str:
        """The token issued for the value of the kind, or a new random one. The MAC finds an
        issued token and is no part of it. The MAC is of the normalized value; the vault keeps
        the spelling seen first."""
        index = INDEX + self._mac(f"{kind}:{normalize(kind, value)}".encode()).hex()
        for _ in range(ATTEMPTS):
            found = self.store.find(index)
            if found:
                return found
            digits = secrets.token_hex(12)
            token = f"{kind}_{digits[:8]}-{digits[8:16]}-{digits[16:]}"
            try:
                if self.store.add(index, token, kind, value):
                    return token
            except TokenTaken:
                continue
        raise RuntimeError("no token could be issued")

    def detokenize(self, text: str) -> str:
        """Replace tokens with their values; a token absent from the store stays as is."""
        tokens = set(TOKEN.findall(text))
        if not tokens:
            return text
        values = self.store.get_many(tokens)
        return TOKEN.sub(lambda m: values.get(m.group(), m.group()), text)
