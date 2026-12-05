import hashlib
import hmac
import re
from typing import Protocol

# Two 8-character groups: a run of hex digits can never reach the 11 digits the
# fallback pattern [0-9]{11} matches.
TOKEN = re.compile(r"\b[A-Z][A-Z_]*_[0-9a-f]{8}-[0-9a-f]{8}\b")


class Store(Protocol):
    def put(self, token: str, kind: str, value: str) -> None: ...

    def get_many(self, tokens: set[str]) -> dict[str, str]: ...


class MemoryStore:
    def __init__(self) -> None:
        self.items: dict[str, tuple[str, str]] = {}

    def put(self, token: str, kind: str, value: str) -> None:
        self.items[token] = (kind, value)

    def get_many(self, tokens: set[str]) -> dict[str, str]:
        return {t: self.items[t][1] for t in tokens if t in self.items}


class DynamoStore:
    BATCH = 100  # BatchGetItem limit

    def __init__(self, resource, table_name: str) -> None:
        self.resource = resource
        self.table = resource.Table(table_name)
        self.table_name = table_name

    def put(self, token: str, kind: str, value: str) -> None:
        self.table.put_item(Item={"token": token, "kind": kind, "value": value})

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


class Vault:
    def __init__(self, key: bytes, store: Store) -> None:
        self._key = key
        self.store = store

    def tokenize(self, kind: str, value: str) -> str:
        mac = hmac.new(self._key, f"{kind}:{value}".encode(), hashlib.sha256).hexdigest()
        token = f"{kind}_{mac[:8]}-{mac[8:16]}"
        self.store.put(token, kind, value)
        return token

    def detokenize(self, text: str) -> str:
        """Replace tokens with their values; a token absent from the store stays as is."""
        tokens = set(TOKEN.findall(text))
        if not tokens:
            return text
        values = self.store.get_many(tokens)
        return TOKEN.sub(lambda m: values.get(m.group(), m.group()), text)
