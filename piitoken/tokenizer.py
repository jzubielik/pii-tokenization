import json
from collections.abc import Callable
from typing import Any

from piitoken.identifiers import Identifiers
from piitoken.vault import TOKEN, Vault


class Tokenizer:
    """Walks a JSON document, replacing sensitive values with tokens or tokens with values.

    Strings that hold JSON (an MCP tool result carries its payload as text) are parsed and
    walked too, so field names inside them still apply.
    """

    def __init__(
        self,
        identifiers: Identifiers,
        vault: Vault,
        mask_free_text: Callable[[str], str],
    ) -> None:
        self.identifiers = identifiers
        self.vault = vault
        self.mask_free_text = mask_free_text

    def tokenize(self, node: Any) -> tuple[Any, int]:
        count = [0]
        return self._tokenize(node, None, count, False), count[0]

    def detokenize(self, node: Any) -> tuple[Any, int]:
        count = [0]
        return self._walk(node, lambda text: self._detokenize_text(text, count)), count[0]

    def _tokenize(self, node: Any, field: str | None, count: list[int], free: bool) -> Any:
        # A free-text field makes everything below it free text, through objects, lists and
        # strings that hold JSON: only fields with a kind of their own are exempt.
        free = free or field in self.identifiers.free_text_fields
        if isinstance(node, dict):
            return {k: self._tokenize(v, k, count, free) for k, v in node.items()}
        if isinstance(node, list):
            return [self._tokenize(v, field, count, free) for v in node]
        if not isinstance(node, str):
            return node
        kind = self.identifiers.field_kind(field) if field else None
        if kind:
            count[0] += 1
            return self.vault.tokenize(kind, node)
        parsed = _parse_json(node)
        if parsed is not None:
            return json.dumps(self._tokenize(parsed, None, count, free), ensure_ascii=False)

        def substitute(kind: str, value: str) -> str:
            count[0] += 1
            return self.vault.tokenize(kind, value)

        if not free:
            return self.identifiers.replace(node, substitute)
        # Valid identifiers become tokens before the guardrail sees the text; the guardrail then
        # masks the rest (a phone number keeps its {PHONE} marker), and the second pass masks
        # any identifier-shaped run the guardrail left.
        text = self.identifiers.replace(node, substitute, mask_invalid=False)
        return self.identifiers.replace(self.mask_free_text(text), substitute)

    def _detokenize_text(self, text: str, count: list[int]) -> str:
        count[0] += len(TOKEN.findall(text))
        return self.vault.detokenize(text)

    def _walk(self, node: Any, on_text: Callable[[str], str]) -> Any:
        if isinstance(node, dict):
            return {k: self._walk(v, on_text) for k, v in node.items()}
        if isinstance(node, list):
            return [self._walk(v, on_text) for v in node]
        if isinstance(node, str):
            parsed = _parse_json(node)
            if parsed is not None:
                return json.dumps(self._walk(parsed, on_text), ensure_ascii=False)
            return on_text(node)
        return node


def _parse_json(text: str) -> Any:
    if text[:1] not in "{[":
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None
