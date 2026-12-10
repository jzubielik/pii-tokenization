import json
import re
from collections.abc import Callable
from typing import Any

from piitoken.identifiers import Identifiers
from piitoken.vault import TOKEN, Vault, set_apart, token_kind

TOKEN_SPLIT = re.compile(f"({TOKEN.pattern})")


# The parts of an MCP tools/call answer (measured on the gateway): anything else stops the answer.
ANSWER = {"jsonrpc", "id", "result", "error"}
RESULT = {"content", "isError", "structuredContent"}
BLOCK = {"type", "text"}
ERROR = {"code", "message"}
# The gateway's messages for arguments that do not fit a tool's input schema (measured). An
# error text is never passed on: what these find is checked against the tool's own fields and
# the JSON type names, and the answer is built from those.
MISSING = re.compile(r"Missing required field\(s\): (.+)")
QUOTED = re.compile(r"'([^']*)'")
WRONG_TYPE = re.compile(r"Field '/([^']*)' has invalid type: (\w+) found, (\w+) expected")
JSON_TYPES = {"string", "number", "integer", "boolean", "object", "array", "null"}
PROTOCOL_ERROR = "Tool call failed."
# The gateway's words for a call the policy engine refused. The agent is told that much, in
# fixed words: a denial is no fault to retry, and the checks of the rules look for it.
DENIAL = "policy enforcement"
POLICY_DENIED = "Tool call denied by policy enforcement."


def describe_error(text: str, fields: set[str], kinds: set[str]) -> dict:
    """What an agent learns from a failed call: the category, and for arguments that do not
    fit which of the tool's fields are at fault, so it can correct the call. fields are the
    names in the tool's input schema, kinds the configured kinds of token.

    The text is the gateway's message, or the answer of the request interceptor, which the
    gateway hands to the response interceptor like any other (measured). Either way nothing is
    copied: each part is kept only if it is one of the fields, kinds or JSON type names."""
    stated = _parse_json(text)
    if isinstance(stated, dict):
        return _restated(stated, fields, kinds)
    missing = [
        name for line in MISSING.findall(text) for name in QUOTED.findall(line) if name in fields
    ]
    invalid = [
        {"field": path, "expected": expected, "found": found}
        for path, found, expected in WRONG_TYPE.findall(text)
        if set(path.split("/")) <= fields and {found, expected} <= JSON_TYPES
    ]
    return _invalid_arguments({"missing": missing, "invalid": invalid})


def _restated(stated: dict, fields: set[str], kinds: set[str]) -> dict:
    """A structured error rebuilt from its parts that are fields and kinds."""
    if stated.get("error") != "invalid_arguments":
        return {"error": "tool_failed"}
    parts: dict[str, Any] = {}
    for key in ("allowed", "missing"):
        if isinstance(stated.get(key), list):
            parts[key] = [name for name in stated[key] if isinstance(name, str) and name in fields]
    refused = stated.get("token_not_accepted")
    if isinstance(refused, list):
        parts["token_not_accepted"] = [
            {"field": item["field"],
             "accepts": [kind for kind in item.get("accepts", []) if kind in kinds]}
            for item in refused
            if isinstance(item, dict) and item.get("field") in fields
            and isinstance(item.get("accepts", []), list)
        ]  # fmt: skip
    # The fields a tool takes are worth stating even when it takes none.
    return _invalid_arguments(parts, keep=("allowed",) if "allowed" in parts else ())


def _invalid_arguments(parts: dict, keep: tuple[str, ...] = ()) -> dict:
    stated = {key: value for key, value in parts.items() if value or key in keep}
    return {"error": "invalid_arguments", **stated} if stated else {"error": "tool_failed"}


class ArgumentsRefused(ValueError):
    """A call's arguments are not passed on to the tool. reason is the answer for the agent,
    made of the tool's field names and the configured kinds only."""

    def __init__(self, reason: dict) -> None:
        super().__init__(reason["error"])
        self.reason = reason


class Tokenizer:
    """Replaces sensitive values with tokens in what a tool returns, and tokens with values in
    what a tool is called with.

    A tool's data is JSON. Every field in it is on one of three lists (identifiers.json): a
    field with a kind becomes a token of that kind, with everything below it; a free-text field
    goes through the guardrail, with everything below it that has no kind of its own; a plain
    field passes. A field on no list stops the result, and so does a text or a number that is
    under no field at all: neither is known to hold no personal data. Strings that hold JSON
    are parsed and walked by the same rules.
    """

    def __init__(
        self,
        identifiers: Identifiers,
        vault: Vault,
        mask_free_text: Callable[[str], str],
        find_pii: Callable[[str], list[tuple[str, str]]] = lambda text: [],
    ) -> None:
        self.identifiers = identifiers
        self.vault = vault
        self.mask_free_text = mask_free_text
        self.find_pii = find_pii

    def tokenize(self, node: Any) -> tuple[Any, int]:
        """A tool's data, an object or a list."""
        count = [0]
        return self._data(node, None, count), count[0]

    def tokenize_tool_result(self, answer: Any, fields: set[str]) -> tuple[dict, int]:
        """A tools/call answer of the gateway. A result's text must be a JSON object or list
        and is tokenized as the tool's data. The text of a failed call (isError, or a JSON-RPC
        error) is no data with fields and can quote an argument, which the request interceptor
        restored to its value: it is replaced by describe_error, fields being the names in the
        tool's input schema. Any part that is not one of the expected ones raises: the caller
        withholds the answer."""
        count = [0]
        if not isinstance(answer, dict) or not set(answer) <= ANSWER:
            raise ValueError("unexpected answer")
        new = dict(answer)
        if "error" in answer:
            error = answer["error"]
            if not isinstance(error, dict) or not set(error) <= ERROR:
                raise ValueError("unexpected error")
            denied = DENIAL in str(error.get("message", ""))
            new["error"] = {**error, "message": POLICY_DENIED if denied else PROTOCOL_ERROR}
        if "result" in answer:
            new["result"] = self._result(answer["result"], fields, count)
        return new, count[0]

    def _result(self, result: Any, fields: set[str], count: list[int]) -> dict:
        if not isinstance(result, dict) or not set(result) <= RESULT:
            raise ValueError("unexpected result")
        failed = result.get("isError") is True
        blocks = result.get("content", [])
        if not isinstance(blocks, list):
            raise ValueError("unexpected content")
        new = dict(result)
        new["content"] = [self._block(block, failed, fields, count) for block in blocks]
        if "structuredContent" in result:
            new["structuredContent"] = self._data(result["structuredContent"], None, count)
        return new

    def _block(self, block: Any, failed: bool, fields: set[str], count: list[int]) -> dict:
        if not isinstance(block, dict) or set(block) != BLOCK or block["type"] != "text":
            raise ValueError("unexpected content block")
        text = block["text"]
        if not isinstance(text, str):
            raise ValueError("unexpected text")
        if failed:
            # A failed call carries no data of the tool: the gateway wraps what the tool
            # returns as a result that is no error.
            kinds = self.identifiers.kinds()
            return {"type": "text", "text": json.dumps(describe_error(text, fields, kinds))}
        data = _parse_json(text)
        if data is None:
            raise ValueError("the result is not a JSON object or list")
        return {"type": "text", "text": self._dump(data, None, count)}

    def tokenize_question(self, text: str) -> tuple[str, int]:
        """A user's question: valid identifiers and every fragment find_pii reports (kind, text)
        become tokens, so the answer can carry the values back. A reported fragment that is not
        in the question cannot be replaced: that stops the question."""
        count = [0]
        substitute = self._substitute(count)
        text = source = self.identifiers.replace(text, substitute, mask_invalid=False)
        # Longest first: a fragment inside a longer one is covered by the longer one's token.
        for kind, match in sorted(set(self.find_pii(source)), key=lambda found: -len(found[1])):
            if not match or match not in source:
                raise ValueError("a detected fragment is not in the question")
            # Text between tokens only: a token is never rewritten. A part's neighbours at its
            # edges are the tokens around it.
            parts = TOKEN_SPLIT.split(text)
            for i in range(0, len(parts), 2):
                if match in parts[i]:
                    token = substitute(kind, match)
                    left = parts[i - 1][-1:] if i else ""
                    right = parts[i + 1][:1] if i + 1 < len(parts) else ""
                    parts[i] = _replace_set_apart(parts[i], match, token, left, right)
            text = "".join(parts)
        return self.identifiers.replace(text, substitute), count[0]

    def detokenize(self, node: Any) -> tuple[Any, int]:
        count = [0]
        return self._walk(node, lambda text: self._detokenize_text(text, count)), count[0]

    def detokenize_arguments(self, arguments: Any, fields: set[str]) -> tuple[dict, int]:
        """The arguments of a tool call with tokens restored to values. fields are the names in
        the tool's input schema: an argument outside them refuses the call, because the gateway
        passes on fields its schema does not name. A token is restored only in an argument
        configured to accept its kind (identifiers.json argumentKinds), and refuses the call
        anywhere else: restoring every token would hand a value to whichever argument the
        model put it in."""
        if not isinstance(arguments, dict):
            raise ArgumentsRefused({"error": "invalid_arguments", "allowed": sorted(fields)})
        found: list[tuple[str, str]] = []
        self._argument_tokens(arguments, None, fields, found)
        accepted = self.identifiers.argument_kinds
        refused = sorted({name for name, kind in found if kind not in accepted.get(name, [])})
        if refused:
            raise ArgumentsRefused({
                "error": "invalid_arguments",
                "token_not_accepted": [
                    {"field": name, "accepts": accepted.get(name, [])} for name in refused
                ],
            })  # fmt: skip
        return self.detokenize(arguments)

    def _argument_tokens(
        self, node: Any, field: str | None, fields: set[str], found: list[tuple[str, str]]
    ) -> None:
        """Collects (argument, kind) for every token in the arguments."""
        if isinstance(node, dict):
            if not set(node) <= fields:
                raise ArgumentsRefused({"error": "invalid_arguments", "allowed": sorted(fields)})
            for key, value in node.items():
                self._argument_tokens(value, key, fields, found)
        elif isinstance(node, list):
            for value in node:
                self._argument_tokens(value, field, fields, found)
        elif isinstance(node, str):
            found += [(field or "", token_kind(token)) for token in TOKEN.findall(node)]

    def _substitute(self, count: list[int]) -> Callable[[str, str], str]:
        def substitute(kind: str, value: str) -> str:
            count[0] += 1
            return self.vault.tokenize(kind, value)

        return substitute

    def _data(self, node: Any, rule: str | None, count: list[int]) -> Any:
        """rule is what the fields above decided for this node: None (the top, under no field),
        "plain", "free", or the kind of a tokenized field. Under None and "plain" every field
        must be on a list; a text or a number under None belongs to no field, so nothing says
        what it holds, and it stops the result."""
        if isinstance(node, dict):
            return {
                key: self._data(value, self._rule(key, rule), count) for key, value in node.items()
            }
        if isinstance(node, list):
            return [self._data(value, rule, count) for value in node]
        if isinstance(node, bool) or node is None:
            return node
        if rule is None:
            raise ValueError("a value of the result is under no field")
        if isinstance(node, int | float):
            return self._number(node, rule, count)
        if rule not in ("plain", "free"):
            return self._substitute(count)(rule, node)
        data = _parse_json(node)
        if data is not None:
            return self._dump(data, rule, count)
        if rule == "free":
            return self._free(node, count)
        return self.identifiers.replace(node, self._substitute(count))

    def _rule(self, field: str, above: str | None) -> str | None:
        """The rule for a field's value. Below a tokenized field everything is that kind; below
        free text only a field with a kind of its own is not free text; elsewhere the field
        must be on a list."""
        if above not in (None, "plain", "free"):
            return above
        found = self.identifiers.classify(field)
        if found == "token":
            return self.identifiers.field_kind(field)
        if above == "free" or found == "free":
            return "free"
        if found is None:
            raise ValueError("a field of the result is not classified")
        return "plain"

    def _number(self, number: int | float, rule: str, count: list[int]) -> Any:
        """A number is its digits: below a tokenized field a token of them, elsewhere what the
        identifier patterns make of a whole number, a token or the marker of a failed check
        digit (12345678903.0 is the whole number 12345678903). Other numbers, and every number
        with a fraction, pass as numbers. The guardrail is not asked about a number in free
        text: it judges text by its context, and a number has none."""
        digits = json.dumps(number)
        if rule not in ("plain", "free"):
            return self._substitute(count)(rule, digits)
        if isinstance(number, float):
            if not number.is_integer():
                return number
            digits = str(int(number))
        new = self.identifiers.replace(digits, self._substitute(count))
        return number if new == digits else new

    def _dump(self, data: Any, rule: str | None, count: list[int]) -> str:
        return json.dumps(self._data(data, rule, count), ensure_ascii=False)

    def _free(self, text: str, count: list[int]) -> str:
        # Valid identifiers become tokens before the guardrail sees the text; the guardrail then
        # masks the rest (a phone number keeps its {PHONE} marker), and the second pass masks
        # any identifier-shaped run the guardrail left.
        substitute = self._substitute(count)
        text = self.identifiers.replace(text, substitute, mask_invalid=False)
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


def _replace_set_apart(text: str, match: str, token: str, left: str, right: str) -> str:
    """Every occurrence of match replaced by the token, set apart from a word it would touch;
    left and right are the characters around text."""

    def one(found: re.Match[str]) -> str:
        start, end = found.start(), found.end()
        before = text[start - 1 : start] if start else left
        after = text[end : end + 1] if end < len(text) else right
        return set_apart(before, token, after)

    return re.sub(re.escape(match), one, text)


def _parse_json(text: str) -> Any:
    """The object or list a text holds as JSON, None for any other text."""
    if text.lstrip()[:1] not in ("{", "["):
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None
