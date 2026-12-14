import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from piitoken.identifiers import Identifiers
from piitoken.vault import TOKEN, Vault, normalize, set_apart, token_kind

# The parts of an MCP tools/call answer (measured on the gateway): anything else stops the answer.
ANSWER = {"jsonrpc", "id", "result", "error"}
RESULT = {"content", "isError", "structuredContent", "resultType"}
# MCP 2026-07-28 types every result; a final one is the only kind a Lambda target answers with
# (input_required and task come from MCP server targets).
FINAL = "complete"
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
# The gateway's words for a call the policy engine refused. The AgentCore guide (Use an
# AgentCore Gateway with Policy, Policy responses) shows them in a failed result; on an account
# they came in a JSON-RPC error with code -32002 (measured). Both forms are read. The agent is
# told that much, in fixed words: a denial is no fault to retry, and the checks of the rules
# look for it.
DENIAL = "policy enforcement"
POLICY_DENIED = "Tool call denied by policy enforcement."
DENIED_BY_POLICY = "denied_by_policy"
# The rule of a field that identifies a record (identifiers.json recordIdFields), followed by
# the field's name. No kind of token has a colon in its name.
RECORD = "record:"


def describe_error(text: str, fields: set[str], kinds: set[str]) -> dict[str, Any]:
    """What an agent learns from a failed call: the category, and for arguments that do not
    fit which of the tool's fields are at fault, so it can correct the call. fields are the
    names in the tool's input schema, kinds the configured kinds of token.

    The text is the gateway's message, or the answer of the request interceptor, which the
    gateway hands to the response interceptor like any other (measured). Either way nothing is
    copied: each part is kept only if it is one of the fields, kinds or JSON type names."""
    stated = _parse_json(text)
    if isinstance(stated, dict):
        return _restated(stated, fields, kinds)
    if DENIAL in text:
        return {"error": DENIED_BY_POLICY}
    missing = [
        name for line in MISSING.findall(text) for name in QUOTED.findall(line) if name in fields
    ]
    invalid = [
        {"field": path, "expected": expected, "found": found}
        for path, found, expected in WRONG_TYPE.findall(text)
        if set(path.split("/")) <= fields and {found, expected} <= JSON_TYPES
    ]
    return _invalid_arguments({"missing": missing, "invalid": invalid})


def _restated(stated: dict[str, Any], fields: set[str], kinds: set[str]) -> dict[str, Any]:
    """A structured error rebuilt from its parts that are fields and kinds."""
    if stated.get("error") != "invalid_arguments":
        return {"error": "tool_failed"}
    parts: dict[str, Any] = {}
    for key in ("allowed", "missing"):
        if isinstance(stated.get(key), list):
            parts[key] = [name for name in stated[key] if isinstance(name, str) and name in fields]
    if isinstance(stated.get("token_with_other_text"), list):
        parts["token_with_other_text"] = [
            name for name in stated["token_with_other_text"]
            if isinstance(name, str) and name in fields
        ]  # fmt: skip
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


def _invalid_arguments(parts: dict[str, Any], keep: tuple[str, ...] = ()) -> dict[str, Any]:
    stated = {key: value for key, value in parts.items() if value or key in keep}
    return {"error": "invalid_arguments", **stated} if stated else {"error": "tool_failed"}


class ArgumentsRefused(ValueError):
    """A call's arguments are not passed on to the tool. reason is the answer for the agent,
    made of the tool's field names and the configured kinds only."""

    def __init__(self, reason: dict[str, Any]) -> None:
        super().__init__(reason["error"])
        self.reason = reason


class PromptAttack(ValueError):
    """The detector found an instruction in a text: a question is refused, a tool result is
    withheld whole (ADR 0005, docs/threat-model.md)."""


@dataclass(frozen=True)
class Finding:
    """One personal data value the detector found: its kind, its place in the text it was
    given (begin inclusive, end exclusive, in characters), and the detector's confidence."""

    kind: str
    begin: int
    end: int
    score: float = 0.0


class _Call:
    """One question or one tool result being tokenized: the number of replacements, and the
    token of each value already issued in it, by kind and normalized form. A value repeated in
    the same call costs one MAC and one read of the vault (ADR 0008). Nothing outlives the call,
    so no value is held between requests and no token survives an erasure or a reissue."""

    def __init__(self) -> None:
        self.replacements = 0
        self.issued: dict[tuple[str, str], str] = {}
        # The record identifiers of the result, by field, each once in the order met.
        self.records: dict[str, list[str]] = {}


class Tokenizer:
    """Replaces sensitive values with tokens in what a tool returns, and tokens with values in
    what a tool is called with.

    A tool's data is JSON. Every field in it is on one of three lists (identifiers.json): a
    field with a kind becomes a token of that kind, with everything below it; a free-text field
    goes through the detector, with everything below it that has no kind of its own; a plain
    field passes. A field on no list stops the result, and so does a text or a number that is
    under no field at all: neither is known to hold no personal data. Strings that hold JSON
    are parsed and walked by the same rules.

    find_pii is the detector: the personal data findings of a text, with their places. It
    raises PromptAttack for an instruction, and any other exception when the text cannot be
    shown to be assessed.
    """

    def __init__(
        self,
        identifiers: Identifiers,
        vault: Vault,
        find_pii: Callable[[str], list[Finding]] = lambda text: [],
    ) -> None:
        self.identifiers = identifiers
        self.vault = vault
        self.find_pii = find_pii

    def tokenize(self, node: Any) -> tuple[Any, int]:
        """A tool's data, an object or a list."""
        call = _Call()
        return self._data(node, None, call), call.replacements

    def tokenize_tool_result(
        self, answer: Any, fields: set[str]
    ) -> tuple[dict[str, Any], int, dict[str, list[str]]]:
        """A tools/call answer of the gateway, the number of replacements and the identifiers
        of the records in it, by field. A result's text must be a JSON object or list
        and is tokenized as the tool's data. The text of a failed call (isError, or a JSON-RPC
        error) is no data with fields and can quote an argument, which the request interceptor
        restored to its value: it is replaced by describe_error, fields being the names in the
        tool's input schema. Any part that is not one of the expected ones raises: the caller
        withholds the answer."""
        call = _Call()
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
            new["result"] = self._result(answer["result"], fields, call)
        return new, call.replacements, call.records

    def _result(self, result: Any, fields: set[str], call: _Call) -> dict[str, Any]:
        if not isinstance(result, dict) or not set(result) <= RESULT:
            raise ValueError("unexpected result")
        if result.get("resultType", FINAL) != FINAL:
            raise ValueError("result not final")
        failed = result.get("isError") is True
        blocks = result.get("content", [])
        if not isinstance(blocks, list):
            raise ValueError("unexpected content")
        new = dict(result)
        new["content"] = [self._block(block, failed, fields, call) for block in blocks]
        if "structuredContent" in result:
            new["structuredContent"] = self._data(result["structuredContent"], None, call)
        return new

    def _block(self, block: Any, failed: bool, fields: set[str], call: _Call) -> dict[str, Any]:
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
        return {"type": "text", "text": self._dump(data, None, call)}

    def tokenize_question(self, text: str) -> tuple[str, int]:
        """A user's question: valid identifiers, then every place of personal data the detector
        found, become tokens, so the answer can carry the values back. The places come from the
        findings' offsets (places); findings that cannot be placed stop the question."""
        call = _Call()
        substitute = self._substitute(call)
        source = self.identifiers.replace(text, substitute, mask_invalid=False)
        spans = self._places(source)
        text, done = "", 0
        for i, (start, end, kind) in enumerate(spans):
            text += source[done:start]
            # A span right after this one sets its own token apart from this one.
            right = "" if i + 1 < len(spans) and spans[i + 1][0] == end else source[end : end + 1]
            text += set_apart(text[-1:], substitute(kind, source[start:end]), right)
            done = end
        text += source[done:]
        return self.identifiers.replace(text, substitute), call.replacements

    def detokenize_arguments(
        self, arguments: Any, fields: set[str]
    ) -> tuple[dict[str, Any], list[str]]:
        """The arguments of a tool call with tokens restored to values, and the tokens that
        were restored: a token the vault does not hold stays as is. fields are the names in
        the tool's input schema: an argument outside them refuses the call, because the gateway
        passes on fields its schema does not name. A token is restored only in an argument
        configured to accept its kind (identifiers.json argumentKinds), and refuses the call
        anywhere else: restoring every token would hand a value to whichever argument the
        model put it in. An argument with a token holds that token and nothing else but
        surrounding whitespace, which is dropped: a model writes a space before a token
        (measured), and a tool that compares the value exactly would not find it. A token
        with other text refuses the call, so no value is restored into a longer text. What
        is restored is what was checked: a text that is one token. A text is not parsed as
        JSON, which would make tokens of texts the check did not see as tokens (an escaped
        underscore)."""
        if not isinstance(arguments, dict):
            raise ArgumentsRefused({"error": "invalid_arguments", "allowed": sorted(fields)})
        found: list[tuple[str, str]] = []
        mixed: set[str] = set()
        arguments = self._argument_tokens(arguments, None, fields, found, mixed)
        accepted = self.identifiers.argument_kinds
        refused = sorted({name for name, kind in found if kind not in accepted.get(name, [])})
        if refused:
            raise ArgumentsRefused({
                "error": "invalid_arguments",
                "token_not_accepted": [
                    {"field": name, "accepts": accepted.get(name, [])} for name in refused
                ],
            })  # fmt: skip
        if mixed:
            raise ArgumentsRefused({
                "error": "invalid_arguments",
                "token_with_other_text": sorted(mixed),
            })  # fmt: skip
        tokens: list[str] = []
        return self._restored(arguments, tokens), tokens

    def _restored(self, node: Any, tokens: list[str]) -> Any:
        if isinstance(node, dict):
            return {key: self._restored(value, tokens) for key, value in node.items()}
        if isinstance(node, list):
            return [self._restored(value, tokens) for value in node]
        if isinstance(node, str) and TOKEN.fullmatch(node):
            value, replaced = self.vault.restored(node)
            tokens += replaced
            return value
        return node

    def _argument_tokens(
        self,
        node: Any,
        field: str | None,
        fields: set[str],
        found: list[tuple[str, str]],
        mixed: set[str],
    ) -> Any:
        """The arguments with the whitespace around a token dropped. Collects (argument, kind)
        for every token, and in mixed the arguments that hold a token with other text."""
        if isinstance(node, dict):
            if not set(node) <= fields:
                raise ArgumentsRefused({"error": "invalid_arguments", "allowed": sorted(fields)})
            return {
                key: self._argument_tokens(value, key, fields, found, mixed)
                for key, value in node.items()
            }
        if isinstance(node, list):
            return [self._argument_tokens(value, field, fields, found, mixed) for value in node]
        if isinstance(node, str) and (tokens := TOKEN.findall(node)):
            found += [(field or "", token_kind(token)) for token in tokens]
            if TOKEN.fullmatch(node.strip()):
                return node.strip()
            mixed.add(field or "")
        return node

    def _substitute(self, call: _Call) -> Callable[[str, str], str]:
        def substitute(kind: str, value: str) -> str:
            call.replacements += 1
            key = (kind, normalize(kind, value))
            if key not in call.issued:
                call.issued[key] = self.vault.tokenize(kind, value)
            return call.issued[key]

        return substitute

    def _data(self, node: Any, rule: str | None, call: _Call) -> Any:
        """rule is what the fields above decided for this node: None (the top, under no field),
        "plain", "free", or the kind of a tokenized field. Under None and "plain" every field
        must be on a list; a text or a number under None belongs to no field, so nothing says
        what it holds, and it stops the result."""
        if isinstance(node, dict):
            return {
                key: self._data(value, self._rule(key, rule), call) for key, value in node.items()
            }
        if isinstance(node, list):
            return [self._data(value, rule, call) for value in node]
        if isinstance(node, bool) or node is None:
            return node
        if rule is None:
            raise ValueError("a value of the result is under no field")
        if rule.startswith(RECORD):
            return self._record(node, rule.removeprefix(RECORD), call)
        if isinstance(node, int | float):
            return self._number(node, rule, call)
        if rule not in ("plain", "free"):
            return self._substitute(call)(rule, node)
        data = _parse_json(node)
        if data is not None:
            return self._dump(data, rule, call)
        if rule == "free":
            return self._free(node, call)
        return self.identifiers.replace(node, self._substitute(call))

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
        return RECORD + field if field in self.identifiers.record_ids else "plain"

    def _record(self, node: Any, field: str, call: _Call) -> str:
        """The identifier of a record, which passes as it is and is noted for the log of the
        call. Any value that has not the form configured for the field stops the result: the
        field passes untokenized and its value is written to the log."""
        if not isinstance(node, str) or not self.identifiers.record_ids[field].fullmatch(node):
            raise ValueError("a record identifier has not the form of its field")
        found = call.records.setdefault(field, [])
        if node not in found:
            found.append(node)
        return node

    def _number(self, number: int | float, rule: str, call: _Call) -> Any:
        """A number is its digits: below a tokenized field a token of them, elsewhere what the
        identifier patterns make of a whole number, a token or the marker of a failed check
        digit (12345678903.0 is the whole number 12345678903). Other numbers, and every number
        with a fraction, pass as numbers. The detector is not asked about a number in free
        text: it judges text by its context, and a number has none."""
        digits = json.dumps(number)
        if rule not in ("plain", "free"):
            return self._substitute(call)(rule, digits)
        if isinstance(number, float):
            if not number.is_integer():
                return number
            digits = str(int(number))
        new = self.identifiers.replace(digits, self._substitute(call))
        return number if new == digits else new

    def _dump(self, data: Any, rule: str | None, call: _Call) -> str:
        return json.dumps(self._data(data, rule, call), ensure_ascii=False)

    def _free(self, text: str, call: _Call) -> str:
        # Valid identifiers become tokens before the detector sees the text; each place it finds
        # becomes the marker of its kind ({PHONE}), not a token: free text of a tool carries no
        # value the agent passes back. The second pass masks any identifier-shaped run left.
        substitute = self._substitute(call)
        text = self.identifiers.replace(text, substitute, mask_invalid=False)
        masked, done = "", 0
        for start, end, kind in self._places(text):
            masked += text[done:start] + f"{{{kind}}}"
            done = end
        return self.identifiers.replace(masked + text[done:], substitute)

    def _places(self, text: str) -> list[tuple[int, int, str]]:
        if not text.strip():
            return []
        return places(
            text,
            self.find_pii(text),
            self.identifiers.guardrail_types,
            self.identifiers.place_prefixes,
        )


def _with_prefix(text: str, start: int, floor: int, prefixes: list[str]) -> int:
    """start moved back over a prefix word that stands right before it, or with spaces between,
    and after the start of the text, whitespace or an opening punctuation mark; never before
    floor, the end of the previous place or token."""
    head = text[floor:start].rstrip(" ")
    for prefix in prefixes:
        at = len(head) - len(prefix)
        if at < 0 or head[at:].casefold() != prefix.casefold():
            continue
        if at == 0 or head[at - 1].isspace() or head[at - 1] in "(,;:":
            return floor + at
    return start


def places(
    text: str,
    findings: list[Finding],
    kinds: list[str],
    prefixes: dict[str, list[str]] | None = None,
) -> list[tuple[int, int, str]]:
    """The places of personal data in text, as (start, end, kind) in order (ADR 0010).

    Findings that share a character are one place, transitively: one token covers them, so no
    part of either is left in the clear and the vault holds the text the place covers. The
    place's kind is that of its longest finding, then of the higher score, then the first in
    kinds; the same findings always give the same place. A place of a kind in prefixes starts at
    a prefix word right before it (ul. before a Polish street). A finding of a kind not in
    kinds, or whose offsets delimit no part of text, is ValueError. A place inside a token is
    left to the token; a place across a token's edge, or around a token, is ValueError: a token
    is never rewritten."""
    rank = {kind: i for i, kind in enumerate(kinds)}
    for f in findings:
        if f.kind not in rank or not 0 <= f.begin < f.end <= len(text):
            raise ValueError("a finding delimits no part of the text")
    groups: list[list[Finding]] = []
    for f in sorted(findings, key=lambda f: (f.begin, f.end)):
        if groups and f.begin < max(g.end for g in groups[-1]):
            groups[-1].append(f)
        else:
            groups.append([f])
    tokens = [m.span() for m in TOKEN.finditer(text)]
    places: list[tuple[int, int, str]] = []
    leading = prefixes or {}
    for group in groups:
        start, end = group[0].begin, max(f.end for f in group)
        if any(t_start <= start and end <= t_end for t_start, t_end in tokens):
            continue
        if any(start < t_end and t_start < end for t_start, t_end in tokens):
            raise ValueError("a place crosses a token")
        lead = max(group, key=lambda f: (f.end - f.begin, f.score, -rank[f.kind]))
        if leading.get(lead.kind):
            floor = max([places[-1][1]] if places else [0])
            floor = max([floor] + [t_end for _, t_end in tokens if t_end <= start])
            start = _with_prefix(text, start, floor, leading[lead.kind])
        places.append((start, end, lead.kind))
    return places


def _parse_json(text: str) -> Any:
    """The object or list a text holds as JSON, None for any other text."""
    if text.lstrip()[:1] not in ("{", "["):
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None
