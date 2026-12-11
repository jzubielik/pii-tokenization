import functools
import json
import re
from collections.abc import Callable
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


class PromptAttack(ValueError):
    """The guardrail's prompt attack filter detected an instruction in a text: a question is
    refused, a tool result is withheld whole (docs/threat-model.md)."""


class _Call:
    """One question or one tool result being tokenized: the number of replacements, and the
    token of each value already issued in it, by kind and normalized form. A value repeated in
    the same call costs one MAC and one read of the vault (ADR 0008). Nothing outlives the call,
    so no value is held between requests and no token survives an erasure or a reissue."""

    def __init__(self) -> None:
        self.replacements = 0
        self.issued: dict[tuple[str, str], str] = {}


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
        find_pii: Callable[[str], tuple[str, list[tuple[str, str]]]] = lambda text: (text, []),
    ) -> None:
        self.identifiers = identifiers
        self.vault = vault
        self.mask_free_text = mask_free_text
        self.find_pii = find_pii

    def tokenize(self, node: Any) -> tuple[Any, int]:
        """A tool's data, an object or a list."""
        call = _Call()
        return self._data(node, None, call), call.replacements

    def tokenize_tool_result(self, answer: Any, fields: set[str]) -> tuple[dict, int]:
        """A tools/call answer of the gateway. A result's text must be a JSON object or list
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
        return new, call.replacements

    def _result(self, result: Any, fields: set[str], call: _Call) -> dict:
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

    def _block(self, block: Any, failed: bool, fields: set[str], call: _Call) -> dict:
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
        """A user's question: valid identifiers, then every place the guardrail masked, become
        tokens, so the answer can carry the values back. find_pii gives the masked text and the
        detections (kind, text); the places come from the masked text laid over the question,
        because a detection is a text and the same letters can stand elsewhere. What reaches the
        agent is the masked text with tokens for its markers. A masked text that cannot be laid
        over the question stops it."""
        call = _Call()
        substitute = self._substitute(call)
        source = self.identifiers.replace(text, substitute, mask_invalid=False)
        masked, found = self.find_pii(source)
        spans = _masked_spans(source, masked, found)
        text, done = "", 0
        for i, (start, end, kind) in enumerate(spans):
            text += source[done:start]
            # A span right after this one sets its own token apart from this one.
            right = "" if i + 1 < len(spans) and spans[i + 1][0] == end else source[end : end + 1]
            text += set_apart(text[-1:], substitute(kind, source[start:end]), right)
            done = end
        text += source[done:]
        return self.identifiers.replace(text, substitute), call.replacements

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
        return "plain"

    def _number(self, number: int | float, rule: str, call: _Call) -> Any:
        """A number is its digits: below a tokenized field a token of them, elsewhere what the
        identifier patterns make of a whole number, a token or the marker of a failed check
        digit (12345678903.0 is the whole number 12345678903). Other numbers, and every number
        with a fraction, pass as numbers. The guardrail is not asked about a number in free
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
        # Valid identifiers become tokens before the guardrail sees the text; the guardrail then
        # masks the rest (a phone number keeps its {PHONE} marker), and the second pass masks
        # any identifier-shaped run the guardrail left.
        substitute = self._substitute(call)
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


def _masked_spans(
    source: str, masked: str, found: list[tuple[str, str]]
) -> list[tuple[int, int, str]]:
    """The places in source the guardrail masked, as (start, end, kind) in order. masked is
    source with each masked place replaced by {KIND}; the text between markers must be source's
    own, character for character, or ValueError. Only the kinds detected count as markers, so a
    marker the user typed stays text. A place holds a detection of its kind or more (the guardrail
    can mask overlapping detections as one place); adjacent markers are split only where each part
    is a detection of its kind. The text between two markers can also stand inside a place (a
    space between two names), so every way of laying the masked text over source is tried, and
    exactly one must fit. A place inside a token is left to the token, a place across a token's
    edge is ValueError: a token is never rewritten."""
    matches: dict[str, set[str]] = {}
    for kind, match in found:
        if not match.strip():
            raise ValueError("a detection has no text")
        matches.setdefault(kind, set()).add(match.strip())
    if not matches:
        if masked != source:
            raise ValueError("the masked text is not the question")
        return []
    marker = re.compile("\\{(" + "|".join(map(re.escape, sorted(matches))) + ")\\}")
    pieces = marker.split(masked)
    texts, kinds = pieces[0::2], pieces[1::2]
    if not source.startswith(texts[0]):
        raise ValueError("the masked text is not the question")
    # Adjacent markers form one group, followed by the text up to the next marker.
    groups: list[tuple[list[str], str]] = []
    run: list[str] = []
    for i, kind in enumerate(kinds):
        run.append(kind)
        if texts[i + 1] or i + 1 == len(kinds):
            groups.append((run, texts[i + 1]))
            run = []

    @functools.cache
    def align(g: int, done: int) -> tuple[tuple[tuple[int, int, str], ...], ...]:
        """The ways, up to two, of laying groups g onward over source[done:]."""
        if g == len(groups):
            return ((),) if done == len(source) else ()
        group, after = groups[g]
        if g + 1 == len(groups):
            ends = [len(source) - len(after)] if source.endswith(after) else []
        else:
            ends, at = [], source.find(after, done + 1)
            while at != -1:
                ends.append(at)
                at = source.find(after, at + 1)
        ways: list[tuple[tuple[int, int, str], ...]] = []
        for end in ends:
            if end <= done:
                continue
            try:
                here = tuple(_split_run(source, done, end, group, matches))
            except ValueError:
                continue
            ways += [here + rest for rest in align(g + 1, end + len(after))]
            if len(ways) > 1:
                break
        return tuple(ways[:2])

    ways = align(0, len(texts[0]))
    if len(ways) != 1:
        raise ValueError("the masked text cannot be laid over the question in one way")
    spans = ways[0]
    places = [source[start:end] for start, end, _ in spans]
    if any(not any(m in place for place in places) for ms in matches.values() for m in ms):
        raise ValueError("a detection outside every masked place")
    tokens = [m.span() for m in TOKEN.finditer(source)]
    kept = []
    for start, end, kind in spans:
        if any(t_start <= start and end <= t_end for t_start, t_end in tokens):
            continue
        if any(start < t_end and t_start < end for t_start, t_end in tokens):
            raise ValueError("a masked place crosses a token")
        kept.append((start, end, kind))
    return kept


def _split_run(
    source: str, start: int, end: int, run: list[str], matches: dict[str, set[str]]
) -> list[tuple[int, int, str]]:
    """The place source[start:end] under the adjacent markers run, as one span per marker."""

    def stripped(a: int, b: int) -> tuple[int, int]:
        text = source[a:b]
        return a + len(text) - len(text.lstrip()), b - len(text) + len(text.rstrip())

    if len(run) == 1:
        a, b = stripped(start, end)
        value = source[a:b]
        if not any(m == value or m in value for m in matches[run[0]]):
            raise ValueError("a masked place holds no detection of its kind")
        return [(a, b, run[0])]

    def splits(a: int, kinds: list[str]) -> list[list[tuple[int, int, str]]]:
        if not kinds:
            return [[]] if a == end else []
        found = []
        for b in range(a + 1, end + 1):
            s, e = stripped(a, b)
            if source[s:e] in matches[kinds[0]]:
                found += [[(s, e, kinds[0]), *rest] for rest in splits(b, kinds[1:])]
        return found

    found = splits(start, run)
    if len(found) != 1:
        raise ValueError("adjacent masked places cannot be told apart")
    return found[0]


def _parse_json(text: str) -> Any:
    """The object or list a text holds as JSON, None for any other text."""
    if text.lstrip()[:1] not in ("{", "["):
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None
