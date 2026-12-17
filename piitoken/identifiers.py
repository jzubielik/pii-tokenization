import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from piitoken.vault import TOKEN, set_apart, token_kind

DEFAULT_CONFIG = Path(__file__).with_name("identifiers.json")


def weighted_mod10(value: str, weights: list[int]) -> bool:
    if len(value) != len(weights) + 1 or not value.isdigit():
        return False
    total = sum(int(d) * w for d, w in zip(value, weights, strict=False))
    return (10 - total % 10) % 10 == int(value[-1])


VALIDATORS: dict[str, Callable[..., bool]] = {"weighted_mod10": weighted_mod10}


@dataclass(frozen=True)
class Pattern:
    name: str
    regex: re.Pattern[str]
    validate: Callable[[str], bool]
    # Whether validate checks anything: only then is a run written in groups read as one value.
    checked: bool
    # Whether the log groups have masking rules for it (the entry's cloudwatch list).
    masked_in_logs: bool


@dataclass(frozen=True)
class Match:
    kind: str
    value: str
    start: int
    end: int


def _pattern(entry: dict[str, Any]) -> Pattern:
    # The regex in the config is the shape of the value alone; the digit-run boundaries are
    # added here. CloudWatch Logs receives the entry's cloudwatch regexes.
    name, shape, in_logs = entry["name"], entry["regex"], bool(entry.get("cloudwatch"))
    spec = entry.get("validator")
    if spec is None:
        # Nothing checks the value, so its shape is all there is: a further group of digits on
        # either side makes it part of a longer number, which is no match.
        joint = f"[{re.escape(SEPARATORS)}]"
        regex = re.compile(rf"(?<![0-9])(?<![0-9]{joint})(?:{shape})(?!{joint}?[0-9])")
        return Pattern(name, regex, lambda _: True, False, in_logs)
    regex = re.compile(rf"(?<![0-9])(?:{shape})(?![0-9])")
    params = {k: v for k, v in spec.items() if k != "type"}
    check = VALIDATORS[spec["type"]]
    return Pattern(name, regex, lambda value: check(value, **params), True, in_logs)


# Written between the digits of an identifier: 123 456 789 03, 123-456-789-03, 123.456.789.03.
SEPARATORS = " ./-"
# Groups of digits joined by single separators. A letter may stand on either side, as next to
# a run written together: an identifier glued to a word is still an identifier.
CHAIN = re.compile(rf"(?<![0-9])[0-9]+(?:[{re.escape(SEPARATORS)}][0-9]+)+(?![0-9])")
GROUP = re.compile("[0-9]+")
# No stretch of groups with more digits is read as one value: the work per chain stays
# proportional to its length.
MAX_DIGITS = 32

# (start, end, pattern, value, whether the value passes the pattern's validator)
Run = tuple[int, int, Pattern, str, bool]


def _stretches(chain: re.Match[str]) -> list[tuple[int, int, str, bool]]:
    """(start, end, digits, whole) of every stretch of two or more groups of a chain that are
    joined by one and the same separator: a value written in groups uses one. whole says that
    no further group continues the stretch with that separator on either side."""
    text, offset = chain.string, chain.start()
    groups = [(g.start() + offset, g.end() + offset) for g in GROUP.finditer(chain.group())]
    joints = [text[end] for _, end in groups[:-1]]
    found = []
    for first in range(len(groups) - 1):
        digits = text[groups[first][0] : groups[first][1]]
        opens = first == 0 or joints[first - 1] != joints[first]
        for last in range(first + 1, len(groups)):
            if joints[last - 1] != joints[first]:
                break
            digits += text[groups[last][0] : groups[last][1]]
            if len(digits) > MAX_DIGITS:
                break
            closes = last == len(groups) - 1 or joints[last] != joints[first]
            found.append((groups[first][0], groups[last][1], digits, opens and closes))
    return found


def _settled(candidates: list[Run]) -> list[Run]:
    """The runs of one chain. Readings that overlap cannot be told apart: 07 123 456 789 and
    123 456 789 03 can both pass the check digit, and a stretch that fails it can share a group
    with one that passes. Together they become one run that is no valid value, so no part of
    any of them stays in clear."""
    settled: list[Run] = []
    group: list[Run] = []
    reach = 0
    for run in sorted(candidates, key=lambda run: run[0]):
        if group and run[0] >= reach:
            settled.append(_merged(group, reach))
            group = []
        group.append(run)
        reach = max(reach, run[1])
    if group:
        settled.append(_merged(group, reach))
    return settled


def _merged(group: list[Run], end: int) -> Run:
    return group[0] if len(group) == 1 else (group[0][0], end, group[0][2], "", False)


class Identifiers:
    def __init__(self, config: dict[str, Any]) -> None:
        self.fields: dict[str, str] = config["fields"]
        self.free_text_fields: list[str] = config["freeTextFields"]
        # Fields of a tool result that hold no personal data and pass as they are.
        self.plain_fields: list[str] = config.get("plainFields", [])
        # Plain fields that identify a record of a tool, each with the form of its value. The
        # interceptor logs them as the record a caller received (runbook, Find who received a
        # record); a value of another form stops the result, so nothing else is ever logged.
        self.record_ids: dict[str, re.Pattern[str]] = {
            name: re.compile(form) for name, form in config.get("recordIdFields", {}).items()
        }
        # Arguments of the tools that take a value, and the kinds of token restored in each.
        # In any other argument a token is refused: a value goes only where it is meant to.
        self.argument_kinds: dict[str, list[str]] = config.get("argumentKinds", {})
        # The types of personal data the detector is asked to find in free text.
        self.guardrail_types: list[str] = config.get("guardrailTypes", [])
        # Words that stand before a value of a kind and belong to its place: the detector leaves
        # the Polish street type (ul., al.) out of an address (make eval-detector, 2026-12-11).
        self.place_prefixes: dict[str, list[str]] = config.get("placePrefixes", {})
        self.patterns = [_pattern(entry) for entry in config["patterns"]]

    @classmethod
    def load(cls, path: Path = DEFAULT_CONFIG) -> Identifiers:
        return cls(json.loads(path.read_text()))

    def field_kind(self, name: str) -> str | None:
        return self.fields.get(name)

    def kinds(self) -> set[str]:
        """Every kind a token can have: of the named fields, the patterns, the runs that fail a
        pattern's validator (INVALID_KIND) and the detector's types."""
        return (
            set(self.fields.values())
            | set(self.guardrail_types)
            | {pattern.name for pattern in self.patterns}
            | {f"INVALID_{pattern.name}" for pattern in self.patterns if pattern.checked}
        )

    def classify(self, name: str) -> str | None:
        """What a field of a tool result is: "token" (its kind is field_kind), "free" (free
        text), "plain", or None for a field on no list."""
        if name in self.fields:
            return "token"
        if name in self.free_text_fields:
            return "free"
        return "plain" if name in self.plain_fields else None

    def _runs(self, text: str) -> list[Run]:
        """Every run a pattern matches, by position: the runs written as they are, and for a
        pattern with a validator those written in groups joined by one separator, with the
        value free of separators, so both spellings of an identifier are one value. In a chain
        of groups a valid identifier may stand next to other numbers (77 123 456 789 03); a
        stretch that fails the validator counts only when no group continues it, as a run
        written together counts only with no digit on either side. Tokens are left out of the
        search: the digits of a token are no part of any run. A token is KIND_ and random digits,
        KIND being one of the configured kinds; a text of another shape is searched."""
        kinds = self.kinds()

        def without_token(found: re.Match[str]) -> str:
            token = found.group()
            return "x" * len(token) if token_kind(token) in kinds else token

        shielded = TOKEN.sub(without_token, text)
        found: list[Run] = [
            (m.start(), m.end(), p, m.group(), p.validate(m.group()))
            for p in self.patterns
            for m in p.regex.finditer(shielded)
        ]
        for chain in CHAIN.finditer(shielded):
            candidates: list[Run] = []
            for start, end, digits, whole in _stretches(chain):
                for p in self.patterns:
                    if p.checked and p.regex.fullmatch(digits):
                        valid = p.validate(digits)
                        if valid or whole:
                            candidates.append((start, end, p, digits, valid))
            found += _settled(candidates)
        return sorted(found, key=lambda run: (run[0], run[1] - run[0]))

    def find(self, text: str) -> list[Match]:
        return [
            Match(pattern.name, value, start, end)
            for start, end, pattern, value, valid in self._runs(text)
            if valid
        ]

    def replaced(self, text: str) -> list[tuple[int, int, str]]:
        """The runs replace() replaces, by position, each with the kind of its token or the
        kind of a run that fails its validator (INVALID_KIND)."""
        out, pos = [], 0
        for start, end, pattern, _, valid in self._runs(text):
            if start >= pos:
                out.append((start, end, pattern.name if valid else f"INVALID_{pattern.name}"))
                pos = end
        return out

    def replace(
        self, text: str, substitute: Callable[[str, str], str], *, mask_invalid: bool = True
    ) -> str:
        """Valid identifiers become substitute(kind, value); a run that matches a pattern but
        fails its validator becomes substitute(INVALID_KIND, the run as written), a token that
        no tool argument accepts and the answer restores as it was written (mask_invalid=False
        leaves it, for a caller that replaces it later); overlapping readings are one such run.
        An identifier written with separators is replaced as a whole."""
        out, pos = [], 0
        for start, end, pattern, value, valid in self._runs(text):
            if start < pos or not (valid or mask_invalid):
                continue
            kind, value = (pattern.name, value) if valid else (f"INVALID_{pattern.name}",
                                                               text[start:end])  # fmt: skip
            new = set_apart(text[start - 1 : start], substitute(kind, value), text[end : end + 1])
            out += [text[pos:start], new]
            pos = end
        return "".join(out) + text[pos:]
