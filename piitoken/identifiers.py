import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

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


@dataclass(frozen=True)
class Match:
    kind: str
    value: str
    start: int
    end: int


def _pattern(entry: dict) -> Pattern:
    # The regex in the config is the one AWS engines receive; they lack lookaround, so the
    # digit-run boundaries are added only here.
    regex = re.compile(rf"(?<![0-9])(?:{entry['regex']})(?![0-9])")
    spec = entry.get("validator")
    if spec is None:
        return Pattern(entry["name"], regex, lambda _: True)
    params = {k: v for k, v in spec.items() if k != "type"}
    check = VALIDATORS[spec["type"]]
    return Pattern(entry["name"], regex, lambda value: check(value, **params))


# Written between the digits of an identifier: 123 456 789 03, 123-456-789-03, 123.456.789.03.
SEPARATORS = " ./-"
# Groups of digits joined by single separators, with no letter or digit on either side: a
# token's digest has letters next to its digits or groups of eight, so no chain in it can be
# an identifier.
CHAIN = re.compile(rf"(?<![0-9A-Za-z])[0-9]+(?:[{re.escape(SEPARATORS)}][0-9]+)+(?![0-9A-Za-z])")
GROUP = re.compile("[0-9]+")


def _windows(chain: re.Match[str]) -> list[tuple[int, int, str, bool]]:
    """(start, end, digits, whole) of every stretch of two or more whole groups of a chain;
    whole says that the stretch is the entire chain."""
    groups = [(g.start() + chain.start(), g.end() + chain.start()) for g in
              GROUP.finditer(chain.group())]  # fmt: skip
    text = chain.string
    return [
        (groups[first][0], groups[last][1],
         "".join(text[a:b] for a, b in groups[first : last + 1]),
         first == 0 and last == len(groups) - 1)
        for first in range(len(groups))
        for last in range(first + 1, len(groups))
    ]  # fmt: skip


class Identifiers:
    def __init__(self, config: dict):
        self.fields: dict[str, str] = config["fields"]
        self.free_text_fields: list[str] = config["freeTextFields"]
        # Fields of a tool result that hold no personal data and pass as they are.
        self.plain_fields: list[str] = config.get("plainFields", [])
        # Arguments of the tools that take a value, and the kinds of token restored in each.
        # In any other argument a token is refused: a value goes only where it is meant to.
        self.argument_kinds: dict[str, list[str]] = config.get("argumentKinds", {})
        # The types of personal data the guardrail is configured to detect in free text.
        self.guardrail_types: list[str] = config.get("guardrailTypes", [])
        self.patterns = [_pattern(entry) for entry in config["patterns"]]

    @classmethod
    def load(cls, path: Path = DEFAULT_CONFIG) -> "Identifiers":
        return cls(json.loads(path.read_text()))

    def field_kind(self, name: str) -> str | None:
        return self.fields.get(name)

    def kinds(self) -> set[str]:
        """Every kind a token can have: of the named fields, the patterns and the guardrail."""
        return (
            set(self.fields.values())
            | set(self.guardrail_types)
            | {pattern.name for pattern in self.patterns}
        )

    def classify(self, name: str) -> str | None:
        """What a field of a tool result is: "token" (its kind is field_kind), "free" (free
        text), "plain", or None for a field on no list."""
        if name in self.fields:
            return "token"
        if name in self.free_text_fields:
            return "free"
        return "plain" if name in self.plain_fields else None

    def _runs(self, text: str) -> list[tuple[int, int, Pattern, str]]:
        """(start, end, pattern, value) of every run a pattern matches, by position: the runs
        written as they are, and those written with separators between groups of digits, with
        the value free of separators, so both spellings of an identifier are one value. In a
        chain of groups a valid identifier may stand next to other numbers (77 123 456 789 03);
        a stretch that fails its validator counts only when it is the whole chain, as a run
        written together counts only with no digit on either side."""
        found = [(m.start(), m.end(), p, m.group()) for p in self.patterns
                 for m in p.regex.finditer(text)]  # fmt: skip
        for chain in CHAIN.finditer(text):
            for start, end, digits, whole in _windows(chain):
                for p in self.patterns:
                    if p.regex.fullmatch(digits) and (whole or p.validate(digits)):
                        found.append((start, end, p, digits))
        return sorted(found, key=lambda run: (run[0], run[1] - run[0]))

    def find(self, text: str) -> list[Match]:
        return [
            Match(pattern.name, value, start, end)
            for start, end, pattern, value in self._runs(text)
            if pattern.validate(value)
        ]

    def replace(
        self, text: str, substitute: Callable[[str, str], str], *, mask_invalid: bool = True
    ) -> str:
        """Valid identifiers become substitute(kind, value); a run that matches a pattern but
        fails its validator becomes the {INVALID_KIND} marker, so it reaches no one in clear
        (mask_invalid=False leaves it, for a caller that masks it later). An identifier
        written with separators is replaced as a whole."""
        out, pos = [], 0
        for start, end, pattern, value in self._runs(text):
            if start < pos:
                continue
            if pattern.validate(value):
                new = substitute(pattern.name, value)
            elif mask_invalid:
                new = f"{{INVALID_{pattern.name}}}"
            else:
                continue
            out += [text[pos:start], new]
            pos = end
        return "".join(out) + text[pos:]
