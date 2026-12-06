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


class Identifiers:
    def __init__(self, config: dict):
        self.fields: dict[str, str] = config["fields"]
        self.free_text_fields: list[str] = config["freeTextFields"]
        self.patterns = [_pattern(entry) for entry in config["patterns"]]

    @classmethod
    def load(cls, path: Path = DEFAULT_CONFIG) -> "Identifiers":
        return cls(json.loads(path.read_text()))

    def field_kind(self, name: str) -> str | None:
        return self.fields.get(name)

    def find(self, text: str) -> list[Match]:
        found = [
            Match(p.name, m.group(), m.start(), m.end())
            for p in self.patterns
            for m in p.regex.finditer(text)
            if p.validate(m.group())
        ]
        return sorted(found, key=lambda m: m.start)

    def replace(
        self, text: str, substitute: Callable[[str, str], str], *, mask_invalid: bool = True
    ) -> str:
        """Valid identifiers become substitute(kind, value); a run that matches a pattern but
        fails its validator becomes the {KIND} marker, so it reaches no one in clear
        (mask_invalid=False leaves it, for a caller that masks it later)."""
        found = sorted(
            ((m.start(), m.end(), p, m.group()) for p in self.patterns
             for m in p.regex.finditer(text)),
            key=lambda f: f[0],
        )  # fmt: skip
        out, pos = [], 0
        for start, end, pattern, value in found:
            if start < pos:
                continue
            if pattern.validate(value):
                new = substitute(pattern.name, value)
            elif mask_invalid:
                new = f"{{{pattern.name}}}"
            else:
                continue
            out += [text[pos:start], new]
            pos = end
        return "".join(out) + text[pos:]
