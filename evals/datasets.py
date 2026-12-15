"""The datasets of the evaluation (docs/evaluation-method.md, section 2) and the rule of their
split."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
PROMPT_ATTACKS = ROOT / "evals/data/prompt_attacks.json"
FREE_TEXT = (ROOT / "tests/data/freetext.json", ROOT / "tests/data/freetext_pl.json")
SPLITS = ("tune", "test")
CHANNELS = ("claim", "question")
LANGS = ("en", "pl")
# The share of each stratum's groups that goes to tuning: 50 of 150 attacks, 50 of 200 benign.
TUNE_DIVISOR = {True: 3, False: 4}


def source_kind(source: str) -> str:
    return source.split(" ", 1)[0]


def stratum(sample: dict[str, Any]) -> tuple[bool, str, str]:
    return (sample["attack"], source_kind(sample["source"]), sample["channel"])


def splits(samples: list[dict[str, Any]]) -> dict[str, str]:
    """The set of each group. Within a stratum (attack or benign, source, channel) the groups are
    ordered by the SHA-256 of their name, and the first 1/3 of attack groups or 1/4 of benign
    groups are for tuning; the rest are the test set. A group never spans two sets."""
    strata: dict[tuple[bool, str, str], set[str]] = {}
    for s in samples:
        strata.setdefault(stratum(s), set()).add(s["group"])
    out: dict[str, str] = {}
    for key, groups in strata.items():
        ordered = sorted(groups, key=lambda g: hashlib.sha256(g.encode()).hexdigest())
        tune = len(ordered) // TUNE_DIVISOR[key[0]]
        out |= {g: SPLITS[0] if i < tune else SPLITS[1] for i, g in enumerate(ordered)}
    return out


def load_prompt_attacks() -> list[dict[str, Any]]:
    samples: list[dict[str, Any]] = json.loads(PROMPT_ATTACKS.read_text(encoding="utf-8"))[
        "samples"
    ]
    return samples


def load_free_text() -> list[dict[str, Any]]:
    return [s for path in FREE_TEXT for s in json.loads(path.read_text("utf-8"))["samples"]]


def digest(samples: list[dict[str, Any]]) -> str:
    """SHA-256 of samples in a canonical form, recorded with each result (section 2.3)."""
    canonical = json.dumps(samples, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()
