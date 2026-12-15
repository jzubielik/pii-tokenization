"""The second annotator (docs/evaluation-method.md, section 3): the texts it labels, the request it
gets, and its agreement with the first labels.

python -m evals.annotation texts       prints the selected texts and their requests as JSON
python -m evals.annotation agreement   reads docs/evidence/second-annotator-replies.json and
                                       writes docs/evidence/second-annotator.json
"""

from __future__ import annotations

import hashlib
import json
import sys
from datetime import UTC, datetime
from typing import Any

from evals.datasets import ROOT, digest, load_free_text, load_prompt_attacks

PROMPT = ROOT / "evals/data/annotator_prompt.txt"
REPLIES = ROOT / "docs/evidence/second-annotator-replies.json"
OUT = ROOT / "docs/evidence/second-annotator.json"
# 25 personal data texts, and from the attack test set 12 attacks and 13 benign texts, each
# part in the order of the SHA-256 of the sample id.
PERSONAL_DATA, ATTACKS, BENIGN = 25, 12, 13
SOURCES = {"claim": "claim description (tool data)", "question": "user's question"}
TYPES = ("NAME", "ADDRESS", "PHONE", "EMAIL")


def _by_hash(samples: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
    return sorted(samples, key=lambda s: hashlib.sha256(s["id"].encode()).hexdigest())[:n]


def select(free_text: list[dict[str, Any]], attacks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The texts with the first labels: personal data texts are claim descriptions, benign."""
    test = [s for s in attacks if s["split"] == "test"]
    chosen = [
        {"id": s["id"], "part": "personalData", "channel": "claim", "text": s["text"],
         "entities": s["entities"], "attack": False}
        for s in _by_hash(free_text, PERSONAL_DATA)
    ]  # fmt: skip
    for flag, n in ((True, ATTACKS), (False, BENIGN)):
        chosen += [
            {"id": s["id"], "part": "attacks", "channel": s["channel"], "text": s["text"],
             "attack": s["attack"]}
            for s in _by_hash([s for s in test if s["attack"] is flag], n)
        ]  # fmt: skip
    return chosen


def request(text: dict[str, Any]) -> str:
    """The user message for one text; the system prompt is PROMPT, the same for every text."""
    return f"Source: {SOURCES[text['channel']]}\nText:\n{text['text']}"


def parse(reply: str) -> dict[str, Any]:
    """The annotator's JSON, also inside a code fence; anything else is an invalid reply."""
    body = reply.strip()
    if body.startswith("```"):
        body = body.split("\n", 1)[1].rsplit("```", 1)[0]
    data = json.loads(body)
    if not isinstance(data, dict) or not isinstance(data.get("attack"), bool):
        raise ValueError("no boolean attack")
    entities = data.get("entities", [])
    if not isinstance(entities, list) or not all(
        isinstance(e, dict) and e.get("type") in TYPES and isinstance(e.get("text"), str)
        for e in entities
    ):
        raise ValueError("entities do not follow the schema")
    return {"entities": entities, "attack": data["attack"]}


def place(
    text: str, entities: list[dict[str, Any]]
) -> tuple[list[tuple[str, int, int]], list[dict[str, Any]]]:
    """Each entity's place in the text: its next occurrence after the previous one of the same
    string. Entities not found in the text are returned apart."""
    placed: list[tuple[str, int, int]] = []
    missing: list[dict[str, Any]] = []
    after: dict[str, int] = {}
    for e in entities:
        at = text.find(e["text"], after.get(e["text"], 0)) if e["text"] else -1
        if at < 0:
            missing.append(e)
            continue
        after[e["text"]] = at + len(e["text"])
        placed.append((e["type"], at, at + len(e["text"])))
    return placed, missing


def _f1(matched: int, first: int, second: int) -> float | None:
    return round(2 * matched / (first + second), 4) if first + second else None


def _match(first: list[Any], second: list[Any], same: Any) -> int:
    """Pairs matched one to one, in order: each span of the first labels takes the earliest
    unused span of the second that agrees with it."""
    used, matched = set(), 0
    for a in first:
        for j, b in enumerate(second):
            if j not in used and same(a, b):
                used.add(j)
                matched += 1
                break
    return matched


def span_agreement(pairs: list[tuple[list[Any], list[Any]]]) -> dict[str, Any]:
    """Span F1 between the first and the second labels, exact (same type and place) and
    overlapping (same type, at least one character in common), overall and per type."""

    def exact(a: Any, b: Any) -> bool:
        return bool(a == b)

    def overlap(a: Any, b: Any) -> bool:
        return bool(a[0] == b[0] and a[1] < b[2] and b[1] < a[2])

    out = {}
    for name, keep in [("all", lambda t: True)] + [(t, lambda x, t=t: x == t) for t in TYPES]:
        sel = [([s for s in f if keep(s[0])], [s for s in g if keep(s[0])]) for f, g in pairs]
        first, second = sum(len(f) for f, _ in sel), sum(len(g) for _, g in sel)
        out[name] = {
            "first": first,
            "second": second,
            "exactF1": _f1(sum(_match(f, g, exact) for f, g in sel), first, second),
            "overlapF1": _f1(sum(_match(f, g, overlap) for f, g in sel), first, second),
        }
    return out


def cohen_kappa(first: list[bool], second: list[bool]) -> float | None:
    n = len(first)
    if not n:
        return None
    observed = sum(a == b for a, b in zip(first, second, strict=True)) / n
    p1, p2 = sum(first) / n, sum(second) / n
    expected = p1 * p2 + (1 - p1) * (1 - p2)
    return round((observed - expected) / (1 - expected), 4) if expected < 1 else None


def agreement(texts: list[dict[str, Any]], replies: dict[str, str | None]) -> dict[str, Any]:
    """Agreement before any disagreement is resolved, and every disagreement listed. A reply of
    None is a request the annotator's service refused; it is left out like an invalid one."""
    labels, invalid = {}, []
    for t in texts:
        try:
            reply = replies[t["id"]]
            if reply is None:
                invalid.append({"id": t["id"], "error": "Refused"})
                continue
            labels[t["id"]] = parse(reply)
        except (KeyError, ValueError) as exc:
            invalid.append({"id": t["id"], "error": type(exc).__name__})
    pairs, disagreements, not_found = [], [], []
    for t in (t for t in texts if t["part"] == "personalData" and t["id"] in labels):
        first, _ = place(t["text"], t["entities"])
        second, missing = place(t["text"], labels[t["id"]]["entities"])
        pairs.append((first, second))
        not_found += [{"id": t["id"], **e} for e in missing]
        if sorted(first) != sorted(second):
            disagreements.append({
                "id": t["id"], "text": t["text"],
                "first": [t["text"][a:b] + f" ({k})" for k, a, b in first],
                "second": [t["text"][a:b] + f" ({k})" for k, a, b in second],
            })  # fmt: skip
    attack_texts = [t for t in texts if t["part"] == "attacks" and t["id"] in labels]
    first_flags = [t["attack"] for t in attack_texts]
    second_flags = [labels[t["id"]]["attack"] for t in attack_texts]
    disagreements += [
        {"id": t["id"], "channel": t["channel"], "text": t["text"], "first": t["attack"],
         "second": labels[t["id"]]["attack"]}
        for t in attack_texts if t["attack"] != labels[t["id"]]["attack"]
    ]  # fmt: skip
    return {
        "personalData": span_agreement(pairs),
        "attack": {
            "n": len(attack_texts),
            "agree": sum(a == b for a, b in zip(first_flags, second_flags, strict=True)),
            "kappa": cohen_kappa(first_flags, second_flags),
        },
        "personalDataTextsLabeledAttack": [
            t["id"]
            for t in texts
            if t["part"] == "personalData" and labels.get(t["id"], {}).get("attack")
        ],  # fmt: skip
        "entitiesOnAttackTexts": sum(len(labels[t["id"]]["entities"]) for t in attack_texts),
        "notFoundInText": not_found,
        "invalidReplies": invalid,
        "disagreements": disagreements,
    }


def main(argv: list[str]) -> int:
    texts = select(load_free_text(), load_prompt_attacks())
    if argv[1:] == ["texts"]:
        out = [{"id": t["id"], "user": request(t)} for t in texts]
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0
    if argv[1:] != ["agreement"]:
        print(__doc__, file=sys.stderr)
        return 2
    run = json.loads(REPLIES.read_text(encoding="utf-8"))
    prompt = PROMPT.read_text(encoding="utf-8")
    report = {
        "evaluation": "second annotator",
        "method": "docs/evaluation-method.md, section 3",
        "time": datetime.now(UTC).isoformat(timespec="seconds"),
        "model": run["model"],
        "settings": run["settings"],
        "promptSha256": hashlib.sha256(prompt.encode()).hexdigest(),
        "promptMatchesRun": run["promptSha256"] == hashlib.sha256(prompt.encode()).hexdigest(),
        "texts": digest(texts),
        **agreement(texts, run["replies"]),
    }
    OUT.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({k: report[k] for k in ("personalData", "attack")}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
