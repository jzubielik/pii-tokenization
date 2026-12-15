"""Recall and precision of a detector over several runs, as make probe-guardrail-checks records
them (docs/evidence/guardrail-checks-probe.json). The evaluation of the deployed detector is
make eval-detector (docs/evaluation-method.md).

Each sample carries its expected entities as (type, exact substring of the text) and its runs,
each with the detections as type and match. For every type, per language and over all
languages:
- recall: expected entities detected in every run / expected entities. An entity is detected in
  a run when a detection of the same type overlaps it;
- precision: detections that overlap an expected entity of their type / all detections of the
  type, counted over all runs.
A detection is located by its match: every place where that text occurs.
"""

from __future__ import annotations

from typing import Any


def _spans(text: str, part: str | None) -> list[tuple[int, int]]:
    found, start = [], 0
    while part and (i := text.find(part, start)) >= 0:
        found.append((i, i + len(part)))
        start = i + 1
    return found


def _overlaps(a: list[tuple[int, int]], b: list[tuple[int, int]]) -> bool:
    return any(s1 < e2 and s2 < e1 for s1, e1 in a for s2, e2 in b)


def _rates(c: dict[str, Any]) -> dict[str, Any]:
    return {
        **c,
        "recall": c["detected"] / c["expected"] if c["expected"] else None,
        "precision": c["matched"] / c["detections"] if c["detections"] else None,
    }


def score(results: list[dict[str, Any]], types: list[str]) -> dict[str, Any]:
    """Recall and precision per type, per language and type, and per expected entity."""
    langs = sorted({r["lang"] for r in results})
    zero = ("expected", "detected", "detections", "matched")
    by_lang = {lang: {t: dict.fromkeys(zero, 0) for t in types} for lang in langs}
    per_sample = []
    for r in results:
        counts = by_lang[r["lang"]]
        expected = [(e, _spans(r["text"], e["text"])) for e in r["entities"]]
        hits = [0] * len(expected)
        for run in r["runs"]:
            found = [d for d in run["detected"] if d.get("type") in types]
            for i, (e, span) in enumerate(expected):
                hits[i] += any(
                    d["type"] == e["type"] and _overlaps(span, _spans(r["text"], d["match"]))
                    for d in found
                )
            for d in found:
                counts[d["type"]]["detections"] += 1
                counts[d["type"]]["matched"] += any(
                    e["type"] == d["type"] and _overlaps(span, _spans(r["text"], d["match"]))
                    for e, span in expected
                )
        entities = []
        for (e, _), n in zip(expected, hits, strict=True):
            if e["type"] not in types:
                continue
            counts[e["type"]]["expected"] += 1
            counts[e["type"]]["detected"] += bool(r["runs"]) and n == len(r["runs"])
            entities.append({**e, "runsDetected": n})
        per_sample.append({"id": r["id"], "entities": entities})
    by_type = {
        t: _rates({k: sum(by_lang[lang][t][k] for lang in langs) for k in zero}) for t in types
    }
    return {
        "byType": by_type,
        "byLanguage": {lang: {t: _rates(c) for t, c in by_lang[lang].items()} for lang in langs},
        "samples": per_sample,
    }
