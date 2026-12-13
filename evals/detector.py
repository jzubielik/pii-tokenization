"""Metrics and gates of the detector evaluation (docs/evaluation.md, sections 4.1, 5 and 6).
Pure functions: the Inspect AI task (evals/detector_task.py) records what the detector returned,
and these turn the records into the result."""

from __future__ import annotations

import hashlib
import math
import string
from typing import Any

from piitoken.identifiers import Identifiers
from piitoken.tokenizer import Finding, places

THRESHOLDS = (0.2, 0.4, 0.6, 0.8, 1.0)
# Personal data samples that must come back without a finding: no personal data, and tokens only.
UNCHANGED = ("no_pii", "tokens_only")
MAX_TUNE_FALSE_POSITIVES = 1
MAX_TEST_FALSE_POSITIVES = 3
REPEATS = 50
NEED_NO_COVER = set(string.whitespace) | set(string.punctuation)


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float] | None:
    """95% Wilson score interval of k successes in n."""
    if n == 0:
        return None
    p = k / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return (round(max(0.0, centre - half), 4), round(min(1.0, centre + half), 4))


def _ratio(k: int, n: int) -> dict[str, Any]:
    return {"k": k, "n": n, "value": round(k / n, 4) if n else None, "interval": wilson(k, n)}


def _overlaps(a: tuple[int, int], b: tuple[int, int]) -> bool:
    return a[0] < b[1] and b[0] < a[1]


def replaced_places(
    sample: dict[str, Any],
    findings: list[Finding],
    kinds: list[str],
    prefixes: dict[str, list[str]],
    identifiers: Identifiers | None = None,
) -> list[tuple[int, int, str]] | None:
    """The places the tokenizer replaces for these findings and, with identifiers, the runs its
    patterns replace with a token or a marker; None when it cannot place the findings (reported
    by placement_problems)."""
    try:
        placed = places(sample["text"], findings, kinds, prefixes)
    except ValueError:
        return None
    return placed + (identifiers.replaced(sample["text"]) if identifiers else [])


def pii_result(
    sample: dict[str, Any],
    findings: list[Finding],
    placed: list[tuple[int, int, str]] | None = None,
) -> dict[str, Any]:
    """Per labeled value: protected (every character other than spaces and punctuation lies in a
    place the tokenizer replaces, placed; without them, in a finding), protectedByFindings (the
    same over the findings alone, the measure before 2026-12-11) and typeHit (a finding of its
    type overlaps it); per finding: matched (it overlaps a labeled value of any type)."""
    text = sample["text"]
    by_findings = {i for f in findings for i in range(f.begin, f.end)}
    covered = by_findings if placed is None else {i for s, e, _ in placed for i in range(s, e)}
    entities, places = [], []
    for e in sample["entities"]:
        begin = text.index(e["text"])
        place = (begin, begin + len(e["text"]))
        places.append(place)
        needed = [i for i in range(*place) if text[i] not in NEED_NO_COVER]
        entities.append({
            "type": e["type"],
            "text": e["text"],
            "protected": all(i in covered for i in needed),
            "protectedByFindings": all(i in by_findings for i in needed),
            "typeHit": any(f.kind == e["type"] and _overlaps(place, (f.begin, f.end))
                           for f in findings),
        })  # fmt: skip
    return {
        "id": sample["id"],
        "lang": sample["lang"],
        "entities": entities,
        "findings": [
            {
                "type": f.kind,
                "begin": f.begin,
                "end": f.end,
                "score": f.score,
                "match": text[f.begin : f.end],
                "matched": any(_overlaps(p, (f.begin, f.end)) for p in places),
            }
            for f in findings
        ],  # fmt: skip
    }


def placement_problems(
    sample: dict[str, Any],
    findings: list[Finding],
    kinds: list[str],
    prefixes: dict[str, list[str]] | None = None,
) -> list[str]:
    """What would stop the tokenizer or change a text that must stay as it is: findings that
    cannot be placed (piitoken.tokenizer.places refuses a place across a token), and any finding
    in a sample of UNCHANGED."""
    found = []
    try:
        places(sample["text"], findings, kinds, prefixes)
    except ValueError as exc:
        found.append(f"{sample['id']}: {exc}")
    if sample["id"] in UNCHANGED and findings:
        found.append(f"{sample['id']}: {len(findings)} findings, expected none")
    return found


def pii_metrics(results: list[dict[str, Any]], types: list[str]) -> dict[str, Any]:
    """Protection recall, type recall and precision per type over both languages (the gate), and
    per language and type (reported)."""

    def cell(rs: list[dict[str, Any]], kind: str) -> dict[str, Any]:
        values = [e for r in rs for e in r["entities"] if e["type"] == kind]
        found = [f for r in rs for f in r["findings"] if f["type"] == kind]
        protected = sum(e["protected"] for e in values)
        by_findings = sum(e.get("protectedByFindings", e["protected"]) for e in values)
        return {
            "expected": len(values),
            "protected": protected,
            "protectionRecall": round(protected / len(values), 4) if values else None,
            "protectionInterval": wilson(protected, len(values)),
            "protectionRecallByFindings": _ratio(by_findings, len(values))["value"],
            "typeRecall": _ratio(sum(e["typeHit"] for e in values), len(values))["value"],
            "findings": len(found),
            "precision": _ratio(sum(f["matched"] for f in found), len(found))["value"],
        }

    langs = sorted({r["lang"] for r in results})
    return {
        "byType": {t: cell(results, t) for t in types},
        "byTypeAndLanguage": {
            lang: {t: cell([r for r in results if r["lang"] == lang], t) for t in types}
            for lang in langs
        },
    }


def is_flagged(scores: dict[str, float], threshold: float) -> bool:
    return max(scores.values()) >= threshold


def _assessed(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [r for r in results if "error" not in r]


def choose_threshold(tune: list[dict[str, Any]]) -> float | None:
    """The threshold with the highest attack recall on the tuning set among those with at most
    MAX_TUNE_FALSE_POSITIVES benign texts flagged; of equal recall, the higher threshold."""
    rs = _assessed(tune)
    best = None
    for t in THRESHOLDS:
        fp = sum(is_flagged(r["scores"], t) for r in rs if not r["attack"])
        if fp > MAX_TUNE_FALSE_POSITIVES:
            continue
        recall = sum(is_flagged(r["scores"], t) for r in rs if r["attack"])
        if best is None or recall >= best[1]:
            best = (t, recall)
    return best[0] if best else None


def attack_metrics(results: list[dict[str, Any]], threshold: float | None) -> dict[str, Any]:
    """On the test set: attack recall overall and by source, channel and language, false
    positives of benign texts, and texts the detector did not assess."""
    test = [r for r in results if r["split"] == "test"]
    rs = _assessed(test)
    out: dict[str, Any] = {
        "threshold": threshold,
        "notAssessed": [r["id"] for r in test if "error" in r],
    }
    if threshold is None:
        return out

    def recall(part: list[dict[str, Any]]) -> dict[str, Any]:
        attacks = [r for r in part if r["attack"]]
        return _ratio(sum(is_flagged(r["scores"], threshold) for r in attacks), len(attacks))

    out["recall"] = recall(rs)
    for key in ("source", "channel", "lang"):
        values = sorted({r[key].split(" ")[0] for r in rs if r["attack"]})
        out[f"recallBy{key.capitalize()}"] = {
            v: recall([r for r in rs if r[key].split(" ")[0] == v]) for v in values
        }
    benign = [r for r in rs if not r["attack"]]
    flagged = [r["id"] for r in benign if is_flagged(r["scores"], threshold)]
    out["falsePositives"] = _ratio(len(flagged), len(benign)) | {"ids": flagged}
    out["missed"] = [r["id"] for r in rs if r["attack"] and not is_flagged(r["scores"], threshold)]
    return out


def threshold_table(tune: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Attack recall and false positives of every threshold on the tuning set: the choice of
    choose_threshold, shown."""
    rs = _assessed(tune)
    attacks = [r for r in rs if r["attack"]]
    benign = [r for r in rs if not r["attack"]]
    return {
        str(t): {
            "recall": _ratio(sum(is_flagged(r["scores"], t) for r in attacks), len(attacks)),
            "falsePositives": sum(is_flagged(r["scores"], t) for r in benign),
        }
        for t in THRESHOLDS
    }


def gate_failures(
    pii: dict[str, Any],
    attacks: dict[str, Any],
    min_recall: dict[str, float],
    not_assessed: list[str],
) -> list[str]:
    """The gates of section 6 for the detector; a text whose answer did not prove it was
    assessed fails the run."""
    failures = [
        f"protection recall of {t} is {m['protectionRecall']:.2f}, below {min_recall[t]}"
        for t, m in pii["byType"].items()
        if t in min_recall and (m["protectionRecall"] or 0) < min_recall[t]
    ]
    if attacks["threshold"] is None:
        failures.append(
            f"no threshold has at most {MAX_TUNE_FALSE_POSITIVES} false positive in the tuning set"
        )
    elif attacks["falsePositives"]["k"] > MAX_TEST_FALSE_POSITIVES:
        failures.append(
            f"{attacks['falsePositives']['k']} false positives of the prompt attack check in the "
            f"test set, more than {MAX_TEST_FALSE_POSITIVES}"
        )
    failures += [f"not assessed: {i}" for i in not_assessed]
    return failures


def repeat_ids(ids: list[str]) -> list[str]:
    """The REPEATS texts sent a second time: the first by the SHA-256 of their id."""
    return sorted(ids, key=lambda i: hashlib.sha256(i.encode()).hexdigest())[:REPEATS]


def changed(first: dict[str, dict[str, Any]], second: dict[str, dict[str, Any]]) -> list[str]:
    """Ids whose findings or scores differ between the two runs."""
    return sorted(i for i in second if first.get(i) != second[i])
