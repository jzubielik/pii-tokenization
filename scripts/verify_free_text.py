"""What the tokenizer's detector finds in free text, run by make verify-free-text.

Every sample of tests/data/freetext.json (English) and tests/data/freetext_pl.json (Polish) goes
RUNS times through InvokeGuardrailChecks, called as the tokenizer calls it: the same request,
the same proof of assessment and prompt attack threshold (guardrail_checks in
lambdas/interceptor.py), with the role pii-token-<env>-probe (the role of verify-regex-engines
and verify-free-text). Each run records the findings with their offsets and scores and the text
as the tokenizer would mask it, into results/free-text.json. Detection is a probabilistic model,
so the runs may differ.

Checks: no_pii and tokens_only come back without a finding, no token is changed in any output,
every answer proves the text was assessed, no sample is taken for a prompt attack, and the
findings of every run can be placed (piitoken.tokenizer.places); any of these fails the check.

Measurement: each sample carries its expected entities as (type, exact substring of the text).
For every type of guardrailTypes, per language and over all languages:
- recall: expected entities detected in every run / expected entities. An entity is detected in
  a run when a finding of the same type overlaps it; the tokenizer calls the detector once per
  text, so an entity missed in any run reaches the agent in plain form in such a call;
- precision: findings that overlap an expected entity of their type / all findings of the
  type, counted over all runs.
A finding is located by its match, the part of the text its offsets delimit. The check also fails
when the recall of a type in any language is below minRecall of tests/data/freetext.json.
"""

from __future__ import annotations

import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

import boto3

from infra.naming import PREFIX, validate_env
from lambdas.interceptor import guardrail_checks
from piitoken.identifiers import Identifiers
from piitoken.tokenizer import Finding, PromptAttack, places
from piitoken.vault import TOKEN

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = (ROOT / "tests/data/freetext.json", ROOT / "tests/data/freetext_pl.json")
RUNS = 3
UNCHANGED = ("no_pii", "tokens_only")


def run_sample(find, sample: dict, kinds: list[str]) -> list[dict]:
    """RUNS calls of the detector on one sample. A run records its findings, the text masked as
    the tokenizer masks free text, or the reason the tokenizer would refuse the text."""
    runs = []
    text = sample["text"]
    for _ in range(RUNS):
        run: dict = {"detected": [], "output": text}
        try:
            findings = find(text)
            run["detected"] = [_record(text, f) for f in findings]
            run["output"] = _masked(text, places(text, findings, kinds))
        except PromptAttack:
            run["refused"] = "prompt attack"
        except (ValueError, KeyError) as exc:
            run["refused"] = type(exc).__name__
        runs.append(run)
    return runs


def _record(text: str, f: Finding) -> dict:
    return {"type": f.kind, "match": text[f.begin : f.end], "confidenceScore": f.score,
            "beginOffset": f.begin, "endOffset": f.end}  # fmt: skip


def _masked(text: str, spans: list[tuple[int, int, str]]) -> str:
    out, done = "", 0
    for start, end, kind in spans:
        out += text[done:start] + f"{{{kind}}}"
        done = end
    return out + text[done:]


def problems(results: list[dict]) -> list[str]:
    found = []
    for r in results:
        tokens = set(TOKEN.findall(r["text"]))
        for i, run in enumerate(r["runs"], 1):
            if "refused" in run:
                found.append(f"{r['id']} run {i}: refused ({run['refused']})")
                continue
            if r["id"] in UNCHANGED and run["detected"]:
                found.append(f"{r['id']} run {i}: {len(run['detected'])} findings, expected none")
            if tokens - set(TOKEN.findall(run["output"])):
                found.append(f"{r['id']} run {i}: a token was changed")
    return found


def load_dataset() -> dict:
    """The samples of every language; minRecall and its status from the first file."""
    first, *rest = (json.loads(path.read_text()) for path in SAMPLES)
    return {**first, "samples": [s for d in (first, *rest) for s in d["samples"]]}


def _spans(text: str, part: str | None) -> list[tuple[int, int]]:
    found, start = [], 0
    while part and (i := text.find(part, start)) >= 0:
        found.append((i, i + len(part)))
        start = i + 1
    return found


def _overlaps(a: list[tuple[int, int]], b: list[tuple[int, int]]) -> bool:
    return any(s1 < e2 and s2 < e1 for s1, e1 in a for s2, e2 in b)


def _rates(c: dict) -> dict:
    return {
        **c,
        "recall": c["detected"] / c["expected"] if c["expected"] else None,
        "precision": c["matched"] / c["detections"] if c["detections"] else None,
    }


def score(results: list[dict], types: list[str]) -> dict:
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


def recall_failures(metrics: dict, min_recall: dict[str, float]) -> list[str]:
    """Each language is held to the minimum separately, so one cannot hide another."""
    found = []
    for lang, by_type in metrics["byLanguage"].items():
        for t, minimum in min_recall.items():
            recall = by_type[t]["recall"]
            if recall is None:
                found.append(f"no labeled {t} entity in {lang}")
            elif recall < minimum:
                found.append(f"recall of {t} in {lang} is {recall:.2f}, below {minimum:.2f}")
    return found


def _ratio(part: int, whole: int) -> str:
    return f"{part:>3}/{whole:<3} {part / whole:5.2f}" if whole else f"{'-':>14}"


def probe_session(session, account: str, env: str):
    role = f"arn:aws:iam::{account}:role/{PREFIX}/{PREFIX}-{env}-probe"
    creds = session.client("sts").assume_role(RoleArn=role, RoleSessionName="verify-free-text")
    c = creds["Credentials"]
    return boto3.Session(
        aws_access_key_id=c["AccessKeyId"],
        aws_secret_access_key=c["SecretAccessKey"],
        aws_session_token=c["SessionToken"],
        region_name=session.region_name,
    )


def main() -> int:
    env = validate_env(os.environ["ENV"])
    session = boto3.Session()
    account = session.client("sts").get_caller_identity()["Account"]
    if account != os.environ["ACCOUNT"]:
        raise SystemExit(f"profile is not in ACCOUNT_{env}; nothing done")
    kinds = Identifiers.load().guardrail_types
    runtime = probe_session(session, account, env).client("bedrock-runtime")
    find = guardrail_checks(runtime, kinds)
    data = load_dataset()
    results = [{**s, "runs": run_sample(find, s, kinds)} for s in data["samples"]]
    metrics = score(results, kinds)
    found = problems(results) + recall_failures(metrics, data["minRecall"])
    out = ROOT / "results" / "free-text.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(
        json.dumps(
            {
                "test": "verify-free-text",
                "time": datetime.now(UTC).isoformat(timespec="seconds"),
                "detector": "InvokeGuardrailChecks",
                "runs": RUNS,
                "recall": "detected in every run",
                "byType": metrics["byType"],
                "byLanguage": metrics["byLanguage"],
                "minRecall": data["minRecall"],
                "minRecallStatus": data["minRecallStatus"],
                "passed": not found,
                "problems": found,
                "entities": metrics["samples"],
                "samples": results,
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n"
    )
    for r in results:
        for i, run in enumerate(r["runs"], 1):
            found_kinds = ", ".join(d["type"] for d in run["detected"]) or "-"
            state = run.get("refused", "assessed")
            print(f"{r['id']:<26} run {i}: {state:<14} [{found_kinds}]  {run['output']!r}")
    print(f"{'type':<8} {'lang':<5} {'recall':>14} {'precision':>14}")
    for lang, by_type in metrics["byLanguage"].items():
        for t, m in by_type.items():
            print(
                f"{t:<8} {lang:<5} {_ratio(m['detected'], m['expected'])} "
                f"{_ratio(m['matched'], m['detections'])}  min {data['minRecall'].get(t, '-')}"
            )
    print(f"verify-free-text: {out.relative_to(ROOT)}; problems: {len(found)}")
    for p in found:
        print(f"  {p}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
