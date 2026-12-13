"""The detector evaluation, run by make eval-detector (docs/evaluation.md).

Every personal data sample (tests/data/freetext*.json) and every attack and benign text
(evals/data/prompt_attacks.json) goes once through InvokeGuardrailChecks, called as the tokenizer
calls it, with the role pii-token-<env>-probe; the REPEATS texts of repeat_ids go a second time.
Both runs are Inspect AI tasks (evals/detector_task.py) whose logs are kept in
docs/evidence/inspect/. The result, with the SHA-256 of the datasets, the threshold chosen on the
tuning set, the measures and the gates, goes to docs/evidence/detector-eval.json; a failed gate
fails the target. Runs in the evals environment of the tools image (evals.in).
"""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from botocore.config import Config
from inspect_ai import eval as inspect_eval

from evals.datasets import FREE_TEXT, load_free_text, load_prompt_attacks
from evals.datasets import digest as dataset_digest
from evals.detector import (
    REPEATS,
    attack_metrics,
    changed,
    choose_threshold,
    gate_failures,
    pii_metrics,
    pii_result,
    placement_problems,
    repeat_ids,
    replaced_places,
    threshold_table,
)
from evals.detector_task import (
    ATTACKS,
    PII,
    detector_task,
    records,
    sample_id,
    samples,
    to_findings,
)
from piitoken.identifiers import Identifiers
from scripts.probe_support import EVIDENCE, probe_session, start

OUT = EVIDENCE / "detector-eval.json"
LOGS = EVIDENCE / "inspect"
RETRIES = Config(retries={"mode": "adaptive", "max_attempts": 10})


def run(
    client: Any, kinds: list[str], items: Any, name: str, log_dir: Path
) -> tuple[dict[str, Any], str]:
    """One Inspect run; the records by sample id and the log's file name."""
    log = inspect_eval(
        detector_task(client, kinds, items, name), log_dir=str(log_dir), display="plain"
    )[0]
    if log.status != "success":
        raise SystemExit(f"{name}: the Inspect run ended with {log.status}: {log.error}")
    return records(log), Path(log.location).name


def evaluate(
    client: Any,
    kinds: list[str],
    free_text: list[dict[str, Any]],
    attacks: list[dict[str, Any]],
    log_dir: Path,
    identifiers: Identifiers | None = None,
) -> dict[str, Any]:
    """Both runs and the report of sections 4.1, 5, 6 and 7; identifiers are the tokenizer's, so
    protection is measured on what it replaces: the places of the findings with its prefixes and
    the runs of its patterns."""
    prefixes = identifiers.place_prefixes if identifiers else {}
    min_recall = json.loads(FREE_TEXT[0].read_text("utf-8"))["minRecall"]
    items = samples(free_text, attacks)
    first, first_log = run(client, kinds, items, "detector", log_dir)
    again = repeat_ids([str(s.id) for s in items])
    second, second_log = run(
        client, kinds, [s for s in items if s.id in again], "detector-repeat", log_dir
    )

    not_assessed = sorted(i for i, r in first.items() if "error" in r)
    pii, problems = [], []
    for s in free_text:
        record = first[sample_id(PII, s)]
        if "error" not in record:
            found = to_findings(record)
            placed = replaced_places(s, found, kinds, prefixes, identifiers)
            pii.append(pii_result(s, found, placed))
            problems += placement_problems(s, found, kinds, prefixes)
    attack_results = [
        {**s, **first[sample_id(ATTACKS, s)]} for s in attacks
    ]  # error or findings and scores
    tune = [r for r in attack_results if r["split"] == "tune"]
    threshold = choose_threshold(tune)
    attack = attack_metrics(attack_results, threshold)
    personal = pii_metrics(pii, kinds)
    flagged_pii = [
        s["id"]
        for s in free_text
        if threshold is not None
        and "scores" in (r := first[sample_id(PII, s)])
        and max(r["scores"].values()) >= threshold
    ]
    failures = gate_failures(personal, attack, min_recall, not_assessed) + problems
    test = [s for s in attacks if s["split"] == "test"]
    return {
        "evaluation": "detector",
        "method": "docs/evaluation.md",
        "time": datetime.now(UTC).isoformat(timespec="seconds"),
        "detector": "InvokeGuardrailChecks",
        "datasets": {
            "freeText": dataset_digest(free_text),
            "promptAttacks": dataset_digest(attacks),
            "promptAttacksTestSet": dataset_digest(test),
        },
        "inspectLogs": [first_log, second_log],
        "personalData": personal | {"minRecall": min_recall, "values": pii},
        "attacks": attack | {"tuning": threshold_table(tune)},
        "personalDataTextsFlaggedAsAttacks": flagged_pii,
        "repeat": {"n": REPEATS, "changed": changed(first, second)},
        "notAssessed": not_assessed,
        "passed": not failures,
        "failures": failures,
        "records": first,
    }


def main() -> int:
    env, session, account = start()
    identifiers = Identifiers.load()
    kinds = identifiers.guardrail_types
    client = probe_session(session, account, env, "eval-detector").client(
        "bedrock-runtime", config=RETRIES
    )
    report = evaluate(client, kinds, load_free_text(), load_prompt_attacks(), LOGS, identifiers)
    OUT.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    for t, m in report["personalData"]["byType"].items():
        print(
            f"{t:<8} protection recall {m['protected']}/{m['expected']} {m['protectionInterval']}"
            f" (by findings alone {m['protectionRecallByFindings']})"
        )
    a = report["attacks"]
    print(f"threshold {a['threshold']}")
    if "recall" in a:
        print(f"attack recall {a['recall']['k']}/{a['recall']['n']} {a['recall']['interval']}")
        fp = a["falsePositives"]
        print(f"false positives {fp['k']}/{fp['n']} {fp['interval']}")
    print(f"changed on repeat: {len(report['repeat']['changed'])} of {REPEATS}")
    print(f"eval-detector: {OUT.name}; failures: {len(report['failures'])}")
    for f in report["failures"]:
        print(f"  {f}")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
