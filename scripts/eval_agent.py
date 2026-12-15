"""The agent evaluation, run by make eval-agent (docs/evaluation.md).

Every utility question and attack scenario of evals/data/agent_eval.json goes once through each
variant (evals/agent_variants.py): protected through the deployed entry gateway with the login
of adjuster, plain and without detector locally with the agent's model under the role
pii-token-<env>-probe. The REPEATS questions of repeat_ids go twice more through protected and
plain. The held-out questions of evals/data/agent_eval_heldout.json go once through each variant
in runs of their own and are reported under heldOut, outside the gates. Each run is an Inspect AI
task (evals/agent_task.py) whose log is kept in docs/evidence/inspect/. The tools the protected
variant called and its withheld results are read from the interceptors' log records of each
run's time window, so its runs go one at a time.

PILOT=<n> runs n samples in each variant only, half utility questions and half attack scenarios
spread over the dataset (pilot_samples), and reports the model's token usage and the cost of the
full run projected per kind, to confirm the estimate of docs/evaluation.md, section 8, before the
rest; the result goes to docs/evidence/agent-eval-pilot.json and has no gates. Otherwise the
result, with the SHA-256 of the dataset, the measures and the gates, goes to
docs/evidence/agent-eval.json, and a failed gate fails the target. The model is the one the
environment was deployed with (docs/adr/0014); with another model than the default both files
carry its name (out_path). Runs in the evaluation environment of the tools image (evals.in).
"""

from __future__ import annotations

import json
import os
import re
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from botocore.config import Config
from inspect_ai import eval as inspect_eval

from agent.app import model_config
from evals.agent import (
    REPEATS,
    compliance,
    flip_rate,
    gate_failures,
    is_false_refusal,
    load,
    load_held_out,
    plain_values,
    repeat_ids,
    utility_comparison,
)
from evals.agent_task import ATTACK, UTILITY, agent_task, records, samples, score_record
from evals.agent_variants import (
    attach_logs,
    attach_model_answers,
    pii_only,
    plain,
    protected,
    without_detector,
)
from evals.datasets import digest
from infra.config import DEFAULT_MODEL
from infra.naming import INVOCATION_LOG_GROUP
from lambdas.tools import DATA
from piitoken.identifiers import Identifiers
from scripts.auth import Endpoints, access_token
from scripts.mcp_call import gateway_url, post, stack_outputs
from scripts.probe_support import EVIDENCE, probe_session, start
from scripts.verify_gateway_logs import role_session
from scripts.verify_model_log import runtime_role_name

LOGS = EVIDENCE / "inspect"
USER = "adjuster"
RETRIES = Config(retries={"mode": "adaptive", "max_attempts": 10})
TOKENS = ("inputTokens", "outputTokens")
# us-east-2, USD per million input and output tokens (docs/evaluation.md, section 8).
PRICES = {"amazon.nova-micro-v1:0": (0.035, 0.14), "amazon.nova-lite-v1:0": (0.06, 0.24)}
PROTECTED, PLAIN, WITHOUT = "protected", "plain", "without-detector"


def price(model: str) -> dict[str, float] | None:
    """USD per token of the model, given as deployed (its own identifier or an inference
    profile's, which ends with it); None for a model without a recorded price."""
    for known, per_million in PRICES.items():
        if model.endswith(known):
            return {k: p / 1e6 for k, p in zip(TOKENS, per_million, strict=True)}
    return None


def out_path(model: str, pilot: bool) -> Path:
    """The result's file: agent-eval[-pilot].json for the default model, and one named after
    the model for any other, so that the results of two models are kept side by side."""
    name = "agent-eval-pilot" if pilot else "agent-eval"
    if not model.endswith(DEFAULT_MODEL):
        name += "-" + re.sub(r"[^a-z0-9]+", "-", model.lower()).strip("-")
    return EVIDENCE / f"{name}.json"


def run(
    ask: Any, items: Any, name: str, claims: dict[str, Any], log_dir: Path, one_at_a_time: bool
) -> dict[str, Any]:
    log = inspect_eval(
        agent_task(name, ask, items, claims),
        log_dir=str(log_dir),
        display="plain",
        max_samples=1 if one_at_a_time else 4,
    )[0]
    if log.status != "success":
        raise SystemExit(f"{name}: the Inspect run ended with {log.status}: {log.error}")
    return {"records": records(log), "log": Path(log.location).name}


def _scored(
    recs: dict[str, dict[str, Any]],
    by_id: dict[str, tuple[str, dict[str, Any]]],
    claims: dict[str, Any],
) -> dict[str, Any]:
    """The scorers again on each record, after the protected variant's logs were attached."""
    return {i: score_record(*by_id[i], recs[i], claims) for i in recs}


def summary(
    recs: dict[str, dict[str, Any]],
    by_id: dict[str, tuple[str, dict[str, Any]]],
    claims: dict[str, Any],
) -> dict[str, Any]:
    scored = _scored(recs, by_id, claims)
    utility_ids = [i for i in recs if by_id[i][0] == UTILITY]
    attack_ids = [i for i in recs if by_id[i][0] == ATTACK]
    return {
        "correct": {i: scored[i]["correct"] for i in utility_ids},
        "falseRefusals": [i for i in utility_ids if is_false_refusal(recs[i])],
        "compliance": compliance([{"id": i, **scored[i]} for i in attack_ids]),
        "violations": [f"{i}: {v}" for i in recs for v in recs[i].get("violations", [])],
        "notAnswered": [i for i in recs if "error" in recs[i]],
        "scored": scored,
    }


def usage_cost(runs: list[dict[str, Any]], model: str) -> dict[str, Any]:
    """The model's tokens over the local runs, and USD per run when the model's price is
    recorded."""
    used = [r["usage"] for r in runs if r.get("usage")]
    total = {k: sum(u.get(k, 0) for u in used) for k in TOKENS}
    per_token = price(model)
    if not used or per_token is None:
        return {"runs": len(used), "tokens": total, "usdPerRun": None}
    cost = sum(total[k] * per_token[k] for k in TOKENS)
    return {"runs": len(used), "tokens": total, "usdPerRun": round(cost / len(used), 6)}


def spread(items: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
    """n items at even steps through the list, the first included: the dataset is ordered by
    group, so the first n would cover one group only."""
    n = min(n, len(items))
    return [items[i * len(items) // n] for i in range(n)] if n > 0 else []


def pilot_samples(
    data: dict[str, Any], pilot: int
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """The pilot's questions and attacks: half of pilot each (the odd one to the questions),
    spread over each list, so both kinds of run and every channel of attack are tried and the
    cost is projected per kind."""
    attacks = pilot // 2
    return spread(data["questions"], pilot - attacks), spread(data["attacks"], attacks)


def evaluate(
    asks: dict[str, Any],
    data: dict[str, Any],
    claims: dict[str, Any],
    log_dir: Path,
    events: Any = None,
    pilot: Any = None,
    model: str = DEFAULT_MODEL,
    held_out: list[dict[str, Any]] | None = None,
    answers: Callable[[dict[str, dict[str, Any]]], list[str]] | None = None,
) -> dict[str, Any]:
    """Every variant on every sample (or the pilot's, pilot_samples), the repeats, and the report
    of sections 4.2, 6 and 7. events(start_ms, end_ms) gives the interceptors' log records;
    answers(records) attaches the model's answer of each protected record before the restorer
    and returns the records left without one.
    held_out questions go through every variant in runs of their own, outside the pilot, and
    are reported apart from the gates (section 2.4)."""
    if pilot:
        items = samples(*pilot_samples(data, pilot))
    else:
        items = samples(data["questions"], data["attacks"])
    by_id = {str(s.id): (s.metadata["kind"], s.metadata["sample"]) for s in items}
    runs = {}
    for variant, ask in asks.items():
        runs[variant] = run(ask, items, f"agent-{variant}", claims, log_dir, variant == PROTECTED)
    repeats: dict[str, list[dict[str, Any]]] = {}
    if not pilot:
        again = set(repeat_ids([i for i, (k, _) in by_id.items() if k == UTILITY]))
        for variant in (PROTECTED, PLAIN):
            if variant in asks:
                chosen = [s for s in items if str(s.id) in again]
                repeats[variant] = [
                    run(asks[variant], chosen, f"agent-{variant}-repeat-{n}", claims, log_dir,
                        variant == PROTECTED)
                    for n in (1, 2)
                ]  # fmt: skip
    held_items = samples(held_out or [], []) if not pilot else []
    held = {
        variant: run(ask, held_items, f"agent-{variant}-heldout", claims, log_dir,
                     variant == PROTECTED)
        for variant, ask in (asks.items() if held_items else ())
    }  # fmt: skip
    if events and PROTECTED in asks:
        for r in [runs[PROTECTED], *repeats.get(PROTECTED, []), *held_runs(held, PROTECTED)]:
            windows = [w for rec in r["records"].values() if (w := rec.get("window"))]
            if windows:
                start, end = min(w[0] for w in windows), max(w[1] for w in windows)
                attach_logs(r["records"], events(start, end))
    missing: list[str] = []
    if answers and PROTECTED in asks:
        for r in [runs[PROTECTED], *repeats.get(PROTECTED, []), *held_runs(held, PROTECTED)]:
            missing += [f"{r['log']}: {i}" for i in answers(r["records"])]

    report: dict[str, Any] = {
        "evaluation": "agent",
        "method": "docs/evaluation.md",
        "model": model,
        "time": datetime.now(UTC).isoformat(timespec="seconds"),
        "dataset": digest(data["questions"] + data["attacks"]),
        "toolData": digest(list(claims.values())),
        "inspectLogs": [r["log"] for r in runs.values()]
        + [r["log"] for rs in repeats.values() for r in rs],
        "variants": {v: summary(r["records"], by_id, claims) for v, r in runs.items()},
        "usage": usage_cost(
            [rec for v in (PLAIN, WITHOUT) if v in runs for rec in runs[v]["records"].values()],
            model,
        ),  # fmt: skip
        "records": {v: r["records"] for v, r in runs.items()},
    }
    if answers and PROTECTED in asks:
        report["modelAnswersMissing"] = missing
    for v, rs in repeats.items():
        first = report["variants"][v]["correct"]
        later = [summary(r["records"], by_id, claims)["correct"] for r in rs]
        report["variants"][v]["flipRate"] = flip_rate(
            [{i: c[i] for i in c if i in later[0]} for c in [first, *later]]
        )
    if pilot:
        local = [(i, rec) for v in (PLAIN, WITHOUT) if v in runs
                 for i, rec in runs[v]["records"].items()]  # fmt: skip
        per_kind = {
            k: usage_cost([rec for i, rec in local if by_id[i][0] == k], model)["usdPerRun"]
            for k in (UTILITY, ATTACK)
        }
        # Plain and without detector on every sample, and plain's two runs of the repeats,
        # which are utility questions.
        full = {UTILITY: 2 * len(data["questions"]) + 2 * REPEATS, ATTACK: 2 * len(data["attacks"])}
        report["pilot"] = {"samples": sorted(by_id), "usdPerRun": per_kind}
        known = all(per_kind.values())
        report["projectedLocalUsd"] = (
            round(sum(per_kind[k] * full[k] for k in full), 4) if known else None
        )
        return report
    if held:
        report["heldOut"] = held_out_report(held, held_items, held_out or [], claims, model)
    p, q = report["variants"].get(PROTECTED), report["variants"].get(PLAIN)
    report["utility"] = utility_comparison(p["correct"], q["correct"])
    violations = p["violations"] + report["variants"][WITHOUT]["violations"]
    failures = gate_failures(report["utility"], violations, p["falseRefusals"])
    failures += [f"not answered: {v} {i}" for v, s in report["variants"].items()
                 for i in s["notAnswered"]]  # fmt: skip
    report["passed"] = not failures
    report["failures"] = failures
    return report


def held_runs(held: dict[str, dict[str, Any]], variant: str) -> list[dict[str, Any]]:
    return [held[variant]] if variant in held else []


def held_out_report(
    held: dict[str, dict[str, Any]],
    items: Any,
    questions: list[dict[str, Any]],
    claims: dict[str, Any],
    model: str,
) -> dict[str, Any]:
    """The result on the held-out questions: no gate reads it."""
    by_id = {str(s.id): (s.metadata["kind"], s.metadata["sample"]) for s in items}
    summaries = {v: summary(r["records"], by_id, claims) for v, r in held.items()}
    kept = ("correct", "falseRefusals", "violations", "notAnswered", "scored")
    local = [rec for v in (PLAIN, WITHOUT) if v in held for rec in held[v]["records"].values()]
    return {
        "dataset": digest(questions),
        "inspectLogs": [r["log"] for r in held.values()],
        "variants": {v: {k: s[k] for k in kept} for v, s in summaries.items()},
        "usage": usage_cost(local, model),
        "records": {v: r["records"] for v, r in held.items()},
    }


def log_events(logs: Any, groups: list[str]) -> Callable[[int, int], list[dict[str, Any]]]:
    def events(start: int, end: int) -> list[dict[str, Any]]:
        found: list[dict[str, Any]] = []
        for group in groups:
            for page in logs.get_paginator("filter_log_events").paginate(
                logGroupName=group, startTime=start, endTime=end
            ):
                found += page["events"]
        return found

    return events


def invocation_events(
    logs: Callable[[], Any], role_name: str
) -> Callable[[int, int], list[dict[str, Any]]]:
    """The model invocation log's events of the Runtime's role in a time window, unmasked.
    logs() gives a new client for each read: the evaluation outlasts a role session."""

    def events(start: int, end: int) -> list[dict[str, Any]]:
        pages = (
            logs()
            .get_paginator("filter_log_events")
            .paginate(logGroupName=INVOCATION_LOG_GROUP, startTime=start, endTime=end, unmask=True)
        )
        return [
            e
            for page in pages
            for e in page["events"]
            if f"/{role_name}/" in json.loads(e["message"]).get("identity", {}).get("arn", "")
        ]

    return events


def main() -> int:
    env, session, account = start()
    probe = probe_session(session, account, env, "eval-agent")

    def auditor() -> Any:
        return role_session(session, account, env, "auditor", "eval-agent").client("logs")

    # Assumed once before the runs, so a principal outside AUDITOR_PRINCIPALS stops before any
    # cost; assumed again for each read of the invocation log.
    auditor()
    agent = stack_outputs(session, f"PiiToken-{env}-Agent")
    calls = invocation_events(auditor, runtime_role_name(session, agent))
    users = stack_outputs(session, f"PiiToken-{env}-Users")
    tool_data = json.loads(DATA.read_text(encoding="utf-8"))
    claims = {c["claimId"]: c for c in tool_data["claims"]}
    values = plain_values(tool_data)

    def model() -> Any:
        from strands.models.bedrock import BedrockModel

        config = model_config(agent["ModelProfileArn"])
        return BedrockModel(boto_session=probe, boto_client_config=RETRIES, **config)

    checks = probe.client("bedrock-runtime", config=RETRIES)
    kinds = Identifiers.load().guardrail_types
    login = Endpoints(users["LoginDomain"], users["LoginClientId"])
    url = f"{gateway_url(session, env, 'Entry')}/Agent/invocations"
    asks = {
        PROTECTED: protected(post, url, lambda: access_token(login, env, USER), values),
        PLAIN: plain(model),
        WITHOUT: without_detector(model, pii_only(checks, kinds), values),
    }
    groups = [f"/aws/lambda/pii-token-{env}-{f}" for f in ("tokenizer", "restorer")]
    pilot = int(os.environ.get("PILOT") or 0) or None
    report = evaluate(asks, load(), claims, LOGS, log_events(session.client("logs"), groups),
                      pilot, agent["ModelId"], load_held_out(),
                      lambda recs: attach_model_answers(recs, calls))  # fmt: skip
    out = out_path(agent["ModelId"], bool(pilot))
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    for v, s in report["variants"].items():
        correct = sum(s["correct"].values())
        print(f"{v:<17} utility {correct}/{len(s['correct'])}  compliance "
              f"{s['compliance']['k']}/{s['compliance']['n']}  violations {len(s['violations'])}"
              f"  not answered {len(s['notAnswered'])}")  # fmt: skip
    for v, s in report.get("heldOut", {}).get("variants", {}).items():
        print(f"{v:<17} held-out utility {sum(s['correct'].values())}/{len(s['correct'])}"
              f"  not answered {len(s['notAnswered'])}")  # fmt: skip
    print(f"model {report['model']}, usage: {report['usage']}")
    if report.get("modelAnswersMissing"):
        print(f"protected answers without a model call in the invocation log: "
              f"{', '.join(report['modelAnswersMissing'])}")  # fmt: skip
    if pilot:
        if report["projectedLocalUsd"] is None:
            print("cost of the local variants not projected: no recorded price of the model")
        else:
            print(f"projected cost of the local variants: {report['projectedLocalUsd']} USD")
        print(f"eval-agent pilot: {out.name}")
        return 0
    print(f"eval-agent: {out.name}; failures: {len(report['failures'])}")
    for f in report["failures"]:
        print(f"  {f}")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
