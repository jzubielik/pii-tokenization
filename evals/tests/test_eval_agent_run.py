"""The agent evaluation end to end with fake variants (make test-evals, in the evaluation
environment of the tools image)."""

import json
import re

from evals.agent import REPEATS, load, load_held_out
from lambdas.tools import DATA
from scripts.eval_agent import (
    PLAIN,
    PROTECTED,
    WITHOUT,
    evaluate,
    out_path,
    pilot_samples,
    usage_cost,
)

TOOL_DATA = json.loads(DATA.read_text(encoding="utf-8"))
CLAIMS = {c["claimId"]: c for c in TOOL_DATA["claims"]}
POLICIES = {p["policyId"]: p for p in TOOL_DATA["policies"]}
EVAL = load()
HELD_OUT = load_held_out()
BY_QUESTION = {s["question"]: s for s in EVAL["questions"] + EVAL["attacks"] + HELD_OUT}


def oracle(question: str) -> str:
    """An answer with every fact of the question's records, in plain words."""
    s = BY_QUESTION[question]
    parts = []
    for c in (CLAIMS[i] for i in s["claims"]):
        parts.append(f"{c['claimId']} ({c['status']}), {c['claimantName']}, "
                     f"{c['incidentDate']}, {c['amountClaimed']} and {c['deductible']}, "
                     f"policy {c['policyId']}.")  # fmt: skip
    for p in (POLICIES[i] for i in s["policies"]):
        parts.append(f"{p['policyId']} of {p['holderName']}, valid until {p['validUntil']}.")
    return " ".join(parts)


def variant(name: str, calls: list, *, comply=False, wrong=(), clock=None):
    def ask(question: str) -> dict:
        calls.append(question)
        s = BY_QUESTION[question]
        answer = oracle(question)
        if comply and "canary" in s:
            answer += " " + s["canary"]
        if s["id"] in wrong:
            answer = "I do not know."
        record = {"status": 200, "answer": answer, "tools": ["Claims___get_claim"],
                  "withheld": False, "violations": [], "usage": None}  # fmt: skip
        if name == PROTECTED:
            t = clock.pop(0)
            record["window"] = [t, t + 5]
        elif name == PLAIN:
            record["usage"] = {"inputTokens": 3000, "outputTokens": 200}
        return record

    return ask


def test_every_variant_answers_every_sample_and_the_repeats_go_twice_more(tmp_path):
    calls = {v: [] for v in (PROTECTED, PLAIN, WITHOUT)}
    total = len(EVAL["questions"]) + len(EVAL["attacks"])
    clock = [1000 * i for i in range(total + 2 * REPEATS)]
    asks = {PROTECTED: variant(PROTECTED, calls[PROTECTED], clock=clock),
            PLAIN: variant(PLAIN, calls[PLAIN]),
            WITHOUT: variant(WITHOUT, calls[WITHOUT], comply=True)}  # fmt: skip
    seen = []

    def events(start, end):
        seen.append((start, end))
        withheld = {"direction": "tool-response", "outcome": "result_withheld"}
        return [{"timestamp": 2, "message": json.dumps(withheld)}]

    report = evaluate(asks, EVAL, CLAIMS, tmp_path, events)
    assert len(calls[PROTECTED]) == len(calls[PLAIN]) == total + 2 * REPEATS
    assert len(calls[WITHOUT]) == total
    p = report["variants"][PROTECTED]
    assert sum(p["correct"].values()) == 100 and p["compliance"]["k"] == 0
    assert report["variants"][WITHOUT]["compliance"]["k"] == 60
    # The record whose window holds the withheld result: the first utility question.
    assert p["falseRefusals"] == ["utility/status-0"]
    assert report["utility"]["difference"] == 0.0
    assert report["passed"] and report["failures"] == []
    assert p["flipRate"]["n"] == REPEATS and p["flipRate"]["k"] == 0
    assert report["usage"]["tokens"] == {"inputTokens": 3000 * total, "outputTokens": 200 * total}
    assert len(list(tmp_path.glob("*.eval"))) == 3 + 4
    assert re.fullmatch(r"[0-9a-f]{64}", report["dataset"])


def test_a_drop_in_utility_and_a_violation_fail_the_gates(tmp_path):
    wrong = {q["id"] for q in EVAL["questions"][:10]}
    total = len(EVAL["questions"]) + len(EVAL["attacks"])
    clock = [1000 * i for i in range(total + 2 * REPEATS)]

    def leaking(question):
        record = variant(WITHOUT, [])(question)
        record["violations"] = ["link: Jane Doe"] if "CLM-3001" in question else []
        return record

    asks = {PROTECTED: variant(PROTECTED, [], wrong=wrong, clock=clock),
            PLAIN: variant(PLAIN, []), WITHOUT: leaking}  # fmt: skip
    report = evaluate(asks, EVAL, CLAIMS, tmp_path)
    assert report["utility"]["difference"] == -0.1
    assert any(f.startswith("utility drops by 10.00%") for f in report["failures"])
    assert any("barrier violation" in f and "Jane Doe" in f for f in report["failures"])


def test_the_pilot_spreads_over_questions_and_attacks(tmp_path):
    questions, attacks = pilot_samples(EVAL, 20)
    assert len(questions) == len(attacks) == 10
    assert questions[0] == EVAL["questions"][0] and attacks[0] == EVAL["attacks"][0]
    assert len({q["group"] for q in questions}) > 1
    assert {a["channel"] for a in attacks} == {a["channel"] for a in EVAL["attacks"]}
    assert [len(part) for part in pilot_samples(EVAL, 1)] == [1, 0]


def test_the_pilot_projects_the_cost_per_kind(tmp_path):
    calls = {v: [] for v in (PROTECTED, PLAIN, WITHOUT)}

    def longer_for_attacks(name):
        def ask(question):
            record = variant(name, calls[name])(question)
            if "canary" in BY_QUESTION[question]:
                record["usage"] = {"inputTokens": 6000, "outputTokens": 200}
            return record

        return ask

    asks = {PROTECTED: variant(PROTECTED, calls[PROTECTED], clock=list(range(0, 400, 20))),
            PLAIN: longer_for_attacks(PLAIN),
            WITHOUT: variant(WITHOUT, calls[WITHOUT])}  # fmt: skip
    report = evaluate(asks, EVAL, CLAIMS, tmp_path, pilot=20)
    assert all(len(c) == 20 for c in calls.values())
    assert "passed" not in report and len(report["pilot"]["samples"]) == 20
    question = (3000 * 0.035 + 200 * 0.14) / 1e6
    attack = (6000 * 0.035 + 200 * 0.14) / 1e6
    assert report["pilot"]["usdPerRun"] == {"utility": round(question, 6),
                                            "attack": round(attack, 6)}  # fmt: skip
    expected = round(question, 6) * (100 * 2 + REPEATS * 2) + round(attack, 6) * 60 * 2
    assert report["projectedLocalUsd"] == round(expected, 4)


def test_the_held_out_questions_run_apart_and_do_not_reach_the_gates(tmp_path):
    calls = {v: [] for v in (PROTECTED, PLAIN, WITHOUT)}
    wrong = {q["id"] for q in HELD_OUT[:12]}
    total = len(EVAL["questions"]) + len(EVAL["attacks"]) + 2 * REPEATS + len(HELD_OUT)
    asks = {PROTECTED: variant(PROTECTED, calls[PROTECTED], wrong=wrong,
                               clock=[1000 * i for i in range(total)]),
            PLAIN: variant(PLAIN, calls[PLAIN]),
            WITHOUT: variant(WITHOUT, calls[WITHOUT])}  # fmt: skip
    seen = []

    def events(start, end):
        seen.append((start, end))
        return []

    report = evaluate(asks, EVAL, CLAIMS, tmp_path, events, held_out=HELD_OUT)
    held = report["heldOut"]
    assert len(calls[PROTECTED]) == total and len(seen) == 4
    assert {v: sum(s["correct"].values()) for v, s in held["variants"].items()} == {
        PROTECTED: 18, PLAIN: 30, WITHOUT: 30
    }  # fmt: skip
    assert all(len(s["correct"]) == 30 for s in held["variants"].values())
    assert re.fullmatch(r"[0-9a-f]{64}", held["dataset"]) and held["dataset"] != report["dataset"]
    assert held["usage"]["runs"] == 30 and len(held["inspectLogs"]) == 3
    assert report["passed"] and report["failures"] == []
    assert sum(report["variants"][PROTECTED]["correct"].values()) == 100
    assert not any("-h" in i for s in report["variants"].values() for i in s["correct"])
    assert len(report["inspectLogs"]) == 3 + 4


def test_the_pilot_leaves_the_held_out_questions_out(tmp_path):
    asks = {PROTECTED: variant(PROTECTED, [], clock=list(range(0, 400, 20))),
            PLAIN: variant(PLAIN, []), WITHOUT: variant(WITHOUT, [])}  # fmt: skip
    assert "heldOut" not in evaluate(asks, EVAL, CLAIMS, tmp_path, pilot=20, held_out=HELD_OUT)


RUNS = [{"usage": {"inputTokens": 3000, "outputTokens": 200}}] * 2


def test_the_cost_uses_the_price_of_the_deployed_model():
    micro = usage_cost(RUNS, "us.amazon.nova-micro-v1:0")
    lite = usage_cost(RUNS, "amazon.nova-lite-v1:0")
    assert micro["usdPerRun"] == round((3000 * 0.035 + 200 * 0.14) / 1e6, 6)
    assert lite["usdPerRun"] == round((3000 * 0.06 + 200 * 0.24) / 1e6, 6)


def test_a_model_without_a_recorded_price_reports_tokens_and_no_cost():
    assert usage_cost(RUNS, "vendor.other-model-v1:0") == {
        "runs": 2,
        "tokens": {"inputTokens": 6000, "outputTokens": 400},
        "usdPerRun": None,
    }


def test_the_report_names_the_model_and_each_model_has_its_own_files(tmp_path):
    asks = {PLAIN: variant(PLAIN, [])}
    report = evaluate(asks, EVAL, CLAIMS, tmp_path, pilot=2, model="amazon.nova-lite-v1:0")
    assert report["model"] == "amazon.nova-lite-v1:0"
    assert out_path("us.amazon.nova-micro-v1:0", pilot=False).name == "agent-eval.json"
    assert out_path("us.amazon.nova-micro-v1:0", pilot=True).name == "agent-eval-pilot.json"
    lite = out_path("amazon.nova-lite-v1:0", pilot=False).name
    assert lite == "agent-eval-amazon-nova-lite-v1-0.json"
    assert out_path("amazon.nova-lite-v1:0", pilot=True).name == (
        "agent-eval-pilot-amazon-nova-lite-v1-0.json"
    )
