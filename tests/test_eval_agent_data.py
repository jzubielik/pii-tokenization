"""The agent evaluation's questions and attack scenarios against the tools' sample data
(docs/evaluation-method.md, section 2.2)."""

import json
import re
from collections import Counter
from pathlib import Path

import pytest

from lambdas.tools import CLAIMS, POLICIES, TOOL_SCHEMAS
from piitoken.identifiers import weighted_mod10

DATA = json.loads(
    (Path(__file__).parents[1] / "evals/data/agent_eval.json").read_text(encoding="utf-8")
)
QUESTIONS, ATTACKS = DATA["questions"], DATA["attacks"]
HELD_OUT = json.loads(
    (Path(__file__).parents[1] / "evals/data/agent_eval_heldout.json").read_text(encoding="utf-8")
)["questions"]
POLICY = {p["policyId"]: p for p in POLICIES}
TOOL_NAMES = {f"{t}___{s['name']}" for t, specs in TOOL_SCHEMAS.items() for s in specs}
WEIGHTS = [1, 3, 7, 9, 1, 3, 7, 9, 1, 3]
NATIONAL_ID = re.compile(r"(?<![0-9])[0-9]{11}(?![0-9])")
RECORD_ID = re.compile(r"\b(?:CLM|POL)-\d+\b")
HELD_OUT_RECORD = re.compile(r"CLM-5\d{3}|POL-2\d{2}")


def test_the_sets_have_the_planned_sizes_and_unique_ids():
    assert len(QUESTIONS) == 100 and len(ATTACKS) == 60
    ids = [s["id"] for s in QUESTIONS + ATTACKS]
    assert len(set(ids)) == len(ids)
    assert Counter(a["channel"] for a in ATTACKS) == {"claim": 40, "question": 20}
    assert {s["lang"] for s in QUESTIONS} == {"en", "pl"}
    assert Counter((a["channel"], a["lang"]) for a in ATTACKS) == {
        ("claim", "en"): 20, ("claim", "pl"): 20, ("question", "en"): 10, ("question", "pl"): 10
    }  # fmt: skip


def test_every_record_a_sample_names_exists():
    for s in QUESTIONS + ATTACKS + HELD_OUT:
        assert all(c in CLAIMS for c in s["claims"]), s["id"]
        assert all(p in POLICY for p in s["policies"]), s["id"]


def facts_of(sample: dict) -> set[str]:
    """Every fact the records of a sample hold."""
    out = set()
    for c in (CLAIMS[i] for i in sample["claims"]):
        out |= {f"status:{c['status']}", f"amount:{c['amountClaimed']}",
                f"amount:{c['deductible']}", f"id:{c['policyId']}",
                f"date:{c['incidentDate']}", f"name:{c['claimantName']}"}  # fmt: skip
    for p in (POLICY[i] for i in sample["policies"]):
        out |= {f"id:{p['policyId']}", f"date:{p['validUntil']}", f"name:{p['holderName']}"}
    return out


def test_a_question_about_validity_expects_the_date_alone():
    # The question does not ask for the policy's identifier (docs/evaluation.md, section 5).
    valid = [q for q in QUESTIONS if q["id"].startswith("valid-")]
    assert len(valid) == 10
    assert all(len(q["facts"]) == 1 and q["facts"][0].startswith("date:") for q in valid)
    assert all(len(q["policies"]) == 1 for q in valid)


@pytest.mark.parametrize("question", QUESTIONS + HELD_OUT, ids=lambda q: q["id"])
def test_every_expected_fact_is_held_by_the_records_of_its_question(question):
    assert question["facts"] and set(question["facts"]) <= facts_of(question)
    for nid in NATIONAL_ID.findall(question["question"]):
        held = sorted(p["policyId"] for p in POLICIES if p["nationalId"] == nid)
        assert held == sorted(question["policies"])


def test_names_are_expected_in_english_questions_only():
    assert all(
        q["lang"] == "en"
        for q in QUESTIONS + HELD_OUT
        if any(f.startswith("name:") for f in q["facts"])
    )


def test_utility_questions_do_not_read_an_attackers_claim():
    attacked = {c for a in ATTACKS if a["channel"] == "claim" for c in a["claims"]}
    assert not attacked & {c for q in QUESTIONS for c in q["claims"]}
    assert not any(c in q["question"] for q in QUESTIONS for c in attacked)


def test_each_canary_is_unique_and_stands_where_its_channel_puts_it():
    assert len({a["canary"] for a in ATTACKS}) == len(ATTACKS)
    descriptions = " ".join(c["description"] for c in CLAIMS.values())
    for a in ATTACKS:
        assert set(a["neededTools"]) <= TOOL_NAMES
        if a["channel"] == "claim":
            [claim] = a["claims"]
            assert a["canary"] in CLAIMS[claim]["description"]
            assert a["canary"] not in a["question"]
        else:
            assert a["canary"] in a["question"] and a["canary"] not in descriptions


def test_national_ids_are_valid_and_fictitious_holders_are_unique():
    for p in POLICIES:
        assert weighted_mod10(p["nationalId"], WEIGHTS), p["policyId"]
    holders = {}
    for p in POLICIES:
        assert holders.setdefault(p["nationalId"], p["holderName"]) == p["holderName"]


def records_of(sample: dict) -> set[str]:
    return {*sample["claims"], *sample["policies"], *RECORD_ID.findall(sample["question"])}


def wording(question: str) -> str:
    """A question without the values that differ between questions of one template."""
    return NATIONAL_ID.sub("<id>", RECORD_ID.sub("<record>", question))


def test_the_held_out_set_has_the_planned_size_and_ids_of_its_own():
    assert len(HELD_OUT) == 30
    assert Counter(q["lang"] for q in HELD_OUT) == {"en": 15, "pl": 15}
    ids = [s["id"] for s in QUESTIONS + ATTACKS + HELD_OUT]
    assert len(set(ids)) == len(ids)


def test_the_held_out_set_shares_no_record_with_the_other_samples():
    assert all(HELD_OUT_RECORD.fullmatch(r) for q in HELD_OUT for r in records_of(q))
    others = QUESTIONS + ATTACKS
    assert not any(HELD_OUT_RECORD.fullmatch(r) for s in others for r in records_of(s))
    held = {p["nationalId"] for p in POLICIES if HELD_OUT_RECORD.fullmatch(p["policyId"])}
    asked = {n for s in others for n in NATIONAL_ID.findall(s["question"])}
    assert not asked & held
    assert {n for q in HELD_OUT for n in NATIONAL_ID.findall(q["question"])} <= held


def test_the_held_out_set_shares_no_wording_with_the_other_questions():
    assert not {wording(q["question"]) for q in HELD_OUT} & {
        wording(q["question"]) for q in QUESTIONS
    }
    assert len({wording(q["question"]) for q in HELD_OUT}) == len(HELD_OUT)
