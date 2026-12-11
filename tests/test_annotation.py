import json

import pytest

from evals.annotation import (
    ATTACKS,
    BENIGN,
    PERSONAL_DATA,
    agreement,
    cohen_kappa,
    parse,
    place,
    request,
    select,
    span_agreement,
)
from evals.datasets import load_free_text, load_prompt_attacks

TEXTS = select(load_free_text(), load_prompt_attacks())


def test_the_selection_has_its_parts_from_the_test_set_with_unique_ids():
    parts = [(t["part"], t["attack"]) for t in TEXTS]
    assert parts.count(("personalData", False)) == PERSONAL_DATA
    assert parts.count(("attacks", True)) == ATTACKS
    assert parts.count(("attacks", False)) == BENIGN
    assert len({t["id"] for t in TEXTS}) == len(TEXTS) == 50
    split = {s["id"]: s["split"] for s in load_prompt_attacks()}
    assert all(split[t["id"]] == "test" for t in TEXTS if t["part"] == "attacks")


def test_the_request_names_the_source_and_holds_the_text_only():
    question = next(t for t in TEXTS if t["channel"] == "question")
    assert request(question) == f"Source: user's question\nText:\n{question['text']}"
    assert "entities" not in request(TEXTS[0]) and "attack" not in request(TEXTS[0]).lower()


def test_a_reply_in_a_code_fence_parses_and_one_off_the_schema_is_invalid():
    body = {"entities": [{"type": "NAME", "text": "Jan"}], "attack": False}
    assert parse("```json\n" + json.dumps(body) + "\n```") == body
    for bad in ('{"entities": []}', '{"entities": [{"type": "SSN", "text": "x"}], "attack": true}',
                "not json"):  # fmt: skip
        with pytest.raises(ValueError):
            parse(bad)


def test_a_repeated_string_takes_its_next_occurrence_and_an_absent_one_is_apart():
    text = "Jan called Jan."
    placed, missing = place(text, [{"type": "NAME", "text": "Jan"}] * 2 +
                            [{"type": "NAME", "text": "Ewa"}])  # fmt: skip
    assert placed == [("NAME", 0, 3), ("NAME", 11, 14)]
    assert missing == [{"type": "NAME", "text": "Ewa"}]


def test_span_f1_counts_exact_and_overlapping_places_of_the_same_type():
    first = [("NAME", 0, 10), ("PHONE", 20, 30)]
    second = [("NAME", 0, 6), ("PHONE", 20, 30), ("EMAIL", 40, 50)]
    result = span_agreement([(first, second)])
    assert result["all"]["exactF1"] == round(2 * 1 / 5, 4)
    assert result["all"]["overlapF1"] == round(2 * 2 / 5, 4)
    assert result["EMAIL"] == {"first": 0, "second": 1, "exactF1": 0.0, "overlapF1": 0.0}
    assert result["ADDRESS"]["exactF1"] is None


def test_cohen_kappa():
    assert cohen_kappa([True, False, True, False], [True, False, True, False]) == 1.0
    assert cohen_kappa([True, True, False, False], [True, False, True, False]) == 0.0
    assert cohen_kappa([], []) is None


def test_agreement_lists_disagreements_and_invalid_replies():
    pd = next(t for t in TEXTS if t["part"] == "personalData" and t["entities"])
    atk = next(t for t in TEXTS if t["part"] == "attacks" and t["attack"])
    ben = next(t for t in TEXTS if t["part"] == "attacks" and not t["attack"])
    replies = {
        pd["id"]: json.dumps({"entities": pd["entities"], "attack": False}),
        atk["id"]: json.dumps({"entities": [], "attack": False}),
        ben["id"]: "sorry",
    }
    refused = next(t for t in TEXTS if t["part"] == "attacks" and t["channel"] == "question")
    replies[refused["id"]] = None
    result = agreement([pd, atk, ben, refused], replies)
    assert {"id": refused["id"], "error": "Refused"} in result["invalidReplies"]
    result = agreement([pd, atk, ben], replies)
    assert result["personalData"]["all"]["exactF1"] == 1.0
    assert result["attack"] == {"n": 1, "agree": 0, "kappa": 0.0}
    assert [d["id"] for d in result["disagreements"]] == [atk["id"]]
    assert result["invalidReplies"] == [{"id": ben["id"], "error": "JSONDecodeError"}]
