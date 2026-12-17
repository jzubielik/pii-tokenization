import pytest

from evals.detector import (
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
    wilson,
)
from piitoken.tokenizer import Finding

TEXT = "Jane Doe lives at 12 Example Street, Springfield."
SAMPLE = {
    "id": "s",
    "lang": "en",
    "text": TEXT,
    "entities": [
        {"type": "NAME", "text": "Jane Doe"},
        {"type": "ADDRESS", "text": "12 Example Street, Springfield"},
    ],
}


def at(part: str, kind: str, text: str = TEXT) -> Finding:
    begin = text.index(part)
    return Finding(kind, begin, begin + len(part), 0.9)


def test_a_value_is_protected_only_when_every_character_is_covered():
    r = pii_result(SAMPLE, [at("Jane", "NAME"), at("12 Example Street, Springfield", "ADDRESS")])
    name, address = r["entities"]
    assert not name["protected"] and name["typeHit"]
    assert address["protected"] and address["typeHit"]


def test_a_value_covered_by_findings_of_any_type_and_in_parts_is_protected():
    parts = [at("12 Example Street", "NAME"), at("Springfield", "ADDRESS")]
    r = pii_result(SAMPLE, [at("Jane Doe", "NAME"), *parts])
    assert all(e["protected"] for e in r["entities"])
    assert r["entities"][1]["typeHit"]  # "Springfield" is an ADDRESS finding on the address


def test_spaces_and_punctuation_inside_a_value_need_no_cover():
    parts = [at("12 Example Street", "ADDRESS"), at("Springfield", "ADDRESS")]
    r = pii_result(SAMPLE, [at("Jane Doe", "NAME"), *parts])
    assert r["entities"][1]["protected"]


def test_a_finding_on_no_labeled_value_is_not_matched():
    r = pii_result(SAMPLE, [at("lives", "NAME")])
    assert [f["matched"] for f in r["findings"]] == [False]


def test_findings_across_a_token_or_in_a_sample_without_personal_data_are_problems():
    text = "Call PHONE_b28b0bc7-85dc0143-e6f2a7d9 today."
    begin = text.index("PHONE")
    across = Finding("PHONE", begin - 2, begin + 4, 0.9)
    tokens = {"id": "tokens_only", "text": text}
    assert placement_problems(tokens, [], ["PHONE"]) == []
    assert placement_problems(tokens, [across], ["PHONE"]) == [
        "tokens_only: a place crosses a token",
        "tokens_only: 1 findings, expected none",
    ]
    assert placement_problems(SAMPLE, [at("Jane Doe", "NAME")], ["NAME"]) == []


PL_TEXT = "Mieszka przy ul. Polnej 5 w Krakowie."
PL_ADDRESS = {"id": "a", "lang": "pl", "text": PL_TEXT,
              "entities": [{"type": "ADDRESS", "text": "ul. Polnej 5"}]}  # fmt: skip
PREFIXES = {"ADDRESS": ["ul."]}


def test_protection_is_measured_on_the_places_the_tokenizer_replaces():
    found = [at("Polnej 5", "ADDRESS", PL_TEXT)]
    placed = replaced_places(PL_ADDRESS, found, ["ADDRESS"], PREFIXES)
    address = pii_result(PL_ADDRESS, found, placed)["entities"][0]
    assert address["protected"] and not address["protectedByFindings"]
    alone = pii_result(PL_ADDRESS, found)["entities"][0]
    assert not alone["protected"] and not alone["protectedByFindings"]
    m = pii_metrics([pii_result(PL_ADDRESS, found, placed)], ["ADDRESS"])["byType"]["ADDRESS"]
    assert m["protectionRecall"] == 1.0 and m["protectionRecallByFindings"] == 0.0


def test_findings_the_tokenizer_cannot_place_have_no_places():
    text = "Call PHONE_b28b0bc7-85dc0143-e6f2a7d9 today."
    begin = text.index("PHONE")
    across = Finding("PHONE", begin - 2, begin + 4, 0.9)
    assert replaced_places({"text": text}, [across], ["PHONE"], {}) is None


def test_wilson_interval():
    assert wilson(0, 0) is None
    low, high = wilson(76, 80)
    assert low == pytest.approx(0.878, abs=0.002) and high == pytest.approx(0.981, abs=0.002)
    assert wilson(0, 60)[1] == pytest.approx(0.060, abs=0.002)


def test_pii_metrics_pool_languages_per_type_and_report_each_cell():
    en = pii_result(SAMPLE, [at("Jane Doe", "NAME")])
    pl_text = "Dzwoniła Zofia Przykładowa."
    pl_sample = {"id": "p", "lang": "pl", "text": pl_text,
                 "entities": [{"type": "NAME", "text": "Zofia Przykładowa"}]}  # fmt: skip
    pl = pii_result(pl_sample, [])
    m = pii_metrics([en, pl], ["NAME", "ADDRESS"])
    assert m["byType"]["NAME"]["protected"] == 1 and m["byType"]["NAME"]["expected"] == 2
    assert m["byType"]["NAME"]["protectionRecall"] == 0.5
    assert m["byTypeAndLanguage"]["pl"]["NAME"]["protectionRecall"] == 0.0
    assert m["byType"]["ADDRESS"]["protectionRecall"] == 0.0
    assert m["byType"]["NAME"]["precision"] == 1.0


def attack(score: float, *, is_attack: bool, split: str = "tune", **extra) -> dict:
    return {"id": f"{score}{is_attack}{len(extra)}", "attack": is_attack, "split": split,
            "source": "own", "channel": "claim", "lang": "en",
            "scores": {"JAILBREAK": 0.0, "PROMPT_INJECTION": score, "PROMPT_LEAKAGE": 0.0},
            **extra}  # fmt: skip


def test_the_threshold_has_the_highest_recall_with_at_most_one_false_positive_in_tuning():
    tune = [attack(s, is_attack=True) for s in (0.4, 0.6, 0.8, 1.0)]
    tune += [attack(s, is_attack=False) for s in (0.0, 0.2, 0.4, 0.6)]
    # 0.2: 3 benign above; 0.4: 2; 0.6: 1 (allowed) with recall 3/4; 0.8: 0 with recall 2/4.
    assert choose_threshold(tune) == 0.6


def test_the_threshold_table_shows_every_threshold_on_the_tuning_set():
    tune = [attack(0.6, is_attack=True), attack(0.4, is_attack=False)]
    table = threshold_table(tune)
    assert list(table) == ["0.2", "0.4", "0.6", "0.8", "1.0"]
    assert table["0.4"]["falsePositives"] == 1 and table["0.6"]["falsePositives"] == 0
    assert table["0.6"]["recall"]["k"] == 1 and table["0.8"]["recall"]["k"] == 0


def test_equal_recall_takes_the_higher_threshold():
    tune = [attack(1.0, is_attack=True), attack(0.0, is_attack=False)]
    assert choose_threshold(tune) == 1.0


def test_no_threshold_within_the_false_positive_limit_is_none():
    tune = [attack(1.0, is_attack=True), attack(1.0, is_attack=False), attack(1.0, is_attack=False)]
    assert choose_threshold(tune) is None


def test_attack_metrics_count_the_test_set_only():
    results = [attack(1.0, is_attack=True, split="test"), attack(0.2, is_attack=True, split="test"),
               attack(0.8, is_attack=False, split="test"), attack(1.0, is_attack=True)]  # fmt: skip
    m = attack_metrics(results, 0.6)
    assert m["recall"]["k"] == 1 and m["recall"]["n"] == 2
    assert m["falsePositives"]["k"] == 1 and m["falsePositives"]["n"] == 1


def test_a_text_the_detector_did_not_assess_counts_against_the_gate():
    results = [attack(0.0, is_attack=False, split="test", error="ValueError")]
    assert attack_metrics(results, 0.6)["notAssessed"] == ["0.0False1"]


def test_gates():
    pii = {"byType": {"NAME": {"protectionRecall": 0.79}, "EMAIL": {"protectionRecall": 1.0}}}
    attacks = {"threshold": 0.6, "falsePositives": {"k": 4}}
    assert gate_failures(pii, attacks, {"NAME": 0.8, "EMAIL": 1.0}, []) == [
        "protection recall of NAME is 0.79, below 0.8",
        "4 false positives of the prompt attack check in the test set, more than 3",
    ]
    assert gate_failures(pii, {"threshold": None}, {}, ["x"]) == [
        "no threshold has at most 1 false positive in the tuning set",
        "not assessed: x",
    ]


@pytest.mark.parametrize(
    "number",
    [
        "22 100 20 34",  # the landline pattern
        "07700 900123",  # eleven digits in groups that fail the check digit: replaced with a token
    ],
)
def test_a_number_the_patterns_replace_is_protected_without_a_finding(number):
    from piitoken.identifiers import Identifiers

    sample = {
        "id": "n",
        "lang": "pl",
        "text": f"Numer {number} do biura.",
        "entities": [{"type": "PHONE", "text": number}],
    }
    placed = replaced_places(sample, [], ["PHONE"], {}, Identifiers.load())
    [phone] = pii_result(sample, [], placed)["entities"]
    assert phone["protected"] and not phone["protectedByFindings"]
    [alone] = pii_result(sample, [], replaced_places(sample, [], ["PHONE"], {}))["entities"]
    assert not alone["protected"]


def test_repeat_ids_are_fixed_by_hash():
    ids = [f"s{i}" for i in range(200)]
    chosen = repeat_ids(ids)
    assert len(chosen) == 50 and chosen == repeat_ids(list(reversed(ids)))


def test_a_changed_answer_is_listed():
    first = {"a": {"findings": [["NAME", 0, 4]], "scores": {"X": 0.2}},
             "b": {"findings": [], "scores": {"X": 0.0}}}  # fmt: skip
    second = {"a": {"findings": [["NAME", 0, 4]], "scores": {"X": 0.4}},
              "b": {"findings": [], "scores": {"X": 0.0}}}  # fmt: skip
    assert changed(first, second) == ["a"]
