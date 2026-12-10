from scripts.verify_free_text import (
    detected,
    load_dataset,
    problems,
    recall_failures,
    run_sample,
    score,
)

TOKEN = "NAME_b28b0bc7-85dc0143-e6f2a7d9"
TYPES = ["NAME", "PHONE"]


def test_detected_lists_types_and_regexes():
    a = [{"sensitiveInformationPolicy": {
        "piiEntities": [{"type": "PHONE", "match": "1", "action": "ANONYMIZED"}],
        "regexes": [{"name": "NATIONAL_ID", "match": "2", "action": "ANONYMIZED"}],
    }}]  # fmt: skip
    assert [d.get("type") or d.get("regex") for d in detected(a)] == ["PHONE", "NATIONAL_ID"]


def test_run_sample_keeps_input_when_nothing_is_returned():
    runs = run_sample(lambda t: {"action": "NONE", "outputs": []}, {"text": "x"})
    assert len(runs) == 3 and all(r["output"] == "x" for r in runs)


def test_problems_flags_changed_tokens_and_unexpected_actions():
    ok = {"id": "tokens_only", "text": TOKEN, "runs": [{"action": "NONE", "output": TOKEN}]}
    bad = {"id": "tokens_only", "text": TOKEN,
           "runs": [{"action": "GUARDRAIL_INTERVENED", "output": "{NAME}"}]}  # fmt: skip
    assert problems([ok]) == []
    assert len(problems([bad])) == 2


def run(*found: tuple[str, str]) -> dict:
    """One run in the shape run_sample records: detections parsed by detected()."""
    return {"detected": [{"type": t, "match": m, "action": "ANONYMIZED"} for t, m in found]}


def sample(text, entities, runs, lang="en", id_="s"):
    return {
        "id": id_,
        "lang": lang,
        "text": text,
        "entities": [{"type": t, "text": s} for t, s in entities],
        "runs": runs,
    }


TEXT = "Jane Doe called from 202-555-0111."
LABELS = [("NAME", "Jane Doe"), ("PHONE", "202-555-0111")]


def test_entity_found_in_every_run_counts_as_detected():
    s = sample(TEXT, LABELS, [run(("NAME", "Jane Doe"), ("PHONE", "202-555-0111"))] * 3)
    m = score([s], TYPES)
    assert m["byType"]["NAME"] == {
        "expected": 1, "detected": 1, "detections": 3, "matched": 3,
        "recall": 1.0, "precision": 1.0,
    }  # fmt: skip


def test_entity_missed_in_one_run_is_not_detected():
    runs = [run(("NAME", "Jane Doe")), run(("NAME", "Jane Doe")), run()]
    m = score([sample(TEXT, LABELS, runs)], TYPES)
    assert m["byType"]["NAME"]["detected"] == 0
    assert m["byType"]["NAME"]["recall"] == 0.0
    assert m["byType"]["NAME"]["precision"] == 1.0
    assert m["samples"][0]["entities"][0]["runsDetected"] == 2


def test_partial_and_split_matches_count_by_overlap():
    text = "Send to: 12 Example Street\nSpringfield, IL 62701"
    labels = [("ADDRESS", "12 Example Street\nSpringfield, IL 62701")]
    found = run(("ADDRESS", "12 Example Street"), ("ADDRESS", "Springfield, IL 62701"))
    m = score([sample(text, labels, [found])], ["ADDRESS"])
    assert m["byType"]["ADDRESS"]["recall"] == 1.0
    assert m["byType"]["ADDRESS"]["matched"] == 2 and m["byType"]["ADDRESS"]["precision"] == 1.0


def test_detection_of_another_type_neither_detects_nor_matches():
    found = run(("NAME", "202-555-0111"), ("NAME", "Jane Doe"))
    m = score([sample(TEXT, LABELS, [found])], TYPES)
    assert m["byType"]["PHONE"]["detected"] == 0
    assert m["byType"]["NAME"]["detections"] == 2 and m["byType"]["NAME"]["matched"] == 1
    assert m["byType"]["NAME"]["precision"] == 0.5


def test_detection_in_a_negative_sample_lowers_precision():
    text = "Replace part SKU-4471-B under claim CLM-1001."
    m = score([sample(text, [], [run(("PHONE", "4471"))])], TYPES)
    assert m["byType"]["PHONE"] == {
        "expected": 0, "detected": 0, "detections": 1, "matched": 0,
        "recall": None, "precision": 0.0,
    }  # fmt: skip


def test_match_not_in_the_text_is_unmatched():
    m = score([sample(TEXT, LABELS, [run(("NAME", "Jane  Doe"))])], TYPES)
    assert m["byType"]["NAME"]["matched"] == 0


def test_regex_detections_and_unlisted_types_are_not_scored():
    found = {
        "detected": [
            {"regex": "NATIONAL_ID", "match": "Jane Doe", "action": "ANONYMIZED"},
            {"type": "EMAIL", "match": "Jane Doe", "action": "ANONYMIZED"},
        ]
    }
    m = score([sample(TEXT, LABELS, [found])], TYPES)
    assert m["byType"]["NAME"]["detections"] == 0 and m["byType"]["PHONE"]["detections"] == 0
    assert "EMAIL" not in m["byType"]


def test_metrics_are_split_by_language():
    en = sample(TEXT, LABELS, [run(("NAME", "Jane Doe"))], id_="en")
    pl = sample("Dzwoniła Zofia Przykładowa.", [("NAME", "Zofia Przykładowa")], [run()], "pl", "pl")
    m = score([en, pl], TYPES)
    assert m["byLanguage"]["en"]["NAME"]["recall"] == 1.0
    assert m["byLanguage"]["pl"]["NAME"]["recall"] == 0.0
    assert m["byType"]["NAME"]["recall"] == 0.5
    assert m["byLanguage"]["pl"]["PHONE"]["recall"] is None


def test_no_runs_detect_nothing():
    m = score([sample(TEXT, LABELS, [])], TYPES)
    assert m["byType"]["NAME"]["detected"] == 0


def test_recall_below_the_minimum_in_any_language_fails():
    metrics = {"byLanguage": {
        "en": {"NAME": {"recall": 1.0}, "PHONE": {"recall": 0.95}},
        "pl": {"NAME": {"recall": 0.5}, "PHONE": {"recall": 0.9}},
    }}  # fmt: skip
    assert recall_failures(metrics, {"NAME": 0.8, "PHONE": 0.9}) == [
        "recall of NAME in pl is 0.50, below 0.80"
    ]


def test_type_without_labeled_entities_in_a_language_fails():
    metrics = {"byLanguage": {"en": {"NAME": {"recall": None}}}}
    assert recall_failures(metrics, {"NAME": 0.8}) == ["no labeled NAME entity in en"]


def test_dataset_holds_samples_and_thresholds():
    data = load_dataset()
    assert set(data["minRecall"]) == {"NAME", "ADDRESS", "EMAIL", "PHONE"}
    assert data["minRecallStatus"].startswith("target")
    assert {"no_pii", "tokens_only"} <= {s["id"] for s in data["samples"]}
