from scripts.probe_recall import score

TYPES = ["NAME", "PHONE"]


def run(*found: tuple[str, str]) -> dict:
    """One run in the shape the probe records."""
    return {"detected": [{"type": t, "match": m} for t, m in found]}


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


def test_unlisted_types_are_not_scored():
    m = score([sample(TEXT, LABELS, [run(("EMAIL", "Jane Doe"))])], TYPES)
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
