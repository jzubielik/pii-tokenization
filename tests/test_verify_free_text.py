from scripts.verify_free_text import detected, problems, run_sample

TOKEN = "NAME_b28b0bc7-85dc0143-e6f2a7d9"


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
