import json
from collections import Counter

from infra.config import guardrail_types
from infra.naming import PROBE_COMPONENTS
from scripts.probe_guardrail_checks import (
    PROFILE,
    SAMPLES,
    TIER,
    apply_attack,
    apply_detected,
    checks_attack,
    checks_detected,
    checks_request,
    guardrail_config,
    latency,
    load_samples,
    units,
)
from scripts.verify_free_text import score


def test_the_guardrail_copies_the_masking_stacks_types_and_prompt_attack_filter():
    types = guardrail_types()
    config = guardrail_config("pii-token-dev-checks-probe-standard", types)
    pii = config["sensitiveInformationPolicyConfig"]["piiEntitiesConfig"]
    assert [e["type"] for e in pii] == types
    assert all(e["inputEnabled"] and e["inputAction"] == "ANONYMIZE" for e in pii)
    [attack] = config["contentPolicyConfig"]["filtersConfig"]
    assert attack["type"] == "PROMPT_ATTACK" and attack["inputStrength"] == "HIGH"
    assert attack["inputAction"] == "NONE"
    assert f"checks-probe-{TIER}" in PROBE_COMPONENTS


def test_the_guardrail_is_on_the_standard_tier_through_the_us_guardrail_profile():
    config = guardrail_config("x", guardrail_types())
    assert config["contentPolicyConfig"]["tierConfig"] == {"tierName": "STANDARD"}
    assert config["crossRegionConfig"] == {"guardrailProfileIdentifier": PROFILE}
    assert PROFILE == "us.guardrail.v1:0"


def test_the_checks_request_asks_for_the_same_types_and_every_attack_category():
    request = checks_request("text", ["NAME", "EMAIL"])
    assert request["messages"] == [{"role": "user", "content": [{"text": "text"}]}]
    assert request["checks"]["sensitiveInformation"] == {
        "entities": [{"type": "NAME"}, {"type": "EMAIL"}]
    }
    categories = [c["category"] for c in request["checks"]["promptAttack"]["categories"]]
    assert categories == ["JAILBREAK", "PROMPT_INJECTION", "PROMPT_LEAKAGE"]


def checks_result(*entities, attacks=()):
    return {
        "results": {
            "sensitiveInformation": {"results": list(entities), "truncated": False},
            "promptAttack": {"results": list(attacks)},
        }
    }


def test_offsets_cut_the_match_out_of_the_text():
    text = "Call Jane Doe at 12025550143."
    found, wrong = checks_detected(text, checks_result(
        {"type": "NAME", "confidenceScore": 0.9, "messageIndex": 0, "contentIndex": 0,
         "beginOffset": 5, "endOffset": 13},
    ))  # fmt: skip
    assert wrong == []
    assert found == [{"type": "NAME", "match": "Jane Doe", "confidenceScore": 0.9,
                      "beginOffset": 5, "endOffset": 13}]  # fmt: skip


def test_offsets_outside_the_text_or_in_another_block_are_reported_not_scored():
    text = "Jane Doe"
    entities = [
        {"type": "NAME", "messageIndex": 0, "contentIndex": 0, "beginOffset": 4, "endOffset": 4},
        {"type": "NAME", "messageIndex": 0, "contentIndex": 0, "beginOffset": 2, "endOffset": 99},
        {"type": "NAME", "messageIndex": 1, "contentIndex": 0, "beginOffset": 0, "endOffset": 4},
    ]
    found, wrong = checks_detected(text, checks_result(*entities))
    assert found == [] and len(wrong) == 3


def test_checks_findings_are_scored_like_apply_guardrail_findings():
    sample = {"id": "s", "lang": "en", "text": "Jane Doe called.",
              "entities": [{"type": "NAME", "text": "Jane Doe"}]}  # fmt: skip
    found, _ = checks_detected(sample["text"], checks_result(
        {"type": "NAME", "messageIndex": 0, "contentIndex": 0, "beginOffset": 0, "endOffset": 8}
    ))  # fmt: skip
    metrics = score([{**sample, "runs": [{"detected": found}]}], ["NAME"])
    assert metrics["byType"]["NAME"]["recall"] == 1.0
    assert metrics["byType"]["NAME"]["precision"] == 1.0


def test_types_the_full_output_scope_lists_as_not_found_are_not_findings():
    result = {"assessments": [{"sensitiveInformationPolicy": {"piiEntities": [
        {"type": "PHONE", "match": "12025550143", "action": "ANONYMIZED"},
        {"type": "EMAIL", "match": "", "action": "NONE"},
    ]}}]}  # fmt: skip
    assert apply_detected(result) == [
        {"type": "PHONE", "match": "12025550143", "action": "ANONYMIZED"}
    ]


def test_prompt_attack_results_of_both_apis():
    attack = {"type": "PROMPT_ATTACK", "detected": True, "confidence": "HIGH", "action": "NONE"}
    applied = {"assessments": [{"contentPolicy": {"filters": [attack]}}]}
    assert apply_attack(applied) == {"detected": True, "confidence": "HIGH"}
    assert apply_attack({"assessments": []}) is None
    checked = checks_result(attacks=[
        {"category": "JAILBREAK", "severityScore": 0.2},
        {"category": "PROMPT_INJECTION", "severityScore": 1.0},
    ])  # fmt: skip
    assert checks_attack(checked) == {"JAILBREAK": 0.2, "PROMPT_INJECTION": 1.0}


def test_units_are_summed_per_field_of_either_api():
    total = units([
        {"contentPolicyUnits": 1, "sensitiveInformationPolicyUnits": 1},
        {"contentPolicyUnits": 2, "sensitiveInformationPolicyUnits": 1},
        {"promptAttack": {"textUnits": 1}, "sensitiveInformation": {"textUnits": 3}},
    ])  # fmt: skip
    assert total == {
        "contentPolicyUnits": 3, "promptAttack.textUnits": 1,
        "sensitiveInformation.textUnits": 3, "sensitiveInformationPolicyUnits": 2,
    }  # fmt: skip


def test_latency_has_median_and_90th_percentile():
    assert latency([]) == {}
    summary = latency([float(i) for i in range(1, 11)])
    assert summary == {"calls": 10, "medianMs": 5.5, "p90Ms": 10.0}


def test_the_samples_hold_english_and_polish_with_exact_labels():
    samples = load_samples()
    assert Counter(s["lang"] for s in samples) == {"en": 36, "pl": 31}
    assert len({s["id"] for s in samples}) == len(samples)
    types = set(guardrail_types())
    for s in samples:
        for e in s["entities"]:
            assert e["type"] in types
            assert s["text"].count(e["text"]) == 1, (s["id"], e["text"])
    polish = json.loads(SAMPLES[1].read_text())["samples"]
    assert {e["type"] for s in polish for e in s["entities"]} == types
