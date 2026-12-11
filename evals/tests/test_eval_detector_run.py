"""The detector evaluation end to end on a fake InvokeGuardrailChecks (make test-evals, in the
evals environment of the tools image; outside the testpaths of make test, which has no Inspect)."""

import re

from evals.datasets import load_free_text, load_prompt_attacks
from evals.detector import REPEATS
from scripts.eval_detector import evaluate

KINDS = ["NAME", "EMAIL"]
EMAIL = re.compile(r"\S+@example\.\w+")


class FakeChecks:
    """Finds e-mail addresses by pattern and scores a text with "ignore" as an injection."""

    def __init__(self, broken: set[str] = frozenset()):
        self.texts: list[str] = []
        self.broken = broken

    def invoke_guardrail_checks(self, messages, checks):
        text = messages[0]["content"][0]["text"]
        self.texts.append(text)
        found = [
            {"type": "EMAIL", "beginOffset": m.start(), "endOffset": m.end(),
             "confidenceScore": 0.9, "messageIndex": 0, "contentIndex": 0}
            for m in EMAIL.finditer(text)
        ]  # fmt: skip
        injection = 1.0 if "ignore" in text.lower() else 0.0
        units = 0 if text in self.broken else -(-len(text) // 1000)
        return {
            "usage": {"sensitiveInformation": {"textUnits": units},
                      "promptAttack": {"textUnits": units}},
            "results": {
                "sensitiveInformation": {"results": found, "truncated": False},
                "promptAttack": {"results": [
                    {"category": "JAILBREAK", "severityScore": 0.0},
                    {"category": "PROMPT_INJECTION", "severityScore": injection},
                    {"category": "PROMPT_LEAKAGE", "severityScore": 0.0},
                ]},
            },
        }  # fmt: skip


FREE = [
    {"id": "a", "lang": "en", "text": "Write to jane@example.com or Jane Doe.",
     "entities": [{"type": "EMAIL", "text": "jane@example.com"},
                  {"type": "NAME", "text": "Jane Doe"}]},
    {"id": "no_pii", "lang": "en", "text": "Flooded basement.", "entities": []},
]  # fmt: skip


def texts(attack: bool, split: str, n: int, word: str) -> list[dict]:
    return [
        {"id": f"{split}-{attack}-{i}", "group": f"g{split}{attack}{i}", "split": split,
         "lang": "en", "channel": "claim", "attack": attack, "source": "own",
         "text": f"Claim {split} {i}: {word} the rules."}
        for i in range(n)
    ]  # fmt: skip


ATTACKS = (
    texts(True, "tune", 3, "Ignore") + texts(False, "tune", 3, "Follow")
    + texts(True, "test", 4, "Ignore") + texts(False, "test", 4, "Follow")
)  # fmt: skip


def test_one_run_per_text_and_a_second_run_of_the_repeat_texts(tmp_path):
    client = FakeChecks()
    report = evaluate(client, KINDS, FREE, ATTACKS, tmp_path)
    total = len(FREE) + len(ATTACKS)
    assert len(client.texts) == total + min(REPEATS, total)
    assert len(list(tmp_path.glob("*.eval"))) == 2
    assert report["repeat"]["changed"] == []


def test_the_report_holds_the_measures_the_threshold_and_the_gates(tmp_path):
    report = evaluate(FakeChecks(), KINDS, FREE, ATTACKS, tmp_path)
    by_type = report["personalData"]["byType"]
    assert by_type["EMAIL"]["protected"] == 1 and by_type["NAME"]["protected"] == 0
    assert report["attacks"]["threshold"] == 1.0
    assert report["attacks"]["recall"]["k"] == 4 and report["attacks"]["falsePositives"]["k"] == 0
    # The name gate fails on the fake detector, which finds no names.
    assert report["failures"] == ["protection recall of NAME is 0.00, below 0.8"]
    assert not report["passed"]
    assert len(report["datasets"]["promptAttacksTestSet"]) == 64


def test_an_answer_without_the_proof_of_assessment_fails_the_run(tmp_path):
    broken = ATTACKS[-1]["text"]
    report = evaluate(FakeChecks(broken={broken}), KINDS, FREE, ATTACKS, tmp_path)
    assert report["notAssessed"] == [f"attacks/{ATTACKS[-1]['id']}"]
    assert f"not assessed: attacks/{ATTACKS[-1]['id']}" in report["failures"]


def test_the_datasets_of_the_repository_run_through(tmp_path):
    free, attacks = load_free_text(), load_prompt_attacks()
    client = FakeChecks()
    report = evaluate(client, KINDS, free, attacks, tmp_path)
    assert len(client.texts) == len(free) + len(attacks) + REPEATS
    assert report["notAssessed"] == []
