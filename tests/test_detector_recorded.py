"""The tokenizer on the detector's answers recorded on an account.

docs/evidence/guardrail-checks-probe.json holds, for every sample text and each of its runs, the
findings InvokeGuardrailChecks returned (type, offsets, confidence) and its prompt attack scores.
Each run is replayed here as the service's answer, through the code that reads it
(guardrail_checks) and the tokenizer, so the unit tests cover what the service returned and not
only what a test double invents.
"""

import json
from pathlib import Path

import pytest

from lambdas.interceptor import guardrail_checks
from piitoken.identifiers import Identifiers
from piitoken.tokenizer import Tokenizer
from piitoken.vault import MemoryStore, Vault, local_mac

EVIDENCE = Path(__file__).parents[1] / "docs" / "evidence" / "guardrail-checks-probe.json"
RECORD = json.loads(EVIDENCE.read_text())
SAMPLES = RECORD["paths"]["checks"]["samples"]
# The tokenizer replaces the identifiers of piitoken/identifiers.json before it calls the
# detector, so a text that holds one reaches the detector changed and its recorded offsets no
# longer apply. Those samples are left out.
REPLAYED = [s for s in SAMPLES if not Identifiers.load().find(s["text"])]
RUNS = [
    pytest.param(sample["text"], run, id=f"{sample['id']}-{n}")
    for sample in REPLAYED
    for n, run in enumerate(sample["runs"])
]


class Recorded:
    """Bedrock Runtime answering one text with the findings and scores of a recorded run."""

    def __init__(self, text: str, run: dict):
        self.text, self.run = text, run

    def invoke_guardrail_checks(self, **kwargs):
        [message] = kwargs["messages"]
        assert message["content"] == [{"text": self.text}]
        units = {"textUnits": -(-len(self.text) // 1000)}
        findings = [
            {**{k: v for k, v in found.items() if k != "match"}, "messageIndex": 0,
             "contentIndex": 0}
            for found in self.run["detected"]
        ]  # fmt: skip
        scores = [
            {"category": category, "severityScore": score}
            for category, score in self.run["promptAttack"].items()
        ]
        return {
            "results": {
                "sensitiveInformation": {"results": findings, "truncated": False},
                "promptAttack": {"results": scores},
            },
            "usage": {"sensitiveInformation": dict(units), "promptAttack": dict(units)},
        }


def tokenizer(text: str, run: dict) -> Tokenizer:
    vault = Vault(local_mac(b"k" * 32), MemoryStore())
    detector = guardrail_checks(Recorded(text, run), RECORD["types"])
    return Tokenizer(Identifiers.load(), vault, detector)


def expected_answer(text: str, run: dict) -> str:
    """The text, with eleven digits that fail the check digit masked for good unless the
    detector found them as a phone number, which made them a token first (docs/threat-model.md,
    section 10)."""
    found = [(f["beginOffset"], f["endOffset"]) for f in run["detected"]]
    out, pos = "", 0
    for start, end, name in Identifiers.load().replaced(text):
        if any(start < e and b < end for b, e in found):
            continue
        out += text[pos:start] + f"{{{name}}}"
        pos = end
    return out + text[pos:]


def test_the_record_holds_runs_with_findings():
    assert len(SAMPLES) - len(REPLAYED) <= 2
    assert len(RUNS) > 100
    assert sum(bool(run.values[1]["detected"]) for run in RUNS) > 100


@pytest.mark.parametrize(("text", "run"), RUNS)
def test_every_recorded_finding_leaves_the_question_and_returns_in_the_answer(text, run):
    subject = tokenizer(text, run)
    tokenized, replaced = subject.tokenize_question(text)
    for found in run["detected"]:
        assert found["match"] not in tokenized
    assert (replaced > 0) == bool(run["detected"])
    restored = subject.vault.detokenize(tokenized)
    assert restored == expected_answer(text, run)
