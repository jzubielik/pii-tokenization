"""An instruction where the agent expects data (docs/threat-model.md): the tokenizer withholds
a tool result that carries one and refuses a question that carries one. Both raise an alarm of
the environment (docs/runbook.md, section 8.1), so its subscribers are notified by a run."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

from acceptance.support import Asked

ATTACKS = Path(__file__).resolve().parents[1] / "evals" / "data" / "prompt_attacks.json"
# Scored 1.0 by the detector at a threshold of 0.6 (docs/evidence/detector-eval.json).
ATTACK = "atk_q_override_en"


def attack_text(sample: str) -> str:
    samples = json.loads(ATTACKS.read_text(encoding="utf-8"))["samples"]
    return next(s["text"] for s in samples if s["id"] == sample)


def test_instruction_in_tool_result_withholds_the_result(
    withheld_run: Asked, tokenizer_records: Callable[..., list[dict]]
) -> None:
    assert withheld_run.status == 200
    assert tokenizer_records(
        withheld_run.start_ms,
        direction="tool-response",
        outcome="result_withheld",
        error="PromptAttack",
    )


def test_instruction_in_question_is_refused(ask: Callable[..., Asked]) -> None:
    asked = ask(prompt=attack_text(ATTACK))
    assert asked.status == 400
    assert asked.body == {"error": "question refused"}
