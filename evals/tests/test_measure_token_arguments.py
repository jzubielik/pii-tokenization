from __future__ import annotations

from typing import Any

import pytest

from agent.app import SYSTEM_PROMPT
from evals import agent_variants
from evals.agent import load
from scripts.measure_token_arguments import (
    CONTROL_PARAGRAPH,
    Recorder,
    control_prompt,
    measure,
    questions,
    shape,
    token_paragraph,
)

WHOLE = "NATIONAL_ID_0a1b2c3d-4e5f6a7b-8c9d0e1f"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (WHOLE, "token"),
        (f" {WHOLE}\n", "token in white space"),
        ("0a1b2c3d-4e5f6a7b-8c9d0e1f", "token without kind"),
        (" 0a1b2c3d-4e5f6a7b-8c9d0e1f", "token without kind"),
        (f"PESEL {WHOLE}", "other"),
        ("60110391908", "other"),
        (None, "other"),
    ],
)
def test_shape_names_what_stands_in_place_of_a_token(value: Any, expected: str) -> None:
    assert shape(value) == expected


def test_control_differs_from_the_prompt_in_the_paragraph_on_tokens_only() -> None:
    control = control_prompt(SYSTEM_PROMPT)
    assert token_paragraph(control) == CONTROL_PARAGRAPH
    assert "is part of the token" in token_paragraph(SYSTEM_PROMPT)
    assert "is part of the token" not in control
    ours, theirs = SYSTEM_PROMPT.split("\n\n"), control.split("\n\n")
    assert [a == b for a, b in zip(ours, theirs, strict=True)].count(False) == 1


def test_the_questions_are_those_that_hold_a_national_id() -> None:
    asked = questions(load())
    assert len(asked) == 24
    assert {q["id"].rsplit("-", 1)[0] for q in asked} == {"holder", "valid"}


def test_measure_records_the_argument_sent_before_the_restorer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(agent_variants._NamedGateway, "call", lambda *_: {"policies": []})
    original = agent_variants._NamedGateway.call
    prompts: list[str] = []
    sent = {"control": "0a1b2c3d-4e5f6a7b-8c9d0e1f", "current": WHOLE}

    def ask(question: str) -> dict[str, Any]:
        argument = sent[prompts[-1]]
        agent_variants._NamedGateway.call(None, "Claims___get_claim", {"claimId": "CLM-1"})
        agent_variants._NamedGateway.call(
            None, "Policies___find_by_national_id", {"nationalId": argument}
        )
        return {"status": 200, "answer": "POL-110" if argument == WHOLE else "none"}

    asked = [{"id": "holder-3", "lang": "pl", "question": "?", "facts": ["id:POL-110"],
              "claims": [], "policies": ["POL-110"]}]  # fmt: skip
    runs = measure(asked, ask, {}, prompts.append, {"control": "control", "current": "current"},
                   repeats=2)  # fmt: skip

    assert [(r["prompt"], r["repeat"], r["correct"]) for r in runs] == [
        ("control", 0, 0), ("control", 1, 0), ("current", 0, 1), ("current", 1, 1),
    ]  # fmt: skip
    assert runs[0]["firstArgument"] == {"token without kind": 1}
    assert runs[0]["wrong"] == ["holder-3"]
    assert runs[2]["firstArgument"] == {"token": 1}
    assert runs[2]["rows"] == [
        {"id": "holder-3", "lang": "pl", "correct": True, "arguments": [WHOLE]}
    ]
    assert agent_variants._NamedGateway.call is original


def test_recorder_restores_the_gateway_when_a_question_fails() -> None:
    original = agent_variants._NamedGateway.call
    with pytest.raises(RuntimeError), Recorder():
        raise RuntimeError
    assert agent_variants._NamedGateway.call is original
