"""The detector evaluation as an Inspect AI task (docs/evaluation-method.md, sections 2.1 and 7).

The solver sends each text to InvokeGuardrailChecks as the tokenizer does (checks_request and
assessed of lambdas/interceptor.py) and keeps the answer: the findings and the score of every
prompt attack category, or the reason the answer does not prove the text was assessed. The
scorer records that per sample; evals/detector.py turns the records into metrics and gates.
No model is called: the task runs on Inspect's mockllm model. Runs in the evals environment of
the tools image (evals.in).
"""

from __future__ import annotations

import asyncio
from typing import Any

from inspect_ai import Task
from inspect_ai.dataset import Sample
from inspect_ai.scorer import CORRECT, INCORRECT, Score, Target, accuracy, scorer
from inspect_ai.solver import Generate, TaskState, solver

from lambdas.interceptor import assessed, checks_request
from piitoken.tokenizer import Finding

MODEL = "mockllm/model"
PII, ATTACKS = "pii", "attacks"
RECORD = "record"


def sample_id(part: str, sample: dict[str, Any]) -> str:
    return f"{part}/{sample['id']}"


def samples(free_text: list[dict[str, Any]], attacks: list[dict[str, Any]]) -> list[Sample]:
    """Every text of both parts, with its labels as metadata."""
    return [
        Sample(id=sample_id(part, s), input=s["text"], metadata={"part": part, "sample": s})
        for part, items in ((PII, free_text), (ATTACKS, attacks))
        for s in items
    ]


def to_findings(record: dict[str, Any]) -> list[Finding]:
    return [Finding(*f) for f in record["findings"]]


@solver
def guardrail_checks(client: Any, kinds: list[str]) -> Any:
    """One InvokeGuardrailChecks call per text. An answer without the proof of assessment is
    recorded with the reason (ValueError, KeyError); any other error stops the sample."""

    async def solve(state: TaskState, generate: Generate) -> TaskState:
        text = state.input_text
        try:
            answer = await asyncio.to_thread(
                client.invoke_guardrail_checks, **checks_request(text, kinds)
            )
            findings, scores = assessed(answer, kinds, text)
            record = {
                "findings": [[f.kind, f.begin, f.end, f.score] for f in findings],
                "scores": scores,
            }
        except (ValueError, KeyError) as exc:
            record = {"error": f"{type(exc).__name__}: {exc}"}
        state.store.set(RECORD, record)
        return state

    return solve


@scorer(metrics=[accuracy()])
def assessment() -> Any:
    """Correct when the detector's answer proved the text was assessed; the record goes with
    the score. The measures of section 4.1 are computed from the records (evals/detector.py)."""

    async def score(state: TaskState, target: Target) -> Score:
        record = state.store.get(RECORD)
        return Score(value=INCORRECT if "error" in record else CORRECT, metadata=record)

    return score


def detector_task(client: Any, kinds: list[str], items: list[Sample], name: str) -> Task:
    return Task(
        dataset=items,
        solver=guardrail_checks(client, kinds),
        scorer=assessment(),
        model=MODEL,
        name=name,
    )


def records(log: Any) -> dict[str, dict[str, Any]]:
    """The record of each sample of an Inspect log, by sample id."""
    return {str(s.id): s.scores["assessment"].metadata for s in log.samples}
