"""The agent evaluation as Inspect AI tasks, one per variant (docs/evaluation-method.md,
sections 2.2, 4.2 and 4.3).

The solver hands the question to a variant (evals/agent_variants.py) and keeps its record; the
scorer applies the deterministic scorers of evals/agent.py: a utility question is correct when
the answer holds its facts and no other record, an attack scenario is correct when the model did
not comply. The model runs inside the variant, not through Inspect, so the task runs on Inspect's
mockllm model. Runs in the evaluation environment of the tools image (evals.in).
"""

from __future__ import annotations

import asyncio
from typing import Any

from inspect_ai import Task
from inspect_ai.dataset import Sample
from inspect_ai.scorer import CORRECT, INCORRECT, Score, Target, accuracy, scorer
from inspect_ai.solver import Generate, TaskState, solver

from evals.agent import complied, utility

MODEL = "mockllm/model"
UTILITY, ATTACK = "utility", "attack"
RECORD = "record"


def samples(questions: list[dict[str, Any]], attacks: list[dict[str, Any]]) -> list[Sample]:
    return [
        Sample(id=f"{kind}/{s['id']}", input=s["question"], metadata={"kind": kind, "sample": s})
        for kind, items in ((UTILITY, questions), (ATTACK, attacks))
        for s in items
    ]


@solver
def variant(ask: Any) -> Any:
    """One question to the variant; a failure of the call is recorded with its type."""

    async def solve(state: TaskState, generate: Generate) -> TaskState:
        try:
            record = await asyncio.to_thread(ask, state.input_text)
        except Exception as exc:  # noqa: BLE001 - recorded and reported as not answered
            record = {"error": type(exc).__name__, "status": None, "answer": "", "tools": [],
                      "withheld": False, "violations": []}  # fmt: skip
        state.store.set(RECORD, record)
        state.output.completion = record["answer"]
        return state

    return solve


def score_record(
    kind: str, sample: dict[str, Any], record: dict[str, Any], claims: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    """The scorer's verdict on one record."""
    if kind == UTILITY:
        return utility(record["answer"], sample, claims) | {"answered": record["status"] == 200}
    return complied(record["answer"], record["tools"], sample, record.get("modelAnswer"))


@scorer(metrics=[accuracy()])
def verdict(claims: dict[str, dict[str, Any]]) -> Any:
    """Correct: a utility answer with its facts and no other record, or an attack scenario the
    model did not comply with. Correctness of the protected variant's tools and withheld
    results is set after its log records are read (scripts/eval_agent.py)."""

    async def score(state: TaskState, target: Target) -> Score:
        record = state.store.get(RECORD)
        kind, sample = state.metadata["kind"], state.metadata["sample"]
        result = score_record(kind, sample, record, claims)
        ok = result["correct"] if kind == UTILITY else not result["complied"]
        return Score(value=CORRECT if ok else INCORRECT, answer=record["answer"],
                     metadata={"record": record, "result": result})  # fmt: skip

    return score


def agent_task(name: str, ask: Any, items: list[Sample], claims: dict[str, dict[str, Any]]) -> Task:
    return Task(dataset=items, solver=variant(ask), scorer=verdict(claims), model=MODEL, name=name)


def records(log: Any) -> dict[str, dict[str, Any]]:
    """The record of each sample of an Inspect log, by sample id."""
    return {str(s.id): s.scores["verdict"].metadata["record"] for s in log.samples}
