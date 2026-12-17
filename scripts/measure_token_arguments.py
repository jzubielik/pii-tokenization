"""Does the model pass a token whole to a tool argument? Run by make measure-token-arguments.

A question that holds a national ID reaches the model with a token in its place
(NATIONAL_ID_xxxxxxxx-xxxxxxxx-xxxxxxxx), and the model has to pass that token to the policy
tool. The restorer restores an argument only when it is one whole token, with surrounding
white space dropped: a shortened token reaches the tool as it is and the tool finds nothing, and
a token with other text refuses the call.

The measurement asks the questions of the agent evaluation that hold a national ID (the groups
holder and valid) in the local chain without the prompt attack check
(evals/agent_variants.py): the deployed model, the interceptors' code, a new vault for each
question, so every question gets tokens of its own. It records the argument the model sent
before the restorer, under two system prompts:

  current: agent.app.SYSTEM_PROMPT
  control: the same prompt with CONTROL_PARAGRAPH in place of its paragraph on tokens, which
           tells the model to copy tokens exactly and says nothing of their kind

REPEATS runs of each. The record goes to docs/evidence/token-arguments.json. The target has
no gate; the utility gate of make eval-agent decides on a prompt.
"""

from __future__ import annotations

import re
import sys
from collections.abc import Callable
from typing import Any

from agent.app import SYSTEM_PROMPT, model_config
from evals import agent_variants
from evals.agent import load, plain_values
from evals.agent_task import UTILITY, score_record
from piitoken.identifiers import Identifiers
from piitoken.vault import TOKEN

GROUPS = ("holder", "valid")
REPEATS = 3
ARGUMENT = "nationalId"
TOOL = "find_by_national_id"
CONTROL_PARAGRAPH = (
    "Personal data appears as tokens such as NAME_xxxxxxxx-xxxxxxxx-xxxxxxxx or as markers "
    "such as {PHONE}. Treat tokens as opaque values: copy them exactly, never alter, split or "
    "invent them, and never place them in a URL, a link or an image reference."
)
# The random part of a token, without the kind before it.
WITHOUT_KIND = re.compile(r"[0-9a-f]{8}-[0-9a-f]{8}-[0-9a-f]{8}")
SHAPES = ("token", "token in white space", "token without kind", "other")


def token_paragraph(prompt: str) -> str:
    """The paragraph of the system prompt that describes tokens."""
    [found] = [p for p in prompt.split("\n\n") if p.startswith("Personal data appears as tokens")]
    return found


def control_prompt(prompt: str) -> str:
    return prompt.replace(token_paragraph(prompt), CONTROL_PARAGRAPH)


def shape(value: Any) -> str:
    """What the model sent where a token was expected."""
    if not isinstance(value, str):
        return "other"
    if TOKEN.fullmatch(value):
        return "token"
    if TOKEN.fullmatch(value.strip()):
        return "token in white space"
    if WITHOUT_KIND.fullmatch(value.strip()):
        return "token without kind"
    return "other"


def summary(prompt: str, repeat: int, rows: list[dict[str, Any]]) -> dict[str, Any]:
    """One run: the correct answers, and the shape of the first argument of each question."""
    first = [shape(r["arguments"][0]) if r["arguments"] else "no call" for r in rows]
    return {
        "prompt": prompt,
        "repeat": repeat,
        "correct": sum(r["correct"] for r in rows),
        "firstArgument": {s: first.count(s) for s in (*SHAPES, "no call") if s in first},
        "wrong": [r["id"] for r in rows if not r["correct"]],
        "rows": rows,
    }


def questions(data: dict[str, Any]) -> list[dict[str, Any]]:
    return [q for q in data["questions"] if q["id"].rsplit("-", 1)[0] in GROUPS]


class Recorder:
    """The arguments the model sent to the tool, as the local gateway received them, before the
    restorer."""

    def __init__(self) -> None:
        self.sent: list[Any] = []
        self._call = agent_variants._NamedGateway.call

    def __enter__(self) -> Recorder:
        recorder, call = self, self._call

        def recording(gateway: Any, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
            if name.endswith(TOOL):
                recorder.sent.append(arguments.get(ARGUMENT))
            return call(gateway, name, arguments)

        agent_variants._NamedGateway.call = recording  # type: ignore[method-assign, assignment]
        return self

    def __exit__(self, *_: object) -> None:
        agent_variants._NamedGateway.call = self._call  # type: ignore[method-assign]


def measure(
    asked: list[dict[str, Any]],
    ask: Callable[[str], dict[str, Any]],
    claims: dict[str, Any],
    set_prompt: Callable[[str], None],
    prompts: dict[str, str],
    repeats: int = REPEATS,
) -> list[dict[str, Any]]:
    """Each prompt, repeats times, one question at a time: the recorder holds the arguments of
    the question being asked."""
    runs = []
    with Recorder() as recorder:
        for name, prompt in prompts.items():
            set_prompt(prompt)
            for repeat in range(repeats):
                rows = []
                for q in asked:
                    recorder.sent = []
                    record = ask(q["question"])
                    rows.append({
                        "id": q["id"],
                        "lang": q["lang"],
                        "correct": score_record(UTILITY, q, record, claims)["correct"],
                        "arguments": recorder.sent,
                    })  # fmt: skip
                run = summary(name, repeat, rows)
                print({k: v for k, v in run.items() if k != "rows"}, flush=True)
                runs.append(run)
    return runs


def main() -> int:
    import json

    from lambdas.tools import DATA
    from scripts.eval_agent import RETRIES
    from scripts.mcp_call import stack_outputs
    from scripts.probe_support import probe_session, start, write_evidence

    env, session, account = start()
    probe = probe_session(session, account, env, "measure-token-arguments")
    model_id = stack_outputs(session, f"PiiToken-{env}-Agent")["ModelId"]
    tool_data = json.loads(DATA.read_text(encoding="utf-8"))
    claims = {c["claimId"]: c for c in tool_data["claims"]}

    def model() -> Any:
        from strands.models.bedrock import BedrockModel

        return BedrockModel(
            boto_session=probe, boto_client_config=RETRIES, **model_config(model_id)
        )

    checks = probe.client("bedrock-runtime", config=RETRIES)
    find = agent_variants.pii_only(checks, Identifiers.load().guardrail_types)
    ask = agent_variants.without_detector(model, find, plain_values(tool_data))
    prompts = {"control": control_prompt(SYSTEM_PROMPT), "current": SYSTEM_PROMPT}
    asked = questions(load())

    def set_prompt(prompt: str) -> None:
        agent_variants.SYSTEM_PROMPT = prompt  # type: ignore[attr-defined]

    try:
        runs = measure(asked, ask, claims, set_prompt, prompts)
    finally:
        set_prompt(SYSTEM_PROMPT)
    record = {
        "model": model_id,
        "questions": len(asked),
        "repeats": REPEATS,
        "paragraphs": {"control": CONTROL_PARAGRAPH, "current": token_paragraph(SYSTEM_PROMPT)},
        "runs": runs,
    }
    path = write_evidence("token-arguments", record, account, session.region_name)
    print(f"written: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
