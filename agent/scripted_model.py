"""A Strands model provider that replays a fixed plan instead of calling a model.

The agent loop, tool calls, spans and memory writes stay real; only the decisions are
scripted: get_claim, then find_by_national_id with the token from the question, then an
answer built from both results. In a session with earlier questions the plan starts again at
the latest one.
"""

import json
import re
from collections.abc import AsyncGenerator, AsyncIterable
from typing import Any

from strands.models import Model

CLAIM_ID = re.compile(r"\bCLM-[0-9]+\b")
NATIONAL_ID_TOKEN = re.compile(r"\bNATIONAL_ID_[0-9a-f]{8}-[0-9a-f]{8}-[0-9a-f]{8}\b")


class ScriptedModel(Model):
    def __init__(self) -> None:
        self.config: dict[str, Any] = {"model_id": "scripted"}

    def update_config(self, **model_config: Any) -> None:
        self.config.update(model_config)

    def get_config(self) -> dict[str, Any]:
        return self.config

    def structured_output(self, *args: Any, **kwargs: Any) -> AsyncGenerator[dict[str, Any]]:
        raise NotImplementedError("the scripted model has no structured output")

    async def stream(
        self,
        messages: Any,
        tool_specs: Any = None,
        system_prompt: str | None = None,
        **kwargs: Any,
    ) -> AsyncIterable[Any]:
        # Strands types its messages and events as TypedDicts; the plan reads them as dicts.
        for event in self.next_events(messages, tool_specs or []):
            yield event

    def next_events(
        self, messages: list[dict[str, Any]], tool_specs: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        turn = _latest_turn(messages)
        question = _first_user_text(turn)
        results = _tool_results(turn)
        if len(results) == 0:
            claim = CLAIM_ID.search(question)
            if claim is None:
                return _text("The question names no claim (CLM-…).")
            return _tool_call(_tool(tool_specs, "get_claim"), {"claimId": claim.group()}, 1)
        if len(results) == 1:
            national_id = NATIONAL_ID_TOKEN.search(question)
            if national_id is None:
                return _text("The question names no national ID.")
            args = {"nationalId": national_id.group()}
            return _tool_call(_tool(tool_specs, "find_by_national_id"), args, 2)
        return _text(_answer(results[0], results[1]))


def _latest_turn(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The messages from the latest question on: a user message with text (a tool result is a
    user message without)."""
    for at in range(len(messages) - 1, -1, -1):
        message = messages[at]
        if message["role"] == "user" and any("text" in block for block in message["content"]):
            return messages[at:]
    return messages


def _first_user_text(messages: list[dict[str, Any]]) -> str:
    for message in messages:
        if message["role"] == "user":
            for block in message["content"]:
                if "text" in block:
                    return str(block["text"])
    return ""


def _tool_results(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        block["toolResult"]
        for message in messages
        for block in message["content"]
        if "toolResult" in block
    ]


def _tool(tool_specs: list[dict[str, Any]], suffix: str) -> str:
    for spec in tool_specs:
        if spec["name"].endswith(f"___{suffix}"):
            return str(spec["name"])
    raise LookupError(f"no tool ending in ___{suffix} was offered to the model")


def _payload(result: dict[str, Any]) -> dict[str, Any]:
    text = "".join(block.get("text", "") for block in result["content"])
    if result["status"] == "error":
        return {"error": text}
    try:
        loaded: dict[str, Any] = json.loads(text)
        return loaded
    except ValueError:
        return {"error": text}


def _answer(claim_result: dict[str, Any], policy_result: dict[str, Any]) -> str:
    claim, found = _payload(claim_result), _payload(policy_result)
    if "error" in claim:
        return f"Claim lookup failed: {claim['error']}"
    if "error" in found:
        return f"Policy lookup failed: {found['error']}"
    policies = found.get("policies", [])
    if not policies:
        return f"No policy found for that ID. Claim {claim['claimId']} is not theirs."
    holder = policies[0]["holderName"]
    ids = ", ".join(p["policyId"] for p in policies)
    same = "is" if holder == claim["claimantName"] else "is not"
    return f"{holder} holds {ids}. Claim {claim['claimId']} {same} theirs."


def _tool_call(name: str, args: dict[str, Any], n: int) -> list[dict[str, Any]]:
    return [
        {"messageStart": {"role": "assistant"}},
        {"contentBlockStart": {"start": {"toolUse": {"name": name, "toolUseId": f"call-{n}"}}}},
        {"contentBlockDelta": {"delta": {"toolUse": {"input": json.dumps(args)}}}},
        {"contentBlockStop": {}},
        {"messageStop": {"stopReason": "tool_use"}},
    ]


def _text(text: str) -> list[dict[str, Any]]:
    return [
        {"messageStart": {"role": "assistant"}},
        {"contentBlockDelta": {"delta": {"text": text}}},
        {"contentBlockStop": {}},
        {"messageStop": {"stopReason": "end_turn"}},
    ]
