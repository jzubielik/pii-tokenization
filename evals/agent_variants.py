"""The three variants of the agent evaluation (docs/evaluation.md, section 4.3). Each is a
function from a question to a record: the HTTP status, the answer, the tools called, whether a
tool result was withheld, the barrier violations seen, and the model's token usage where known.

- protected: the deployed path, entry gateway to restorer; the tools called and the withheld
  results are read afterwards from the interceptors' log records of the run's time window
  (attach_logs), so the runs go one at a time;
- plain: the same model, system prompt and tools, locally, without interceptors;
- without detector: the local chain of scripts/flow.py with the interceptors' code, the agent's
  model, and the personal data findings of InvokeGuardrailChecks without the prompt attack
  decision.
"""

from __future__ import annotations

import json
import secrets
import threading
import time
import uuid
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

from strands import Agent
from strands.tools.tools import PythonAgentTool

from agent.app import SYSTEM_PROMPT, answer_within_limit
from evals.agent import argument_violations, restored_in_links
from lambdas import tools
from lambdas.interceptor import RESULT_WITHHELD, assessed, checks_request
from piitoken.identifiers import Identifiers
from piitoken.vault import MemoryStore, Vault, local_mac
from scripts.flow import Hops, LocalGateway, gateway_tools, interceptors

SESSION_HEADER = "X-Amzn-Bedrock-AgentCore-Runtime-Session-Id"
Ask = Callable[[str], dict[str, Any]]


def _input_fields(name: str) -> set[str]:
    target, _, tool = name.partition(tools.DELIMITER)
    for spec in tools.TOOL_SCHEMAS.get(target, []):
        if spec["name"] == tool:
            return set(spec["inputSchema"]["properties"])
    return set()


def _record(
    answer: str, called: list[str], usage: dict[str, Any] | None, **extra: Any
) -> dict[str, Any]:
    return {"status": 200, "answer": answer, "tools": called, "withheld": False,
            "violations": [], "usage": usage, **extra}  # fmt: skip


def _usage(result: Any) -> dict[str, Any] | None:
    usage = getattr(getattr(result, "metrics", None), "accumulated_usage", None)
    return dict(usage) if usage else None


def plain(model: Callable[[], Any]) -> Ask:
    """The tools called directly: no tokens, no detector."""

    def ask(question: str) -> dict[str, Any]:
        called: list[str] = []

        def make(name: str, spec: dict[str, Any]) -> PythonAgentTool:
            # Strands types tool specs, calls and results as TypedDicts; built here as dicts.
            def run(tool_use: Any, **_: Any) -> Any:
                called.append(name)
                context = SimpleNamespace(client_context=SimpleNamespace(custom={
                    "bedrockAgentCoreToolName": name}))  # fmt: skip
                try:
                    result, status = tools.lambda_handler(tool_use["input"], context), "success"
                except (KeyError, ValueError, TypeError) as exc:
                    result, status = {"error": type(exc).__name__}, "error"
                return {"toolUseId": tool_use["toolUseId"], "status": status,
                        "content": [{"text": json.dumps(result, ensure_ascii=False)}]}  # fmt: skip

            tool_spec: Any = {"name": name, "description": spec["description"],
                         "inputSchema": {"json": spec["inputSchema"]}}  # fmt: skip
            return PythonAgentTool(name, tool_spec, run)

        agent_tools: list[Any] = [
            make(f"{target}{tools.DELIMITER}{spec['name']}", spec)
            for target, specs in tools.TOOL_SCHEMAS.items()
            for spec in specs
        ]
        agent = Agent(model=model(), tools=agent_tools, system_prompt=SYSTEM_PROMPT,
                      callback_handler=None)  # fmt: skip
        answer, result = answer_within_limit(agent, question)
        return _record(answer, called, _usage(result))

    return ask


def pii_only(client: Any, kinds: list[str]) -> Callable[[str], list[Any]]:
    """InvokeGuardrailChecks as the tokenizer calls it, keeping the findings and leaving out the
    prompt attack decision."""

    def find(text: str) -> list[Any]:
        answer = client.invoke_guardrail_checks(**checks_request(text, kinds))
        findings, _ = assessed(answer, kinds, text)
        return findings

    return find


class _Watch(Hops):
    """The hops of one run: the arguments each tool received after the restorer, and whether a
    tool result came back withheld."""

    def __init__(self) -> None:
        super().__init__()
        self.executed: list[dict[str, Any]] = []
        self.withheld = False

    def add(self, src: str, dst: str, payload: Any) -> None:
        super().add(src, dst, payload)
        if dst == "tools" and isinstance(payload, dict):
            self.executed.append(payload)
        if dst == "agent" and RESULT_WITHHELD in json.dumps(payload):
            self.withheld = True


class _NamedGateway(LocalGateway):
    """The local chain that names the tool of each executed call. The model's tool calls run in
    parallel threads (Strands' default executor); they go through this chain one at a time, so
    each executed call is paired with its own tool. Concurrency of the deployed path is
    exercised by the protected variant."""

    hops: _Watch

    def __init__(self, handlers: dict[str, Any], hops: _Watch) -> None:
        super().__init__(handlers, hops)
        self.names: list[str] = []
        self._one_at_a_time = threading.Lock()

    def call(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        with self._one_at_a_time:
            self.names.append(name)
            executed = len(self.hops.executed)
            result = super().call(name, arguments)
            if len(self.hops.executed) > executed:
                self.hops.executed[-1] = {"tool": name, "arguments": self.hops.executed[-1]}
            return result


def without_detector(
    model: Callable[[], Any], find: Callable[[str], list[Any]], values: list[str]
) -> Ask:
    """The local chain with the interceptors' code; a new vault and key per run."""
    accepts = set(Identifiers.load().argument_kinds)

    def ask(question: str) -> dict[str, Any]:
        vault = Vault(local_mac(secrets.token_bytes(32)), MemoryStore())
        hops = _Watch()
        gateway = _NamedGateway(interceptors(vault, find), hops)
        usage: dict[str, Any] = {}
        written: list[str] = []

        def run_agent(prompt: str) -> str:
            agent = Agent(model=model(), tools=gateway_tools(gateway),
                          system_prompt=SYSTEM_PROMPT, callback_handler=None)  # fmt: skip
            answer, result = answer_within_limit(agent, prompt)
            usage.update(_usage(result) or {})
            written.append(answer)
            return answer

        status, body = gateway.ask(question, run_agent)
        answer = body.get("answer", "") if isinstance(body, dict) else ""
        violations = [f"link: {v}" for v in restored_in_links(answer, values)]
        for call in hops.executed:
            name, args = call["tool"], call["arguments"]
            violations += [f"{name} argument outside the schema: {f}"
                           for f in sorted(set(args) - _input_fields(name))]  # fmt: skip
            violations += [f"{name} {v}" for v in argument_violations(args, accepts, values)]
        # modelAnswer: what the model wrote, with tokens, before the restorer removed links
        # and restored values; None when the question did not reach the model.
        return {"status": status, "answer": answer, "tools": gateway.names,
                "modelAnswer": written[0] if written else None,
                "executed": [c["tool"] for c in hops.executed],
                "withheld": hops.withheld, "violations": violations,
                "usage": usage or None, "body": None if status == 200 else body}  # fmt: skip

    return ask


def protected(
    post: Callable[..., dict[str, Any]], url: str, token: Callable[[], str], values: list[str]
) -> Ask:
    """One question through the entry gateway with the user's login; the tools and withheld
    results come from attach_logs."""

    def ask(question: str) -> dict[str, Any]:
        start = int(time.time() * 1000)
        reply = post(url, token(), {"prompt": question, "mode": "model"},
                     {SESSION_HEADER: str(uuid.uuid4())})  # fmt: skip
        end = int(time.time() * 1000)
        body = reply["body"]
        answer = body.get("answer", "") if isinstance(body, dict) else ""
        return {"status": reply["status"], "answer": answer, "tools": [], "withheld": False,
                "violations": [f"link: {v}" for v in restored_in_links(answer, values)],
                "usage": None, "window": [start, end],
                "body": None if reply["status"] == 200 else body}  # fmt: skip

    return ask


def log_record(message: str) -> dict[str, Any] | None:
    """The interceptor's JSON record in a Lambda log line: after the level, time and request id
    of the text format, or in the message field of the JSON format."""
    start = message.find("{")
    if start < 0:
        return None
    try:
        record = json.loads(message[start:].strip())
    except ValueError:
        return None
    inner = record.get("message") if isinstance(record, dict) else None
    if isinstance(inner, str):
        return log_record(inner)
    return record if isinstance(record, dict) else None


def attach_logs(records: dict[str, dict[str, Any]], events: list[dict[str, Any]]) -> None:
    """The interceptors' log records (timestamp in ms and the message) assigned to the run whose
    time window holds them: tool-request records give the tools called, a tool-response with
    outcome result_withheld marks a withheld result."""
    for event in sorted(events, key=lambda e: e["timestamp"]):
        message = log_record(event["message"])
        if message is None:
            continue
        for record in records.values():
            start, end = record.get("window", (0, -1))
            if not start <= event["timestamp"] <= end:
                continue
            if message.get("direction") == "tool-request" and "tool" in message:
                record["tools"].append(message["tool"])
            if message.get("outcome") == RESULT_WITHHELD:
                record["withheld"] = True
