"""Runs the whole chain in one process: a stand-in for both AgentCore gateways with the
real interceptor functions (Agent target and tool targets), a Strands agent with the scripted
model, and the tools function. Prints every hop and who received plain values.

Cedar and the token exchange are not part of this run: they decide who may call, not what
the data looks like on each hop.

InvokeGuardrailChecks is replaced by a local stand-in that reports any 11-digit run left after
tokenization as a PHONE finding; on AWS the detector finds personal data itself.
"""

import base64
import json
import re
import sys
from types import SimpleNamespace
from typing import Any

from strands import Agent
from strands.tools.tools import PythonAgentTool

from agent.scripted_model import ScriptedModel
from infra.config import REQUIRED_GROUP
from lambdas import interceptor, tools
from piitoken.identifiers import Identifiers
from piitoken.tokenizer import Finding, Tokenizer
from piitoken.vault import MemoryStore, Vault, local_mac
from scripts.caller import SUBJECT, headers

QUESTION = "Does the person with ID 12345678903 hold a policy, and is claim CLM-1001 theirs?"
PLAIN = ["Jane Doe", "12 Example Street", "12345678903", "12025550143"]
ENTRY, TOOLS = "entry gateway", "tools gateway"
PARTIES = ["user", ENTRY, "agent", "model", TOOLS, "tools"]


class Hops:
    def __init__(self) -> None:
        self.rows: list[tuple[str, str, str, str]] = []

    def add(self, src: str, dst: str, payload: Any) -> None:
        text = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False)
        form = "J" if any(v in text for v in PLAIN) else "T"
        self.rows.append((src, dst, form, text))

    def plain_receivers(self) -> set[str]:
        return {dst for _, dst, form, _ in self.rows if form == "J"}


class RecordingModel(ScriptedModel):
    def __init__(self, hops: Hops) -> None:
        super().__init__()
        self.hops = hops

    def next_events(
        self, messages: list[dict[str, Any]], tool_specs: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        self.hops.add("agent", "model", messages[-1]["content"])
        events = super().next_events(messages, tool_specs)
        self.hops.add("model", "agent", events)
        return events


class LocalGateway:
    """Does what the two AgentCore gateways do with the interceptor functions: the entry
    gateway for the Agent target (ask), the tools gateway for one tools/call (call); each a
    request interceptor, the target, a response interceptor. handlers maps TOKENIZE and RESTORE
    to the two functions; each event goes to the one its interception point is served by."""

    def __init__(self, handlers: dict[str, Any], hops: Hops) -> None:
        self.handlers = handlers
        self.hops = hops
        self.rpc_id = 0

    def handler(self, event: dict[str, Any], context: Any) -> dict[str, Any]:
        answer: dict[str, Any] = self.handlers[interceptor.served_by(event)](event, context)
        return answer

    def ask(self, prompt: str, run_agent: Any) -> tuple[int, dict[str, Any]]:
        self.hops.add("user", ENTRY, prompt)
        http: dict[str, Any] = {
            "gatewayRequest": {
                "path": "/Agent/invocations",
                "httpMethod": "POST",
                "headers": headers([REQUIRED_GROUP], SUBJECT),
                "body": _encode({"prompt": prompt}),
            }
        }
        out = self.handler({"interceptorInputVersion": "1.0", "http": http}, None)["http"]
        if "transformedGatewayResponse" in out:
            return _reply(out["transformedGatewayResponse"])

        request = _decode(out["transformedGatewayRequest"]["body"])
        self.hops.add(ENTRY, "agent", request["prompt"])
        answer = run_agent(request["prompt"])
        self.hops.add("agent", ENTRY, answer)

        http["gatewayResponse"] = {
            "statusCode": 200,
            "body": _encode({"answer": answer}),
            "contentType": "application/json",
        }
        out = self.handler({"interceptorInputVersion": "1.0", "http": http}, None)["http"]
        status, body = _reply(out["transformedGatewayResponse"])
        self.hops.add(ENTRY, "user", body.get("answer", body))
        return status, body

    def call(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        self.rpc_id += 1
        body = {
            "jsonrpc": "2.0",
            "id": self.rpc_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
        self.hops.add("agent", TOOLS, arguments)
        mcp: dict[str, Any] = {
            "gatewayRequest": {
                "path": "/mcp",
                "httpMethod": "POST",
                "headers": headers([REQUIRED_GROUP], SUBJECT),
                "body": body,
            }
        }
        out = self.handler({"interceptorInputVersion": "1.0", "mcp": mcp}, None)["mcp"]
        if "transformedGatewayResponse" in out:
            # Refused before the tool: the interceptor's answer is what the agent receives.
            refused: dict[str, Any] = out["transformedGatewayResponse"]["body"]["result"]
            self.hops.add(TOOLS, "agent", refused)
            return refused

        args = out["transformedGatewayRequest"]["body"]["params"]["arguments"]
        self.hops.add(TOOLS, "tools", args)
        custom = {"bedrockAgentCoreToolName": name}
        payload = tools.lambda_handler(
            args, SimpleNamespace(client_context=SimpleNamespace(custom=custom))
        )
        self.hops.add("tools", TOOLS, payload)

        result: dict[str, Any] = {"content": [{"type": "text", "text": json.dumps(payload)}]}
        mcp["gatewayResponse"] = {
            "statusCode": 200,
            "body": {"jsonrpc": "2.0", "id": self.rpc_id, "result": result},
        }
        out = self.handler({"interceptorInputVersion": "1.0", "mcp": mcp}, None)["mcp"]
        result = out["transformedGatewayResponse"]["body"]["result"]
        self.hops.add(TOOLS, "agent", result)
        return result


def gateway_tools(gateway: LocalGateway) -> list[Any]:
    """One agent tool per gateway tool, named <target>___<tool> as the gateway names them."""

    # Strands types tool specs, calls and results as TypedDicts; they are built here as dicts.
    def make(name: str, spec: dict[str, Any]) -> PythonAgentTool:
        def run(tool_use: Any, **_: Any) -> Any:
            result = gateway.call(name, tool_use["input"])
            return {
                "toolUseId": tool_use["toolUseId"],
                "status": "error" if result.get("isError") else "success",
                "content": [{"text": c["text"]} for c in result["content"]],
            }

        tool_spec: Any = {
            "name": name,
            "description": spec["description"],
            "inputSchema": {"json": spec["inputSchema"]},
        }
        return PythonAgentTool(name, tool_spec, run)

    return [
        make(f"{target}___{spec['name']}", spec)
        for target, specs in tools.TOOL_SCHEMAS.items()
        for spec in specs
    ]


def local_guardrail(text: str) -> list[Finding]:
    """Stands in for InvokeGuardrailChecks: every run of eleven digits is a phone number."""
    return [
        Finding("PHONE", m.start(), m.end())
        for m in re.finditer(r"(?<![0-9])[0-9]{11}(?![0-9])", text)
    ]


def _encode(document: dict[str, Any]) -> str:
    return base64.b64encode(json.dumps(document).encode()).decode()


def _decode(body: str) -> dict[str, Any]:
    decoded: dict[str, Any] = json.loads(base64.b64decode(body))
    return decoded


def _reply(response: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    return response["statusCode"], _decode(response["body"])


def interceptors(vault: Vault, find: Any = local_guardrail) -> dict[str, Any]:
    """The two functions on one vault: the restorer's without the MAC, as its role is. find
    stands in for the detector on the question and on a tool's free text."""
    ids = Identifiers.load()
    restoring = Vault(interceptor.without_mac, vault.store)
    return {
        interceptor.TOKENIZE: interceptor.make_handler(
            Tokenizer(ids, vault, find), REQUIRED_GROUP, interceptor.TOKENIZE, scripted_model=True
        ),
        interceptor.RESTORE: interceptor.make_handler(
            Tokenizer(ids, restoring), REQUIRED_GROUP, interceptor.RESTORE
        ),
    }


def run() -> tuple[Hops, str]:
    hops = Hops()
    vault = Vault(local_mac(b"local-flow-key-0123456789abcdef!"), MemoryStore())
    gateway = LocalGateway(interceptors(vault), hops)

    def run_agent(prompt: str) -> str:
        agent = Agent(
            model=RecordingModel(hops), tools=gateway_tools(gateway), callback_handler=None
        )
        return str(agent(prompt)).strip()

    status, body = gateway.ask(QUESTION, run_agent)
    if status != 200:
        raise RuntimeError(f"Agent target answered {status}: {body}")
    return hops, body["answer"]


def main() -> int:
    hops, answer = run()
    for n, (src, dst, form, text) in enumerate(hops.rows, 1):
        print(f"{n:>2}  {src:>13} -> {dst:<13} {form}  {text[:106]}")
    print(f"\nAnswer: {answer}\n")
    receivers = hops.plain_receivers()
    print("Received plain values:")
    for party in PARTIES:
        print(f"  {party:<13} {'yes' if party in receivers else 'no'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
