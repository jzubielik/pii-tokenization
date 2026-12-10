"""Runs the whole chain in one process: a stand-in for AgentCore Gateway with the real
interceptor (Agent target and tool targets), a Strands agent with the scripted model, and
the tools function. Prints every hop and who received plain values.

Cedar and the token exchange are not part of this run: they decide who may call, not what
the data looks like on each hop.

ApplyGuardrail is replaced by a local stand-in that masks any 11-digit run left after
tokenization as {PHONE}; on AWS the real guardrail does this.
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
from piitoken.tokenizer import Tokenizer
from piitoken.vault import MemoryStore, Vault, local_mac
from scripts.caller import headers

QUESTION = "Does the person with ID 12345678903 hold a policy, and is claim CLM-1001 theirs?"
PLAIN = ["Jane Doe", "12 Example Street", "12345678903", "12025550143"]
PARTIES = ["user", "Gateway", "agent", "model", "tools"]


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

    def next_events(self, messages: list[dict], tool_specs: list[dict]) -> list[dict]:
        self.hops.add("agent", "model", messages[-1]["content"])
        events = super().next_events(messages, tool_specs)
        self.hops.add("model", "agent", events)
        return events


class LocalGateway:
    """Does what AgentCore Gateway does with the interceptor: for the Agent target (ask) and
    for one tools/call (call), request interceptor, target, response interceptor."""

    def __init__(self, handler: Any, hops: Hops) -> None:
        self.handler = handler
        self.hops = hops
        self.rpc_id = 0

    def ask(self, prompt: str, run_agent: Any) -> tuple[int, dict]:
        self.hops.add("user", "Gateway", prompt)
        http = {
            "gatewayRequest": {
                "path": "/Agent/invocations",
                "httpMethod": "POST",
                "headers": headers([REQUIRED_GROUP]),
                "body": _encode({"prompt": prompt}),
            }
        }
        out = self.handler({"interceptorInputVersion": "1.0", "http": http}, None)["http"]
        if "transformedGatewayResponse" in out:
            return _reply(out["transformedGatewayResponse"])

        request = _decode(out["transformedGatewayRequest"]["body"])
        self.hops.add("Gateway", "agent", request["prompt"])
        answer = run_agent(request["prompt"])
        self.hops.add("agent", "Gateway", answer)

        http["gatewayResponse"] = {
            "statusCode": 200,
            "body": _encode({"answer": answer}),
            "contentType": "application/json",
        }
        out = self.handler({"interceptorInputVersion": "1.0", "http": http}, None)["http"]
        status, body = _reply(out["transformedGatewayResponse"])
        self.hops.add("Gateway", "user", body.get("answer", body))
        return status, body

    def call(self, name: str, arguments: dict) -> dict:
        self.rpc_id += 1
        body = {
            "jsonrpc": "2.0",
            "id": self.rpc_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
        self.hops.add("agent", "Gateway", arguments)
        mcp = {
            "gatewayRequest": {
                "path": "/mcp",
                "httpMethod": "POST",
                "headers": headers([REQUIRED_GROUP]),
                "body": body,
            }
        }
        out = self.handler({"interceptorInputVersion": "1.0", "mcp": mcp}, None)["mcp"]
        if "transformedGatewayResponse" in out:
            return out["transformedGatewayResponse"]["body"]["result"]

        args = out["transformedGatewayRequest"]["body"]["params"]["arguments"]
        self.hops.add("Gateway", "tools", args)
        custom = {"bedrockAgentCoreToolName": name}
        payload = tools.lambda_handler(
            args, SimpleNamespace(client_context=SimpleNamespace(custom=custom))
        )
        self.hops.add("tools", "Gateway", payload)

        result = {"content": [{"type": "text", "text": json.dumps(payload)}]}
        mcp["gatewayResponse"] = {
            "statusCode": 200,
            "body": {"jsonrpc": "2.0", "id": self.rpc_id, "result": result},
        }
        out = self.handler({"interceptorInputVersion": "1.0", "mcp": mcp}, None)["mcp"]
        result = out["transformedGatewayResponse"]["body"]["result"]
        self.hops.add("Gateway", "agent", result)
        return result


def gateway_tools(gateway: LocalGateway) -> list[PythonAgentTool]:
    """One agent tool per gateway tool, named <target>___<tool> as the gateway names them."""

    def make(name: str, spec: dict) -> PythonAgentTool:
        def run(tool_use: dict, **_: Any) -> dict:
            result = gateway.call(name, tool_use["input"])
            return {
                "toolUseId": tool_use["toolUseId"],
                "status": "error" if result.get("isError") else "success",
                "content": [{"text": c["text"]} for c in result["content"]],
            }

        tool_spec = {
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


def local_guardrail(text: str) -> str:
    return re.sub(r"(?<![0-9])[0-9]{11}(?![0-9])", "{PHONE}", text)


def _encode(document: dict) -> str:
    return base64.b64encode(json.dumps(document).encode()).decode()


def _decode(body: str) -> dict:
    return json.loads(base64.b64decode(body))


def _reply(response: dict) -> tuple[int, dict]:
    return response["statusCode"], _decode(response["body"])


def run() -> tuple[Hops, str]:
    hops = Hops()
    vault = Vault(local_mac(b"local-flow-key-0123456789abcdef!"), MemoryStore())
    tokenizer = Tokenizer(Identifiers.load(), vault, local_guardrail)
    gateway = LocalGateway(interceptor.make_handler(tokenizer, REQUIRED_GROUP), hops)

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
        print(f"{n:>2}  {src:>11} -> {dst:<11} {form}  {text[:110]}")
    print(f"\nAnswer: {answer}\n")
    receivers = hops.plain_receivers()
    print("Received plain values:")
    for party in PARTIES:
        print(f"  {party:<11} {'yes' if party in receivers else 'no'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
