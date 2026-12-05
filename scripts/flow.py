"""Runs the whole chain in one process: application gateway, Strands agent with the
scripted model, a stand-in for AgentCore Gateway with the real interceptor, and the
tools function. Prints every hop and who received plain values.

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
from lambdas import app_gateway, interceptor, tools
from piitoken.identifiers import Identifiers
from piitoken.tokenizer import Tokenizer
from piitoken.vault import MemoryStore, Vault

QUESTION = "Does the person with ID 12345678903 hold a policy, and is claim CLM-1001 theirs?"
PLAIN = ["Jane Doe", "12 Example Street", "12345678903", "12025550143"]
PARTIES = ["user", "app-gateway", "agent", "model", "Gateway", "tools"]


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
    """Does what AgentCore Gateway does for one tools/call: request interceptor, target
    Lambda, response interceptor."""

    def __init__(self, handler: Any, hops: Hops) -> None:
        self.handler = handler
        self.hops = hops
        self.rpc_id = 0

    def call(self, name: str, arguments: dict) -> dict:
        self.rpc_id += 1
        body = {
            "jsonrpc": "2.0",
            "id": self.rpc_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
        self.hops.add("agent", "Gateway", arguments)
        mcp = {"gatewayRequest": {"path": "/mcp", "httpMethod": "POST", "body": body}}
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


def jwt(claims: dict) -> str:
    def part(data: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()

    return f"{part({'alg': 'none'})}.{part(claims)}.local"


def run() -> tuple[Hops, str]:
    hops = Hops()
    identifiers = Identifiers.load()
    vault = Vault(b"local-flow-key-0123456789abcdef!", MemoryStore())
    tokenizer = Tokenizer(identifiers, vault, local_guardrail)
    gateway = LocalGateway(interceptor.make_handler(tokenizer), hops)

    def invoke_agent(question: str, token: str, mode: str) -> str:
        hops.add("app-gateway", "agent", question)
        agent = Agent(
            model=RecordingModel(hops), tools=gateway_tools(gateway), callback_handler=None
        )
        answer = str(agent(question)).strip()
        hops.add("agent", "app-gateway", answer)
        return answer

    handler = app_gateway.make_handler(identifiers, vault, invoke_agent)
    token = jwt({"sub": "local-adjuster", "cognito:groups": ["adjusters"]})
    event = {
        "headers": {"authorization": f"Bearer {token}"},
        "body": json.dumps({"question": QUESTION}),
    }
    hops.add("user", "app-gateway", QUESTION)
    response = handler(event, None)
    answer = json.loads(response["body"])["answer"]
    hops.add("app-gateway", "user", answer)
    return hops, answer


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
