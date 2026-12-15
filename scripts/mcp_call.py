"""Call one tool through the tools gateway, run by make mcp:

  USER   whose saved login (make login) is used
  TOKEN  exchanged: the login token exchanged as the entry gateway does (scripts/exchange.py),
                    the token the agent calls tools with
         login:     the login token as is, which the tools gateway's authorizer refuses
         none:      no Authorization header
  TOOL   <target>___<tool>; ARGS (JSON) are its arguments, required except for
         Claims___get_claim and Policies___find_by_national_id, which have sample arguments

MCP 2026-07-28 over HTTP: one tools/call, no initialize. Prints the HTTP status, the
claims of the token sent (never the token) and the answer. A refusal or a 401 is a result,
not an error: the exit code is 0 whenever the gateway answered.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import boto3

from infra.config import MCP_PROTOCOL_VERSION
from infra.naming import validate_env
from scripts.exchange import claims, exchanged_token, https_only

TOKENS = Path(os.environ.get("TOKENS_DIR", "/tokens"))
DEFAULT_ARGS = {
    "Claims___get_claim": {"claimId": "CLM-1001"},
    "Policies___find_by_national_id": {"nationalId": "12345678903"},
}
SHOWN = ("aud", "client_id", "cognito:groups", "scope", "username")


def post(
    url: str, token: str | None, body: dict[str, Any], headers: dict[str, Any] | None = None
) -> dict[str, Any]:
    all_headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        **({"Authorization": f"Bearer {token}"} if token else {}),
        **(headers or {}),
    }
    request = urllib.request.Request(  # noqa: S310 - https_only
        https_only(url), json.dumps(body).encode(), all_headers, method="POST"
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310 - https_only
            return {
                "status": response.status,
                "body": parse(response.read().decode()),
                "session": response.headers.get("Mcp-Session-Id"),
            }
    except urllib.error.HTTPError as error:
        with error:
            return {"status": error.code, "body": parse(error.read().decode()), "session": None}


def parse(text: str) -> Any:
    """JSON, or the data line of a single server-sent event."""
    for candidate in (
        text,
        *[line[5:].strip() for line in text.splitlines() if line.startswith("data:")],
    ):
        try:
            return json.loads(candidate)
        except ValueError:
            continue
    return text[:800]


def call_tool(url: str, token: str | None, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
    meta = {
        "io.modelcontextprotocol/protocolVersion": MCP_PROTOCOL_VERSION,
        "io.modelcontextprotocol/clientInfo": {"name": "pii-token-mcp", "version": "0"},
        "io.modelcontextprotocol/clientCapabilities": {},
    }
    headers = {
        "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
        "Mcp-Method": "tools/call",
        "Mcp-Name": tool,
    }
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": tool, "arguments": arguments, "_meta": meta}}  # fmt: skip
    return {"step": "tools/call", **post(url, token, body, headers)}


def stack_outputs(session: Any, stack: str) -> dict[str, str]:
    found = session.client("cloudformation").describe_stacks(StackName=stack)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in found["Outputs"]}


def gateway_url(session: Any, env: str, side: str) -> str:
    """Entry: the user's questions (Agent target). Tools: the agent's tool calls (/mcp)."""
    if side not in ("Entry", "Tools"):
        raise ValueError(f"side must be Entry or Tools, not {side!r}")
    return stack_outputs(session, f"PiiToken-{env}-Gateway")[f"{side}GatewayUrl"]


def call_arguments(tool: str, given: str | None) -> dict[str, Any]:
    """ARGS as given; without it the sample arguments of one of the project's own tools."""
    if given:
        arguments: dict[str, Any] = json.loads(given)
        return arguments
    if tool not in DEFAULT_ARGS:
        raise SystemExit(f"ARGS is required for a tool other than {', '.join(DEFAULT_ARGS)}")
    return DEFAULT_ARGS[tool]


def main() -> int:
    env = validate_env(os.environ["ENV"])
    user, mode, tool = os.environ["MCP_USER"], os.environ["TOKEN"], os.environ["TOOL"]
    if mode not in ("exchanged", "login", "none"):
        raise SystemExit("TOKEN must be exchanged, login or none")
    arguments = call_arguments(tool, os.environ.get("ARGS"))
    session = boto3.Session()
    account = session.client("sts").get_caller_identity()["Account"]
    if account != os.environ["ACCOUNT"]:
        raise SystemExit(f"profile is not in ACCOUNT of [env.{env}] (local.toml); nothing done")
    users = stack_outputs(session, f"PiiToken-{env}-Users")
    url = gateway_url(session, env, "Tools")

    token = None
    if mode != "none":
        token = json.loads((TOKENS / env / f"{user}.json").read_text())["access_token"]
        if mode == "exchanged":
            token = exchanged_token(session, account, env, users, token)
        shown = {k: claims(token).get(k) for k in SHOWN}
        print(f"token ({mode}): {json.dumps(shown)}")
    else:
        print("token: none")

    result = call_tool(f"{url}/mcp", token, tool, arguments)
    print(f"{result['step']}: HTTP {result['status']}")
    print(json.dumps(result["body"], indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
