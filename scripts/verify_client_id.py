"""Does Cedar read client_id as a tag of the token? Run by
make verify-client-id.

Cognito issues no token with the internal audience and another client_id, so the test keeps
the token and changes the rule: the same exchanged token of adjuster calls Claims___get_claim

  1. under the variant final (client_id == exchange client)      expected: allowed
  2. under the variant client-login (client_id == login client)  expected: denied
  3. under final again (the rules are left as the project needs them)  expected: allowed

Allowed in 1 and 3 with denied in 2 means client_id is a tag. Denied everywhere: the tool rules
keep only aud. The result goes to results/verify-client-id.json.
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Any

import boto3

from infra.naming import validate_env
from piitoken.tokenizer import DENIED_BY_POLICY
from scripts.deploy import deploy
from scripts.exchange import exchanged_token
from scripts.mcp_call import DEFAULT_ARGS, TOKENS, call_tool, gateway_url, stack_outputs

ROOT = Path(__file__).resolve().parents[1]
TOOL = "Claims___get_claim"
USER = "adjuster"
FINAL = "final"
STEPS = ((FINAL, "allowed"), ("client-login", "denied"), (FINAL, "allowed"))


def outcome(result: dict[str, Any]) -> str:
    """allowed (the tool answered), denied (policy) or other."""
    body = result.get("body")
    if result["step"] == "tools/call" and isinstance(body, dict):
        if "result" in body and not body["result"].get("isError"):
            return "allowed"
        # The tokenizer's two answers for a denial (piitoken/tokenizer.py).
        if "policy enforcement" in json.dumps(body.get("error", {})):
            return "denied"
        if DENIED_BY_POLICY in json.dumps(body.get("result", {})):
            return "denied"
    return "other"


def verdict(observed: list[str]) -> str:
    if observed == [expected for _, expected in STEPS]:
        return "client_id is a Cedar tag: keep the client_id condition"
    if "allowed" not in observed:
        return "denied everywhere: tool rules keep only aud"
    return "unexpected: see the steps"


def run_steps(
    deploy_variant: Callable[[str], Any], call: Callable[[], dict[str, Any]]
) -> list[dict[str, Any]]:
    """The steps in order. A step that fails after the rules left the variant final deploys
    final again before the error goes on: the tools gateway is never left refusing the tool."""
    steps: list[dict[str, Any]] = []
    deployed = FINAL
    try:
        for variant, expected in STEPS:
            deployed = variant
            deploy_variant(variant)
            result = call()
            steps.append({"variant": variant, "expected": expected, "observed": outcome(result),
                          "status": result["status"], "body": result["body"]})  # fmt: skip
            print(f"--- {variant}: expected {expected}, observed {steps[-1]['observed']}")
    finally:
        if deployed != FINAL:
            deploy_variant(FINAL)
    return steps


def main() -> int:
    env = validate_env(os.environ["ENV"])
    session = boto3.Session()
    account = session.client("sts").get_caller_identity()["Account"]
    if account != os.environ["ACCOUNT"]:
        raise SystemExit(f"profile is not in ACCOUNT of [env.{env}] (local.toml); nothing done")
    users = stack_outputs(session, f"PiiToken-{env}-Users")
    login = json.loads((TOKENS / env / f"{USER}.json").read_text())["access_token"]
    token = exchanged_token(session, account, env, users, login)

    steps = run_steps(
        partial(deploy, session, ["Gateway"]),
        lambda: call_tool(
            f"{gateway_url(session, env, 'Tools')}/mcp", token, TOOL, DEFAULT_ARGS[TOOL]
        ),
    )

    observed = [s["observed"] for s in steps]
    out = ROOT / "results" / "verify-client-id.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps({
        "test": "verify-client-id",
        "time": datetime.now(UTC).isoformat(timespec="seconds"),
        "tool": TOOL, "user": USER, "steps": steps, "verdict": verdict(observed),
    }, indent=2, ensure_ascii=False) + "\n")  # fmt: skip
    print(f"verify-client-id: {verdict(observed)} ({out.relative_to(ROOT)})")
    return 0 if observed == [e for _, e in STEPS] else 1


if __name__ == "__main__":
    sys.exit(main())
