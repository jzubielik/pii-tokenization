"""Invoke the deployed interceptor functions directly with three MCP events of the two kinds the
tools gateway sends, before the gateways exist; run by make smoke-interceptor. Each event goes to
the function the gateway calls with it (lambdas/interceptor.py, served_by):

1. a tools/call response of Claims___get_claim with the plain claim, to the tokenizer: it must
   return it with no plain value left and a NATIONAL_ID_ token in the description; whether the
   description holds a PHONE_ token is printed;
2. a tools/call request of Policies___find_by_national_id with the NATIONAL_ID_ token from 1,
   to the restorer: it must restore 12345678903 from the vault;
3. a tools/call response whose free-text field has two IDs with a wrong check digit separated
   by a comma only (the detector let the second one through), to the tokenizer: both must come
   back as INVALID_NATIONAL_ID_ tokens and no run of 11 digits may be left.

Exercises, each with the function's own role, the HMAC key in KMS, the index entries of the
vault and InvokeGuardrailChecks (tokenizer) and the token entries of the vault (restorer).
"""

from __future__ import annotations

import json
import os
import re
import sys
from typing import Any

import boto3

from infra.config import REQUIRED_GROUP
from infra.naming import Names, validate_env
from lambdas.interceptor import RESTORE, TOKENIZE, served_by
from piitoken.vault import TOKEN
from scripts.caller import SUBJECT, headers

CLAIM = {
    "claimId": "CLM-1001",
    "claimantName": "Jane Doe",
    "claimantAddress": "12 Example Street, Springfield",
    "description": "Warehouse flooding. Claimant gave ID 12345678903 and phone 12025550143.",
    "deductible": 500,
}
PLAIN = ["Jane Doe", "12 Example Street", "12345678903", "12025550143"]
NATIONAL_ID = "12345678903"
# Same digits as NATIONAL_ID with other check digits: not valid national IDs.
INVALID_PAIR = "12345678901,12345678902"
INVALID = "INVALID_NATIONAL_ID_"
ELEVEN_DIGITS = re.compile(r"\d{11}")


def check_invalid_pair(mcp: dict[str, Any]) -> list[str]:
    text = mcp["transformedGatewayResponse"]["body"]["result"]["content"][0]["text"]
    problems = []
    found = [t for t in TOKEN.findall(text) if t.startswith(INVALID)]
    if len(found) != 2:
        problems.append(f"{len(found)} {INVALID} tokens, expected 2")
    if ELEVEN_DIGITS.search(text):
        problems.append("a run of 11 digits is left")
    print(f"invalid pair: {text!r}")
    return problems


def mcp_event(body: dict[str, Any], result: dict[str, Any] | None = None) -> dict[str, Any]:
    mcp = {
        "rawGatewayRequest": {"body": json.dumps(body)},
        "gatewayRequest": {
            "path": "/mcp",
            "httpMethod": "POST",
            "headers": headers([REQUIRED_GROUP], SUBJECT),
            "body": body,
        },
    }
    # The gateway sends "gatewayResponse": null in the request phase.
    mcp["gatewayResponse"] = None
    if result is not None:
        mcp["gatewayResponse"] = {
            "statusCode": 200,
            "body": {"jsonrpc": "2.0", "id": body["id"], "result": result},
        }
    return {"interceptorInputVersion": "1.0", "mcp": mcp}


def call(rpc_id: int, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": rpc_id,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    }


def function_for(env: str, event: dict[str, Any]) -> str:
    component = {TOKENIZE: "tokenizer", RESTORE: "restorer"}[served_by(event)]
    return Names(env, "", "", "").resource(component)


def invoke(lam: Any, function: str, event: dict[str, Any]) -> dict[str, Any]:
    out = lam.invoke(FunctionName=function, Payload=json.dumps(event).encode())
    payload = json.loads(out["Payload"].read())
    if out.get("FunctionError"):
        raise SystemExit(
            f"{function} failed: {payload.get('errorType')}: {payload.get('errorMessage')}"
        )
    mcp: dict[str, Any] = payload["mcp"]
    return mcp


def check_response(mcp: dict[str, Any]) -> tuple[dict[str, Any], str]:
    text = mcp["transformedGatewayResponse"]["body"]["result"]["content"][0]["text"]
    claim = json.loads(text)
    leaked = [v for v in PLAIN if v in text]
    tokens = sorted(set(TOKEN.findall(text)))
    national = [t for t in TOKEN.findall(claim["description"]) if t.startswith("NATIONAL_ID_")]
    if leaked or not national:
        raise SystemExit(
            f"response: plain values left {leaked}, NATIONAL_ID_ token {bool(national)}"
        )
    print(f"response: {len(tokens)} tokens; phone tokenized: {'PHONE_' in claim['description']}")
    print(f"  {json.dumps(claim, ensure_ascii=False)}")
    return claim, national[0]


def main() -> int:
    env = validate_env(os.environ["ENV"])
    session = boto3.Session()
    if session.client("sts").get_caller_identity()["Account"] != os.environ["ACCOUNT"]:
        raise SystemExit(f"profile is not in ACCOUNT of [env.{env}] (local.toml); nothing done")
    lam = session.client("lambda")

    def send(event: dict[str, Any]) -> dict[str, Any]:
        return invoke(lam, function_for(env, event), event)

    body = call(1, "Claims___get_claim", {"claimId": "CLM-1001"})
    result = {"content": [{"type": "text", "text": json.dumps(CLAIM)}]}
    _, token = check_response(send(mcp_event(body, result)))

    body = call(2, "Policies___find_by_national_id", {"nationalId": token})
    mcp = send(mcp_event(body))
    args = mcp["transformedGatewayRequest"]["body"]["params"]["arguments"]
    print(f"request: {token} -> {args['nationalId']} (expected {NATIONAL_ID})")
    failures = [] if args["nationalId"] == NATIONAL_ID else ["request: value not restored"]

    body = call(3, "Claims___get_claim", {"claimId": "CLM-1002"})
    text = json.dumps({"description": f"Claimant gave IDs {INVALID_PAIR} on two forms."})
    result = {"content": [{"type": "text", "text": text}]}
    failures += check_invalid_pair(send(mcp_event(body, result)))

    for f in failures:
        print(f"  FAIL {f}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
