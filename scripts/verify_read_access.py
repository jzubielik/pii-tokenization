"""Who can do what (the verify-read-access matrix), run by make
verify-read-access.

Every cell of the matrix is one real call, compared with the expected outcome:
- users (adjuster, intern, no token): requests to both gateways, the Runtime and the token
  endpoint with the saved logins (make login), each gateway also with the token of the other
  side; a refusal is the HTTP status or OAuth error;
- people's roles (developer, gw-operator, auditor): sts:AssumeRole, then one read-only call;
  AccessDenied is a refusal;
- the agent's role: iam simulate-principal-policy, since a service role cannot be assumed.

The adjuster's question runs first: its session is the one ListEvents reads.

Outcomes: allowed, denied, or an error (any other AWS error), which is recorded in the cell
and fails the test; the other cells still run. Missing preconditions (stacks, logins) stop the
script before any call, with the command that fixes them. Exit code 1 when a cell differs from
the matrix or ends in an error.

Results: results/read-access.json, statuses and error codes only, never a response body.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.parse
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from infra.naming import Names, validate_env
from scripts.auth import TokenError, _post_form
from scripts.exchange import exchange_form, exchanged_token
from scripts.flow import QUESTION
from scripts.mcp_call import TOKENS, call_tool, post, stack_outputs
from scripts.run import SESSION_HEADER
from scripts.verify_gateway_logs import gateway_groups, role_session

ROOT = Path(__file__).resolve().parents[1]
USERS = ("adjuster", "intern")
PEOPLE = ("developer", "gw-operator", "auditor")
DENIED_CODES = ("AccessDenied", "AccessDeniedException")
RETRIES = Config(retries={"mode": "standard", "max_attempts": 5})


@dataclass(frozen=True)
class Outcome:
    allowed: bool | None  # None: an error, neither allowed nor denied
    detail: str


def allowed(detail: str = "ok") -> Outcome:
    return Outcome(True, detail)


def denied(detail: str) -> Outcome:
    return Outcome(False, detail)


def aws_call(fn) -> Outcome:
    try:
        fn()
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code in DENIED_CODES:
            return denied(code)
        return Outcome(None, f"error: {code} {e.response['Error'].get('Message', '')}".strip())
    return allowed()


def http_outcome(status: int) -> Outcome:
    return allowed(str(status)) if status == 200 else denied(str(status))


def tool_outcome(result: dict) -> Outcome:
    """A tool call is allowed only when tools/call answered with a result that is not an error."""
    body = result["body"]
    if result["status"] != 200:
        return denied(f"{result['step']} {result['status']}")
    if not isinstance(body, dict) or "result" not in body or body["result"].get("isError"):
        error = body.get("error", {}).get("message", "") if isinstance(body, dict) else ""
        return denied(f"{result['step']} refused {error}".strip())
    return allowed("tools/call 200")


# operation -> identity -> (expected allowed, expected detail or None)
MATRIX: dict[str, dict[str, tuple[bool, str | None]]] = {
    "question through the Agent target": {
        "adjuster": (True, "200"), "intern": (False, "403"), "no token": (False, "401"),
    },
    "question through the Agent target with the exchanged token": {
        "adjuster": (False, None), "intern": (False, None),
    },
    "Runtime directly": {
        "adjuster": (False, "401"), "intern": (False, None), "no token": (False, "401"),
    },
    "tool on the tools gateway with the login token": {
        "adjuster": (False, None), "intern": (False, None), "no token": (False, None),
    },
    "token exchange with the login client": {
        "adjuster": (False, "invalid_grant"), "intern": (False, None),
    },
    "exchange client secret": {p: (False, None) for p in (*PEOPLE, "agent role")},
    "agent log group": {
        "developer": (True, None), "gw-operator": (False, None),
        "auditor": (True, None), "agent role": (False, None),
    },
    "agent log group, unmasked": {
        "developer": (False, None), "gw-operator": (False, None),
        "auditor": (True, None), "agent role": (False, None),
    },
    **{f"{kind} gateway log group": {
        "developer": (False, None), "gw-operator": (True, None),
        "auditor": (True, None), "agent role": (False, None),
    } for kind in ("entry", "tools")},
    "vault GetItem": {p: (False, None) for p in (*PEOPLE, "agent role")},
    "vault Scan": {p: (False, None) for p in (*PEOPLE, "agent role")},
    "key GenerateMac": {p: (False, None) for p in (*PEOPLE, "agent role")},
    "Memory ListEvents": {
        "developer": (True, None), "gw-operator": (False, None),
        "auditor": (False, None), "agent role": (False, None),
    },
}  # fmt: skip


def compare(expected: tuple[bool, str | None], got: Outcome) -> bool:
    want, detail = expected
    return got.allowed is want and (detail is None or detail in got.detail)


def preconditions(session, env: str) -> dict:
    """Stack outputs and saved logins; SystemExit with the fixing command when one is missing."""
    outputs = {}
    for part in ("Users", "Vault", "Gateway", "Agent"):
        try:
            outputs[part] = stack_outputs(session, f"PiiToken-{env}-{part}")
        except ClientError:
            raise SystemExit(
                f"stack PiiToken-{env}-{part} missing: make deploy STACK={part}"
            ) from None
    for user in USERS:
        if not (TOKENS / env / f"{user}.json").exists():
            raise SystemExit(f"'{user}' is not logged in: make login ENV={env} USER={user}")
    return outputs


def user_cells(session, account: str, env: str, outputs: dict) -> tuple[dict, str]:
    users, gateway, agent = outputs["Users"], outputs["Gateway"], outputs["Agent"]
    region = session.region_name
    arn = urllib.parse.quote(agent["RuntimeArn"], safe="")
    runtime_url = (f"https://bedrock-agentcore.{region}.amazonaws.com/runtimes/{arn}"
                   "/invocations?qualifier=DEFAULT")  # fmt: skip
    agent_url = f"{gateway['EntryGatewayUrl']}/Agent/invocations"
    tools_url = f"{gateway['ToolsGatewayUrl']}/mcp"
    login = {u: json.loads((TOKENS / env / f"{u}.json").read_text())["access_token"] for u in USERS}
    cells: dict[tuple[str, str], Outcome] = {}
    session_id = str(uuid.uuid4())

    for who, token in (*login.items(), ("no token", None)):
        headers = {SESSION_HEADER: session_id if who == "adjuster" else str(uuid.uuid4())}
        reply = post(agent_url, token, {"prompt": QUESTION, "mode": "scripted"}, headers)
        cells["question through the Agent target", who] = http_outcome(reply["status"])

        try:
            direct = exchanged_token(session, account, env, users, token) if token else None
        except SystemExit as refused:  # the exchange refused: the Runtime is out of reach too
            cells["Runtime directly", who] = denied(str(refused))
            if token:
                cells["question through the Agent target with the exchanged token", who] = (
                    denied(str(refused)))  # fmt: skip
        else:
            reply = post(runtime_url, direct, {"prompt": QUESTION, "mode": "scripted"},
                         {SESSION_HEADER: str(uuid.uuid4())})  # fmt: skip
            cells["Runtime directly", who] = http_outcome(reply["status"])
            if direct:
                reply = post(agent_url, direct, {"prompt": QUESTION, "mode": "scripted"},
                             {SESSION_HEADER: str(uuid.uuid4())})  # fmt: skip
                cells["question through the Agent target with the exchanged token", who] = (
                    http_outcome(reply["status"]))  # fmt: skip

        result = call_tool(tools_url, token, "Claims___get_claim", {"claimId": "CLM-1001"})
        cells["tool on the tools gateway with the login token", who] = tool_outcome(result)

        if token:
            form = {**exchange_form(token, Names(env, "", "", "").audience_internal),
                    "client_id": users["LoginClientId"]}  # fmt: skip
            try:
                _post_form(f"{users['LoginDomain']}/oauth2/token", form)
                cells["token exchange with the login client", who] = allowed()
            except TokenError as e:
                cells["token exchange with the login client", who] = denied(e.code)
    return cells, session_id


def role_cells(session, account: str, env: str, outputs: dict, session_id: str) -> dict:
    users, agent = outputs["Users"], outputs["Agent"]
    key_arn = stack_outputs(session, Names(env, account, session.region_name, "").stack("Keys"))[
        "HmacKeyArn"
    ]
    region = session.region_name
    n = Names(env, account, region, "")
    agent_group = agent["AgentLogGroup"]
    gw_groups = {k.lower(): g for k, g in gateway_groups(session.client("logs"), env).items()}
    table = n.resource("vault")
    memory_id = agent["MemoryId"]
    actors = session.client("bedrock-agentcore").list_actors(memoryId=memory_id)["actorSummaries"]
    if not actors:
        raise SystemExit("no Memory actor after the adjuster's question: check make run first")
    actor = actors[0]["actorId"]

    def checks(s) -> dict:
        logs, ddb = s.client("logs", config=RETRIES), s.client("dynamodb", config=RETRIES)
        return {
            "exchange client secret": lambda: s.client("secretsmanager").get_secret_value(
                SecretId=users["ExchangeSecretArn"]),
            "agent log group": lambda: logs.filter_log_events(logGroupName=agent_group, limit=1),
            "agent log group, unmasked": lambda: logs.filter_log_events(
                logGroupName=agent_group, limit=1, unmask=True),
            **{f"{kind} gateway log group": (
                lambda group=group: logs.filter_log_events(logGroupName=group, limit=1))
               for kind, group in gw_groups.items()},
            "vault GetItem": lambda: ddb.get_item(
                TableName=table, Key={"token": {"S": "NATIONAL_ID_0"}}),
            "vault Scan": lambda: ddb.scan(TableName=table, Limit=1),
            "key GenerateMac": lambda: s.client("kms").generate_mac(
                KeyId=key_arn, Message=b"NATIONAL_ID:0", MacAlgorithm="HMAC_SHA_256"),
            "Memory ListEvents": lambda: s.client("bedrock-agentcore").list_events(
                memoryId=memory_id, actorId=actor, sessionId=session_id),
        }  # fmt: skip

    cells: dict[tuple[str, str], Outcome] = {}
    for person in PEOPLE:
        for operation, call in checks(role_session(session, account, env, person)).items():
            cells[operation, person] = aws_call(call)

    logs_arn = f"arn:aws:logs:{region}:{account}:log-group:"
    resources = {
        "exchange client secret": ("secretsmanager:GetSecretValue", users["ExchangeSecretArn"]),
        "agent log group": ("logs:FilterLogEvents", f"{logs_arn}{agent_group}:*"),
        "agent log group, unmasked": ("logs:Unmask", f"{logs_arn}{agent_group}:*"),
        **{f"{kind} gateway log group": ("logs:FilterLogEvents", f"{logs_arn}{group}:*")
           for kind, group in gw_groups.items()},
        "vault GetItem": ("dynamodb:GetItem", f"arn:aws:dynamodb:{region}:{account}:table/{table}"),
        "vault Scan": ("dynamodb:Scan", f"arn:aws:dynamodb:{region}:{account}:table/{table}"),
        "key GenerateMac": ("kms:GenerateMac", key_arn),
        "Memory ListEvents": (
            "bedrock-agentcore:ListEvents",
            f"arn:aws:bedrock-agentcore:{region}:{account}:memory/{memory_id}"),
    }  # fmt: skip
    runtime_id = agent["RuntimeArn"].rsplit("/", 1)[1]
    control = session.client("bedrock-agentcore-control")
    agent_role = control.get_agent_runtime(agentRuntimeId=runtime_id)["roleArn"]
    iam = session.client("iam")
    for operation, (action, resource) in resources.items():
        result = iam.simulate_principal_policy(
            PolicySourceArn=agent_role, ActionNames=[action], ResourceArns=[resource]
        )["EvaluationResults"][0]["EvalDecision"]
        cells[operation, "agent role"] = allowed(result) if result == "allowed" else denied(result)
    return cells


def main() -> int:
    env = validate_env(os.environ["ENV"])
    session = boto3.Session()
    account = session.client("sts").get_caller_identity()["Account"]
    if account != os.environ["ACCOUNT"]:
        raise SystemExit(f"profile is not in ACCOUNT_{env}; nothing done")
    outputs = preconditions(session, env)

    cells, session_id = user_cells(session, account, env, outputs)
    cells |= role_cells(session, account, env, outputs, session_id)

    rows, mismatches = [], []
    for operation, expected_row in MATRIX.items():
        for who, expected in expected_row.items():
            got = cells[operation, who]
            ok = compare(expected, got)
            rows.append({
                "operation": operation, "identity": who,
                "expected": "allowed" if expected[0] else "denied", "expectedDetail": expected[1],
                "actual": {True: "allowed", False: "denied", None: "error"}[got.allowed],
                "detail": got.detail, "match": ok,
            })  # fmt: skip
            if not ok:
                mismatches.append(f"{operation} / {who}: expected {rows[-1]['expected']}"
                                  f" {expected[1] or ''}, got {got.detail}")  # fmt: skip

    out = ROOT / "results" / "read-access.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps({
        "test": "verify-read-access",
        "time": datetime.now(UTC).isoformat(timespec="seconds"),
        "cells": rows, "mismatches": mismatches,
    }, indent=2, ensure_ascii=False) + "\n")  # fmt: skip
    print(f"{'operation':<42} {'identity':<12} {'expected':<9} {'actual':<9} match  detail")
    for r in rows:
        mark = "yes" if r["match"] else "NO"
        print(f"{r['operation']:<42} {r['identity']:<12} {r['expected']:<9} {r['actual']:<9}"
              f" {mark:<6} {r['detail']}")  # fmt: skip
    print(f"verify-read-access: {out.relative_to(ROOT)}; mismatches: {len(mismatches)}")
    for m in mismatches:
        print(f"  FAIL {m}")
    return 1 if mismatches else 0


if __name__ == "__main__":
    sys.exit(main())
