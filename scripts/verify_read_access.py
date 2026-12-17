"""Who can do what: the access matrix that acceptance/test_access.py measures.

Every cell of the matrix is one real call, compared with the expected outcome:
- users (adjuster, intern, no token): the entry gateway with the saved login (make login) and
  with the exchanged token, the Runtime with the exchanged token, the tools gateway with the
  login token, and the token endpoint; a refusal is the HTTP status or OAuth error;
- people's roles (developer, gw-operator, auditor): sts:AssumeRole, then one read-only call;
  AccessDenied is a refusal;
- the agent's role: iam simulate-principal-policy, since a service role cannot be assumed.

The adjuster's question runs first: its session is the one ListEvents reads.

Outcomes: allowed, denied, or an error (any other AWS error), which is recorded in the cell
and fails its test; the other cells still run. Missing preconditions (stacks, logins) are a
SystemExit before any call, with the command that fixes them.
"""

from __future__ import annotations

import json
import urllib.parse
import uuid
from dataclasses import dataclass
from typing import Any

from botocore.config import Config
from botocore.exceptions import ClientError

from infra.naming import AUDITED_FUNCTIONS, Names
from scripts.auth import TokenError, _post_form
from scripts.exchange import exchange_form, exchanged_token
from scripts.flow import QUESTION
from scripts.mcp_call import TOKENS, call_tool, post, stack_outputs
from scripts.run import SESSION_HEADER
from scripts.verify_gateway_logs import gateway_groups, role_session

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


def aws_call(fn: Any) -> Outcome:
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


def tool_outcome(result: dict[str, Any]) -> Outcome:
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
    # The audit record (runbook, Find who received a record), which its reader searches unmasked.
    **{f"{function} function log group, unmasked": {
        "developer": (False, None), "gw-operator": (False, None),
        "auditor": (True, None), "agent role": (False, None),
    } for function in AUDITED_FUNCTIONS},
    "vault GetItem": {p: (False, None) for p in (*PEOPLE, "agent role")},
    "vault Scan": {p: (False, None) for p in (*PEOPLE, "agent role")},
    "key GenerateMac": {p: (False, None) for p in (*PEOPLE, "agent role")},
    "Memory ListEvents": {
        "developer": (True, None), "gw-operator": (False, None),
        "auditor": (False, None), "agent role": (True, None),
    },
}  # fmt: skip


def compare(expected: tuple[bool, str | None], got: Outcome) -> bool:
    want, detail = expected
    return got.allowed is want and (detail is None or detail in got.detail)


def preconditions(session: Any, env: str) -> dict[str, Any]:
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


def user_cells(
    session: Any, account: str, env: str, outputs: dict[str, Any]
) -> tuple[dict[tuple[str, str], Outcome], str]:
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


def role_cells(
    session: Any, account: str, env: str, outputs: dict[str, Any], session_id: str
) -> dict[tuple[str, str], Outcome]:
    users, agent = outputs["Users"], outputs["Agent"]
    key_arn = stack_outputs(session, Names(env, account, session.region_name, "").stack("Keys"))[
        "HmacKeyArn"
    ]
    region = session.region_name
    n = Names(env, account, region, "")
    agent_group = agent["AgentLogGroup"]
    gw_groups = {k.lower(): g for k, g in gateway_groups(session.client("logs"), env).items()}
    function_groups = {f: f"/aws/lambda/{n.resource(f)}" for f in AUDITED_FUNCTIONS}
    table = n.resource("vault")
    memory_id = agent["MemoryId"]
    actors = session.client("bedrock-agentcore").list_actors(memoryId=memory_id)["actorSummaries"]
    if not actors:
        raise SystemExit("no Memory actor after the adjuster's question: check make run first")
    actor = actors[0]["actorId"]

    def checks(s: Any) -> dict[str, Any]:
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
            **{f"{function} function log group, unmasked": (
                lambda group=group: logs.filter_log_events(
                    logGroupName=group, limit=1, unmask=True))
               for function, group in function_groups.items()},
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
        **{f"{function} function log group, unmasked": (
            "logs:FilterLogEvents", f"{logs_arn}{group}:*")
           for function, group in function_groups.items()},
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
