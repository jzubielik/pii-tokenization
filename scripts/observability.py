"""The environment's agent log group, before the first call of the agent.

The Runtime writes /aws/bedrock-agentcore/runtimes/<id>-DEFAULT, a group it creates on its own.
A data protection policy masks only events ingested after it is set, so the group is made here,
right after the deploy: created if missing, the retention of LOG_RETENTION_DAYS in [env.<env>]
like the log groups of the CDK stacks, and their data protection policy.
The account settings (invocation log, Transaction Search) must be in place already: they are
checked, not changed (make account-observability). make deploy runs this after the Agent stack;
make observability runs it alone.
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any

import boto3
from botocore.exceptions import ClientError

from infra.naming import PROJECT, validate_env
from infra.retention import from_environ
from scripts.account_observability import protection_policy, state


def outputs(session: Any, stack: str) -> dict[str, str]:
    found = session.client("cloudformation").describe_stacks(StackName=stack)
    return {o["OutputKey"]: o["OutputValue"] for o in found["Stacks"][0]["Outputs"]}


def agent_log_group(session: Any, env: str) -> str:
    return outputs(session, f"PiiToken-{env}-Agent")["AgentLogGroup"]


def require_account_settings(session: Any) -> None:
    account = state(session)
    if not all(account.values()):
        raise SystemExit(f"account settings missing ({account}): make account-observability first")


def protect_agent_logs(session: Any, env: str) -> None:
    require_account_settings(session)
    logs = session.client("logs")
    group = agent_log_group(session, env)
    key = outputs(session, f"PiiToken-{env}-Masking")["ProjectKeyArn"]
    try:
        logs.create_log_group(
            logGroupName=group, kmsKeyId=key, tags={"project": PROJECT, "env": env}
        )
        print(f"{group}: created with the project key")
    except ClientError as e:
        if e.response["Error"]["Code"] != "ResourceAlreadyExistsException":
            raise
        # The Runtime may create its group first; the key then covers events from now on.
        logs.associate_kms_key(logGroupName=group, kmsKeyId=key)
        print(f"{group}: exists; project key associated")
    days = from_environ(os.environ).log_retention_days
    logs.put_retention_policy(logGroupName=group, retentionInDays=days)
    logs.put_data_protection_policy(
        logGroupIdentifier=group, policyDocument=json.dumps(protection_policy())
    )
    policy = logs.get_data_protection_policy(logGroupIdentifier=group)
    [audit, _] = json.loads(policy["policyDocument"])["Statement"]
    identifiers = [i.rsplit("/", 1)[-1] for i in audit["DataIdentifier"]]
    print(f"{group}: retention {days} days; data protection {identifiers}")
    print(
        "account settings: the invocation log is this project's; trace segments go to "
        "CloudWatch Logs"
    )
    require_span_delivery(logs, group)


SPAN_SERVICE = "xray.amazonaws.com"
SPAN_ACTIONS = {"logs:PutLogEvents", "logs:*", "*"}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


def _xray_puts(statement: dict[str, Any], group_arn: str) -> bool:
    """Whether a statement is about X-Ray writing log events into this group."""
    principal = statement.get("Principal")
    services = _as_list(principal.get("Service", [])) if isinstance(principal, dict) else []
    resources = set(_as_list(statement.get("Resource", [])))
    return (
        SPAN_SERVICE in services
        and bool(SPAN_ACTIONS & set(_as_list(statement.get("Action", []))))
        and bool(resources & {group_arn, f"{group_arn}:*", "*"})
    )


def delivers_spans(documents: list[dict[str, Any]], group_arn: str) -> bool:
    """An Allow for X-Ray to put log events into the group, and no Deny of it. Measured
    2026-12-11 on a new Runtime: one statement, Principal Service xray.amazonaws.com, Action
    logs:PutLogEvents, Resource <group ARN>:*, conditions on the source account and X-Ray."""
    statements = [s for d in documents for s in _as_list(d.get("Statement", []))]
    matching = [s for s in statements if _xray_puts(s, group_arn)]
    return any(s.get("Effect") == "Allow" for s in matching) and not any(
        s.get("Effect") == "Deny" for s in matching
    )


def require_span_delivery(logs: Any, group: str) -> None:
    # AgentCore grants X-Ray delivery into the agent's group with a resource policy on it, set
    # once, when the Runtime is created. Without that grant the spans go to aws/spans, outside
    # the group's key, retention and data protection: any other policy on the group does not
    # count.
    found = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
    [arn] = [g["logGroupArn"] for g in found if g["logGroupName"] == group]
    policies = logs.describe_resource_policies(policyScope="RESOURCE", resourceArn=arn)
    documents = [json.loads(p["policyDocument"]) for p in policies["resourcePolicies"]]
    if not delivers_spans(documents, arn):
        raise SystemExit(
            f"{group}: no resource policy lets X-Ray put log events into it, so the agent's "
            "spans go to aws/spans; the Runtime must be created again (docs/runbook.md, "
            "Troubleshoot)"
        )
    print(f"{group}: X-Ray may put log events into it; spans are delivered into this group")


def main() -> int:
    env = validate_env(os.environ["ENV"])
    session = boto3.Session()
    if session.client("sts").get_caller_identity()["Account"] != os.environ["ACCOUNT"]:
        raise SystemExit(f"profile is not in ACCOUNT of [env.{env}] (local.toml); nothing done")
    protect_agent_logs(session, env)
    return 0


if __name__ == "__main__":
    sys.exit(main())
