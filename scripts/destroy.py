"""Delete stacks of an environment after the operator types the name,
run by make destroy:

  STACK=<part>  only PiiToken-<env>-<part>; CloudFormation refuses while another stack
                imports from it
  no STACK      every stack of the environment, in reverse order of the plan
                (Agent, Gateway, Vault, Users, Masking), then pii-token-<env>-vault-key
                (vault key: deletion scheduled, 7 days; interceptor role) and
                pii-token-<env>-boundary

CloudFormation deletes with the stack's execution role. The bootstrap stays (make unbootstrap).
After the Agent stack, the Runtime's log groups go too: the Runtime creates them on its own,
outside CloudFormation, one per Runtime id, so every redeploy would leave one behind.
The HMAC key is part of the Vault stack: CloudFormation only schedules its deletion (7 days,
VaultStack), and make verify-clean accepts a key in PendingDeletion.
"""

from __future__ import annotations

import os
import sys

import boto3
from botocore.exceptions import ClientError

from infra.naming import PREFIX, STACK_PARTS, Names, validate_env

RUNTIME_LOGS = "/aws/bedrock-agentcore/runtimes/"


def exists(cfn, stack: str) -> bool:
    try:
        cfn.describe_stacks(StackName=stack)
    except ClientError as e:
        if "does not exist" in str(e):
            return False
        raise
    return True


def delete(cfn, stack: str) -> None:
    print(f"--- {stack}", flush=True)
    cfn.delete_stack(StackName=stack)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 10, "MaxAttempts": 180}
    )


def targets(env: str, part: str) -> list[str]:
    if part:
        if part not in STACK_PARTS:
            raise SystemExit(f"STACK must be one of {', '.join(STACK_PARTS)}")
        return [f"PiiToken-{env}-{part}"]
    stacks = [f"PiiToken-{env}-{p}" for p in reversed(STACK_PARTS)]
    return stacks + [f"{PREFIX}-{env}-vault-key", f"{PREFIX}-{env}-boundary"]


def runtime_log_prefix(env: str) -> str:
    return f"{RUNTIME_LOGS}{Names(env, '', '', '').runtime}-"


def runtime_log_groups(logs, env: str) -> list[str]:
    prefix = runtime_log_prefix(env)
    return [
        g["logGroupName"]
        for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=prefix)
        for g in page["logGroups"]
    ]


def main() -> int:
    env = validate_env(os.environ["ENV"])
    session = boto3.Session()
    if session.client("sts").get_caller_identity()["Account"] != os.environ["ACCOUNT"]:
        raise SystemExit(f"profile is not in ACCOUNT_{env}; nothing done")
    cfn, logs = session.client("cloudformation"), session.client("logs")
    stacks = targets(env, os.environ.get("STACK", ""))
    present = [s for s in stacks if exists(cfn, s)]
    groups = runtime_log_groups(logs, env) if f"PiiToken-{env}-Agent" in stacks else []
    if not present and not groups:
        print("destroy: nothing to delete")
        return 0
    print("destroy: deletes " + ", ".join(present + groups))
    single = len(present) == 1 and not groups
    confirm = present[0] if single else f"{PREFIX}-{env}"
    if input(f"Type {confirm} to delete: ").strip() != confirm:
        raise SystemExit("the name did not match; nothing deleted")
    for stack in present:
        delete(cfn, stack)
    for group in groups:
        print(f"--- {group}", flush=True)
        logs.delete_log_group(logGroupName=group)
    print("destroy: done")
    return 0


if __name__ == "__main__":
    sys.exit(main())
