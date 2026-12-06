"""Delete stacks of an environment after the operator types the name,
run by make destroy:

  STACK=<part>  only PiiToken-<env>-<part>; CloudFormation refuses while another stack
                imports from it
  no STACK      every stack of the environment, in reverse order of the plan
                (Agent, Gateway, Vault, Users, Masking), then pii-token-<env>-boundary

CloudFormation deletes with the stack's execution role. The bootstrap stays (make unbootstrap).
After the Agent stack, the Runtime's log groups go too: the Runtime creates them on its own,
outside CloudFormation, one per Runtime id, so every redeploy would leave one behind.
Without STACK the HMAC key parameter goes last (make key, outside CDK); the vault is gone by
then, so no token can be read again anyway.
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
    return [f"PiiToken-{env}-{p}" for p in reversed(STACK_PARTS)] + [f"{PREFIX}-{env}-boundary"]


def runtime_log_prefix(env: str) -> str:
    return f"{RUNTIME_LOGS}{Names(env, '', '', '').runtime}-"


def runtime_log_groups(logs, env: str) -> list[str]:
    prefix = runtime_log_prefix(env)
    return [
        g["logGroupName"]
        for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=prefix)
        for g in page["logGroups"]
    ]


def key_parameter(ssm, env: str) -> str | None:
    """The HMAC key (make key, outside CDK), when it exists."""
    name = Names(env, "", "", "").key_parameter
    try:
        ssm.get_parameter(Name=name)
    except ClientError as e:
        if e.response["Error"]["Code"] == "ParameterNotFound":
            return None
        raise
    return name


def main() -> int:
    env = validate_env(os.environ["ENV"])
    session = boto3.Session()
    if session.client("sts").get_caller_identity()["Account"] != os.environ["ACCOUNT"]:
        raise SystemExit(f"profile is not in ACCOUNT_{env}; nothing done")
    cfn, logs = session.client("cloudformation"), session.client("logs")
    stacks = targets(env, os.environ.get("STACK", ""))
    present = [s for s in stacks if exists(cfn, s)]
    groups = runtime_log_groups(logs, env) if f"PiiToken-{env}-Agent" in stacks else []
    ssm = session.client("ssm")
    key = key_parameter(ssm, env) if not os.environ.get("STACK") else None
    if not present and not groups and not key:
        print("destroy: nothing to delete")
        return 0
    print("destroy: deletes " + ", ".join(present + groups + ([key] if key else [])))
    single = len(present) == 1 and not groups and not key
    confirm = present[0] if single else f"{PREFIX}-{env}"
    if input(f"Type {confirm} to delete: ").strip() != confirm:
        raise SystemExit("the name did not match; nothing deleted")
    for stack in present:
        delete(cfn, stack)
    for group in groups:
        print(f"--- {group}", flush=True)
        logs.delete_log_group(logGroupName=group)
    if key:
        print(f"--- {key}", flush=True)
        ssm.delete_parameter(Name=key)
    print("destroy: done")
    return 0


if __name__ == "__main__":
    sys.exit(main())
