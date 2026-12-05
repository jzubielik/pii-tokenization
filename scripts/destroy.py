"""Delete stacks of an environment after the operator types the name,
run by make destroy:

  STACK=<part>  only PiiToken-<env>-<part>; CloudFormation refuses while another stack
                imports from it
  no STACK      every stack of the environment, in reverse order of the plan
                (Agent, Gateway, Vault, Users, Masking), then pii-token-<env>-boundary

CloudFormation deletes with the stack's execution role. The bootstrap stays (make unbootstrap).
"""

from __future__ import annotations

import os
import sys

import boto3
from botocore.exceptions import ClientError

from infra.naming import PREFIX, STACK_PARTS, validate_env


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


def main() -> int:
    env = validate_env(os.environ["ENV"])
    session = boto3.Session()
    if session.client("sts").get_caller_identity()["Account"] != os.environ["ACCOUNT"]:
        raise SystemExit(f"profile is not in ACCOUNT_{env}; nothing done")
    cfn = session.client("cloudformation")
    present = [s for s in targets(env, os.environ.get("STACK", "")) if exists(cfn, s)]
    if not present:
        print("destroy: nothing to delete")
        return 0
    print("destroy: deletes " + ", ".join(present))
    confirm = present[0] if len(present) == 1 else f"{PREFIX}-{env}"
    if input(f"Type {confirm} to delete: ").strip() != confirm:
        raise SystemExit("the name did not match; nothing deleted")
    for stack in present:
        delete(cfn, stack)
    print("destroy: done")
    return 0


if __name__ == "__main__":
    sys.exit(main())
