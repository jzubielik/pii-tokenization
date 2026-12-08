"""Delete stacks of an environment after the operator types the name,
run by make destroy:

  STACK=<part>  only PiiToken-<env>-<part>; CloudFormation refuses while another stack
                imports from it
  no STACK      every stack of the environment, in reverse order of the plan
                (Agent, Gateway, Vault, Users, Masking, Keys)

CloudFormation deletes with the stack's execution role. The bootstrap stays (make unbootstrap).
The data is retained (DeletionPolicy Retain): the vault, HMAC and Memory keys, the vault
table, the user pool with its group and Memory; a pull request's environment (pr-<n>) deletes
them with its stacks. PURGE=1 (whole environment only) then deletes the retained ones with the
caller's credentials, found by their project and env tags, also when an earlier destroy left
them behind. In the prod release stage the Keys stack and the keys are left out: only the key
administrator manages them (make keys-destroy).
After the Agent stack, the Runtime's log groups go too: the Runtime creates them on its own,
outside CloudFormation, one per Runtime id, so every redeploy would leave one behind.
Keys are only scheduled for deletion (7 days), and make verify-destroyed accepts a key in
PendingDeletion.
"""

from __future__ import annotations

import os
import sys

import boto3
from botocore.exceptions import ClientError

from infra.naming import PREFIX, PROJECT, STACK_PARTS, Names, validate_env

RUNTIME_LOGS = "/aws/bedrock-agentcore/runtimes/"


def confirmed(expected: str, given: str, interactive: bool) -> str:
    """The name the operator confirmed: typed at a terminal, or CONFIRM=<name> without one
    (CI). Without either, nothing."""
    if given:
        return given.strip()
    if interactive:
        return input(f"Type {expected} to delete: ").strip()
    return ""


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


def keys_are_the_key_admins(env: str) -> bool:
    """On an account in the prod release stage (BOOTSTRAP_RELEASE_STAGE_<account>) the Keys
    stack and its keys belong to the key administrator: make keys creates them, make
    keys-destroy deletes them (scripts/keys.py)."""
    return os.environ.get("BOOTSTRAP_RELEASE_STAGE") == "prod"


def targets(env: str, part: str) -> list[str]:
    parts = [p for p in STACK_PARTS if not (p == "Keys" and keys_are_the_key_admins(env))]
    if part:
        if part not in parts:
            raise SystemExit(f"STACK must be one of {', '.join(parts)}")
        return [f"PiiToken-{env}-{part}"]
    return [f"PiiToken-{env}-{p}" for p in reversed(parts)]


# Resources kept by DeletionPolicy Retain (infra/stacks), by
# the service and resource type of their ARN.
RETAINED = {
    ("kms", "key"): "key",
    ("dynamodb", "table"): "table",
    ("cognito-idp", "userpool"): "user pool",
    ("bedrock-agentcore", "memory"): "memory",
}


def purge_targets(arns: list[str]) -> list[tuple[str, str]]:
    """(kind, id) of the retained resources among the ARNs, in the order given."""
    found = []
    for arn in arns:
        service, resource = arn.split(":", 5)[2], arn.split(":", 5)[5]
        kind, _, ident = resource.partition("/")
        if (service, kind) in RETAINED:
            found.append((RETAINED[service, kind], ident))
    return found


def runtime_log_prefix(env: str) -> str:
    return f"{RUNTIME_LOGS}{Names(env, '', '', '').runtime}-"


def runtime_log_groups(logs, env: str) -> list[str]:
    prefix = runtime_log_prefix(env)
    return [
        g["logGroupName"]
        for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=prefix)
        for g in page["logGroups"]
    ]


def retained(session, env: str) -> list[tuple[str, str]]:
    """Retained resources of the environment still in the account, found by their tags: what a
    destroy just left behind and what an earlier destroy without PURGE left. Keys already in
    PendingDeletion are skipped, and in the prod release stage every key (make keys-destroy)."""
    tagging, kms = session.client("resourcegroupstaggingapi"), session.client("kms")
    arns = [
        r["ResourceARN"]
        for page in tagging.get_paginator("get_resources").paginate(
            TagFilters=[{"Key": "project", "Values": [PROJECT]}, {"Key": "env", "Values": [env]}]
        )
        for r in page["ResourceTagMappingList"]
    ]
    found = []
    for kind, ident in purge_targets(arns):
        if kind == "key" and keys_are_the_key_admins(env):
            continue
        if kind == "key":
            try:
                state = kms.describe_key(KeyId=ident)["KeyMetadata"]["KeyState"]
            except kms.exceptions.NotFoundException:
                continue
            if state == "PendingDeletion":
                continue
        found.append((kind, ident))
    return found


GONE = ("NotFoundException", "ResourceNotFoundException", "NotFound")


def purge(session, kind: str, ident: str) -> None:
    """Deletes one retained resource; deletion protection is switched off first. The tagging
    index still lists resources deleted earlier for a while: those are skipped."""
    print(f"--- {kind} {ident}", flush=True)
    try:
        _purge(session, kind, ident)
    except ClientError as e:
        if not e.response["Error"]["Code"].endswith(GONE):
            raise
        print(f"{kind} {ident}: already gone")


def _purge(session, kind: str, ident: str) -> None:
    if kind == "key":
        session.client("kms").schedule_key_deletion(KeyId=ident, PendingWindowInDays=7)
    elif kind == "table":
        ddb = session.client("dynamodb")
        ddb.update_table(TableName=ident, DeletionProtectionEnabled=False)
        ddb.get_waiter("table_exists").wait(TableName=ident)
        ddb.delete_table(TableName=ident)
    elif kind == "user pool":
        idp = session.client("cognito-idp")
        idp.update_user_pool(UserPoolId=ident, DeletionProtection="INACTIVE")
        idp.delete_user_pool(UserPoolId=ident)
    elif kind == "memory":
        session.client("bedrock-agentcore-control").delete_memory(memoryId=ident)


def main() -> int:
    env = validate_env(os.environ["ENV"])
    session = boto3.Session()
    if session.client("sts").get_caller_identity()["Account"] != os.environ["ACCOUNT"]:
        raise SystemExit(f"profile is not in ACCOUNT_{env}; nothing done")
    cfn, logs = session.client("cloudformation"), session.client("logs")
    part = os.environ.get("STACK", "")
    purging = os.environ.get("PURGE") == "1"
    if purging and part:
        raise SystemExit("PURGE=1 deletes the whole environment's data; run it without STACK")
    stacks = targets(env, part)
    present = [s for s in stacks if exists(cfn, s)]
    groups = runtime_log_groups(logs, env) if f"PiiToken-{env}-Agent" in stacks else []
    if not present and not groups and not purging:
        print("destroy: nothing to delete")
        return 0
    if present or groups:
        print("destroy: deletes " + ", ".join(present + groups))
    admins_keys = keys_are_the_key_admins(env)
    keys = "" if admins_keys else "keys (7 days PendingDeletion), "
    if purging:
        print(f"destroy: PURGE=1 also deletes the retained data: {keys}the vault table, "
              "the user pool and Memory")  # fmt: skip
    else:
        print(f"destroy: keeps the data ({keys}vault table, user pool, Memory); PURGE=1 deletes it")
    if admins_keys:
        print(f"destroy: the Keys stack and keys are the key administrator's: "
              f"make keys-destroy ENV={env}")  # fmt: skip
    single = len(present) == 1 and not groups and not purging
    confirm = present[0] if single else f"{PREFIX}-{env}"
    if confirmed(confirm, os.environ.get("CONFIRM", ""), sys.stdin.isatty()) != confirm:
        raise SystemExit("the name did not match; nothing deleted")
    for stack in present:
        delete(cfn, stack)
    for group in groups:
        print(f"--- {group}", flush=True)
        logs.delete_log_group(logGroupName=group)
    if purging:
        for kind, ident in retained(session, env):
            purge(session, kind, ident)
    print("destroy: done")
    return 0


if __name__ == "__main__":
    sys.exit(main())
