"""Adopt the data resources an earlier make destroy retained (DeletionPolicy Retain) into new
stacks, in two runs with two identities:

  plan   make import-plan ENV=<env>, the account's admin profile: finds the retained resources
         by their project and env tags (a search of the whole account, which the pipeline may
         not do), checks they exist, and writes state/import/<env>.json: the keys by their
         logical ids in the Keys stack, and the cdk import mapping of the Users, Vault and Agent
         stacks (user pool and its group, vault table and register of erasures,
         Memory). It changes nothing.
  apply  make import ENV=<env>, the pipeline: reads the plan and imports, through the CDK
         deploy role and the CloudFormation execution role:
         1. the keys into PiiToken-<env>-Keys, an IMPORT change set; in the prod release stage
            the key administrator does it instead (make keys, scripts/keys.py);
         2. the Keys and Masking stacks deployed: the tokenizer, restorer and eraser roles and
            the key policies naming them, and the project key;
         3. cdk import of the Users, Vault and Agent stacks with the plan's mapping: cdk keeps
            only the mapped resources in the template (aws-cdk-rfcs 0052).
         make deploy then adds the rest of each stack.

The keys' import template carries a minimal policy (the key administrator): an import only
reads the key, it writes no property, and the roles named in the key's current policy
are gone. The next deploy (make keys in prod) writes the full policy. A stack that already
exists is left alone.
"""

from __future__ import annotations

import json
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import boto3
from botocore.exceptions import ClientError

from infra.naming import BOOTSTRAP_QUALIFIER, KEY_ADMIN_ROLE, PROJECT, ROLE_PATH, Names
from scripts.deploy import (
    ROOT,
    deploy,
    environment,
    run,
    stack_exists,
    synth,
)

# Retained type -> (CDK stack part, identifier property of the import, value from the ARN).
CDK_IMPORTS: dict[str, tuple[str, str, Callable[[str], str]]] = {
    "AWS::DynamoDB::GlobalTable": ("Vault", "TableName", lambda arn: arn.split("/", 1)[1]),
    "AWS::Cognito::UserPool": ("Users", "UserPoolId", lambda arn: arn.split("/", 1)[1]),
    "AWS::BedrockAgentCore::Memory": ("Agent", "MemoryArn", lambda arn: arn),
}
ARN_TYPES = {
    ("dynamodb", "table"): "AWS::DynamoDB::GlobalTable",
    ("cognito-idp", "userpool"): "AWS::Cognito::UserPool",
    ("bedrock-agentcore", "memory"): "AWS::BedrockAgentCore::Memory",
    ("kms", "key"): "AWS::KMS::Key",
}
IMPORT_CHANGE_SET = "pii-token-import"


def plan_path(env: str) -> Path:
    return ROOT / "state" / "import" / f"{env}.json"


def arn_type(arn: str) -> str | None:
    service, resource = arn.split(":", 5)[2], arn.split(":", 5)[5]
    return ARN_TYPES.get((service, resource.partition("/")[0]))


def cdk_mappings(
    templates: dict[str, dict[str, Any]], arns: list[str]
) -> dict[str, dict[str, Any]]:
    """{stack: {logical id: {identifier: value}}} for the retained resources among the ARNs, by
    the resource of their type in the synthesized stack whose identifier property has the same
    value, or the one resource of their type when the template does not name it."""
    mappings: dict[str, dict[str, Any]] = {}
    for arn in arns:
        kind = arn_type(arn)
        if kind is None or kind not in CDK_IMPORTS:
            continue
        part, key, value = CDK_IMPORTS[kind]
        stack = next(s for s in templates if s.endswith(f"-{part}"))
        typed = {k: r for k, r in templates[stack]["Resources"].items() if r["Type"] == kind}
        named = [k for k, r in typed.items() if r.get("Properties", {}).get(key) == value(arn)]
        if not named and len(typed) == 1:
            named = list(typed)
        if len(named) != 1:
            raise SystemExit(f"{arn}: no single {kind} of {stack} matches it; nothing done")
        (logical,) = named
        found = mappings.setdefault(stack, {})
        if logical in found:
            raise SystemExit(f"two retained {kind} for {stack}: delete one (make destroy PURGE=1)")
        found[logical] = {key: value(arn)}
    return mappings


def group_mappings(
    users: dict[str, Any], pool_id: str, existing: list[str]
) -> dict[str, dict[str, Any]]:
    """Groups of the Users template that exist in the adopted pool. Cognito groups have no tags,
    so they are found in the pool by the names the template gives them."""
    return {
        logical: {"UserPoolId": pool_id, "GroupName": r["Properties"]["GroupName"]}
        for logical, r in users["Resources"].items()
        if r["Type"] == "AWS::Cognito::UserPoolGroup" and r["Properties"]["GroupName"] in existing
    }


def key_logical_ids(keys_template: dict[str, Any]) -> dict[str, str]:
    """{construct id in KeysStack: logical id in its synthesized template} of the keys."""
    found = {}
    for logical, r in keys_template["Resources"].items():
        if r["Type"] != "AWS::KMS::Key":
            continue
        name = next(c for c in ("VaultKey", "HmacKey", "MemoryKey") if logical.startswith(c))
        found[name] = logical
    return found


def key_imports(keys: list[tuple[str, str, str]]) -> dict[str, str]:
    """{construct id in KeysStack: key id} from (key id, key spec, description) of the
    enabled keys: the HMAC key by its spec, the Memory key by its description."""
    found: dict[str, str] = {}
    for key, spec, description in keys:
        if spec == "HMAC_256":
            name = "HmacKey"
        elif "memory" in description.lower():
            name = "MemoryKey"
        else:
            name = "VaultKey"
        if name in found:
            raise SystemExit(f"two retained keys for {name}: {found[name]}, {key}")
        found[name] = key
    return found


def exists(session: Any, arn: str) -> bool:
    kind, ident = arn_type(arn), arn.split("/", 1)[1]
    try:
        if kind == "AWS::KMS::Key":
            state = session.client("kms").describe_key(KeyId=ident)["KeyMetadata"]["KeyState"]
            return bool(state == "Enabled")
        if kind == "AWS::DynamoDB::GlobalTable":
            session.client("dynamodb").describe_table(TableName=ident)
        elif kind == "AWS::Cognito::UserPool":
            session.client("cognito-idp").describe_user_pool(UserPoolId=ident)
        elif kind == "AWS::BedrockAgentCore::Memory":
            memory = session.client("bedrock-agentcore-control").get_memory(memoryId=ident)
            return bool(memory["memory"]["status"] != "DELETING")
    except ClientError as e:
        if "NotFound" in e.response["Error"]["Code"]:
            return False
        raise
    return True


def retained_resources(session: Any, env: str) -> list[str]:
    """ARNs of the environment's retained resources that exist."""
    tagging = session.client("resourcegroupstaggingapi")
    arns = [
        r["ResourceARN"]
        for page in tagging.get_paginator("get_resources").paginate(
            TagFilters=[{"Key": "project", "Values": [PROJECT]}, {"Key": "env", "Values": [env]}]
        )
        for r in page["ResourceTagMappingList"]
    ]
    return [a for a in arns if arn_type(a) and exists(session, a)]


def owners(n: Names, arn: str) -> str:
    """The stack a retained resource belongs to."""
    kind = arn_type(arn)
    if kind is None:
        raise KeyError(arn)
    return n.stack("Keys") if kind == "AWS::KMS::Key" else n.stack(CDK_IMPORTS[kind][0])


def make_plan(session: Any, n: Names) -> dict[str, Any]:
    """The import plan from what the account holds now (admin profile)."""
    cfn = session.client("cloudformation")
    left = [a for a in retained_resources(session, n.env) if not stack_exists(cfn, owners(n, a))]
    with tempfile.TemporaryDirectory() as out:
        synth(session, n, out)
        templates = {p.name.removesuffix(".template.json"): json.loads(p.read_text())
                     for p in Path(out).glob("PiiToken-*.template.json")}  # fmt: skip
    kms = session.client("kms")
    meta = [kms.describe_key(KeyId=a)["KeyMetadata"]
            for a in left if arn_type(a) == "AWS::KMS::Key"]  # fmt: skip
    found = key_imports([(m["KeyId"], m["KeySpec"], m.get("Description", "")) for m in meta])
    ids = key_logical_ids(templates[n.stack("Keys")])
    keys = {ids[name]: {"KeyId": key, "Hmac": name == "HmacKey"} for name, key in found.items()}
    mappings = cdk_mappings(templates, left)
    users = n.stack("Users")
    pools = [m["UserPoolId"] for m in mappings.get(users, {}).values() if "UserPoolId" in m]
    if pools:
        groups = session.client("cognito-idp").list_groups(UserPoolId=pools[0])["Groups"]
        mappings[users] |= group_mappings(
            templates[users], pools[0], [g["GroupName"] for g in groups]
        )
    return {"env": n.env, "keys": keys, "stacks": mappings}


def import_template(n: Names, keys: dict[str, Any]) -> dict[str, Any]:
    """The keys with a minimal policy: the key administrator. An import writes no property."""
    admin = f"arn:aws:iam::{n.account}:role{ROLE_PATH}{KEY_ADMIN_ROLE}"
    policy = {"Version": "2012-10-17", "Statement": [{
        "Sid": "KeyAdmin", "Effect": "Allow", "Principal": {"AWS": admin},
        "Action": "kms:*", "Resource": "*"}]}  # fmt: skip
    resources = {}
    for logical, key in keys.items():
        props: dict[str, Any] = {"KeyPolicy": policy}
        if key["Hmac"]:
            props |= {"KeySpec": "HMAC_256", "KeyUsage": "GENERATE_VERIFY_MAC"}
        resources[logical] = {"Type": "AWS::KMS::Key", "DeletionPolicy": "Retain",
                              "UpdateReplacePolicy": "Retain", "Properties": props}  # fmt: skip
    return {"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources}


def import_keys(cfn: Any, n: Names, keys: dict[str, Any], role_arn: str | None) -> None:
    """An IMPORT change set of the keys into the Keys stack. role_arn: the CloudFormation
    execution role (the pipeline, through the CDK deploy role); None: the caller's own
    credentials (the key administrator, make keys)."""
    stack = n.stack("Keys")
    print(f"--- {stack}: import {', '.join(f'{k} {v["KeyId"]}' for k, v in keys.items())}")
    cfn.create_change_set(
        StackName=stack,
        ChangeSetName=IMPORT_CHANGE_SET,
        # An import may only add resources: no stack tags (the following deploy adds them).
        ChangeSetType="IMPORT",
        TemplateBody=json.dumps(import_template(n, keys)),
        ResourcesToImport=[
            {
                "ResourceType": "AWS::KMS::Key",
                "LogicalResourceId": logical,
                "ResourceIdentifier": {"KeyId": key["KeyId"]},
            }  # fmt: skip
            for logical, key in keys.items()
        ],
        **({"RoleARN": role_arn} if role_arn else {}),
    )
    cfn.get_waiter("change_set_create_complete").wait(
        StackName=stack, ChangeSetName=IMPORT_CHANGE_SET, WaiterConfig={"Delay": 5}
    )
    cfn.execute_change_set(StackName=stack, ChangeSetName=IMPORT_CHANGE_SET)
    cfn.get_waiter("stack_import_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 10, "MaxAttempts": 180}
    )


def cdk_role(n: Names, role: str) -> str:
    return (f"arn:aws:iam::{n.account}:role/cdk-{BOOTSTRAP_QUALIFIER}-{role}-role-"
            f"{n.account}-{n.region}")  # fmt: skip


def deploy_role_session(session: Any, n: Names) -> Any:
    """The CDK deploy role, as cdk itself assumes it: the pipeline creates change sets only
    through it (infra/bootstrap_template.py)."""
    creds = session.client("sts").assume_role(
        RoleArn=cdk_role(n, "deploy"), RoleSessionName="pii-token-import"
    )["Credentials"]
    return boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
        region_name=n.region,
    )


def read_plan(env: str) -> dict[str, Any]:
    path = plan_path(env)
    if not path.exists():
        raise SystemExit(f"{path.relative_to(ROOT)} is missing: make import-plan ENV={env} first")
    plan: dict[str, Any] = json.loads(path.read_text())
    return plan


def apply(session: Any, n: Names) -> None:
    plan = read_plan(n.env)
    cfn = session.client("cloudformation")
    keys_stack = n.stack("Keys")
    if plan["keys"] and not stack_exists(cfn, keys_stack):
        if n.release_stage == "prod":
            raise SystemExit(f"the keys of {n.env} are the key administrator's: make keys "
                             f"ENV={n.env} imports them, then make import again")  # fmt: skip
        deploy_cfn = deploy_role_session(session, n).client("cloudformation")
        import_keys(deploy_cfn, n, plan["keys"], cdk_role(n, "cfn-exec"))
    # The Keys stack (the tokenizer, restorer and eraser roles, the key policies naming them)
    # and Masking (the project key) before any cdk import; stacks without changes are left as
    # they are.
    deploy(session, ["Keys", "Masking"], require_approval="never")
    stacks = {s: m for s, m in plan["stacks"].items() if not stack_exists(cfn, s)}
    if not stacks:
        print("import: the data stacks exist; nothing to import")
        return
    with tempfile.TemporaryDirectory() as out:
        synth(session, n, out)
        for stack, mapping in stacks.items():
            print(f"--- {stack}: import {mapping}")
            path = Path(out) / f"{stack}.mapping.json"
            path.write_text(json.dumps(mapping))
            run(["cdk", "import", stack, "--app", out, "--resource-mapping", str(path),
                 "--no-notices", "--change-set-name", IMPORT_CHANGE_SET], cwd=ROOT)  # fmt: skip
    print(f"import: done; run make deploy ENV={n.env} to add the rest of each stack")


def main(argv: list[str] | None = None) -> int:
    (command,) = argv or sys.argv[1:]
    session = boto3.Session()
    _, n = environment(session)
    if command == "plan":
        plan = make_plan(session, n)
        path = plan_path(n.env)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(plan, indent=2) + "\n")
        print(f"import-plan: {len(plan['keys'])} keys, stacks {sorted(plan['stacks'])}; "
              f"written to {path.relative_to(ROOT)}")  # fmt: skip
    elif command == "apply":
        apply(session, n)
    else:
        raise SystemExit(f"unknown command {command}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
