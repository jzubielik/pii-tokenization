"""Adopt the data resources an earlier make destroy retained (DeletionPolicy Retain) into new
stacks, run by make import; make deploy then adds everything else.

CloudFormation imports a resource only in a change set that adds nothing else, so:
1. pii-token-<env>-vault-key: an IMPORT change set of the two keys. Their template carries the
   key policy KMS holds now: the old interceptor role is gone, and a policy naming it would not
   validate. The following deploy creates the new role and writes the policies again;
2. make deploy STACK=Masking, which also deploys the boundary and the key stack: the CDK stacks
   import the keys' exports, and the Masking stack holds the project key;
3. cdk import of the Users, Vault and Agent stacks with a resource mapping (user pool, vault
   table, Memory): cdk keeps only the mapped resources in the template, the next deploy adds
   the rest (aws-cdk-rfcs 0052, "Resource importing support").
A stack that already exists is left alone. Resources are found by their project and env tags
and checked to exist: the tagging index lists deleted resources for a while.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

from infra.naming import PROJECT, Names, validate_env
from scripts.deploy import (
    ROOT,
    deploy,
    environment,
    guardrail_version,
    run,
    stack_exists,
    synth,
)

# Retained type -> (CDK stack part, identifier property of the import, value from the ARN).
CDK_IMPORTS = {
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


def arn_type(arn: str) -> str | None:
    service, resource = arn.split(":", 5)[2], arn.split(":", 5)[5]
    return ARN_TYPES.get((service, resource.partition("/")[0]))


def cdk_mappings(templates: dict[str, dict], arns: list[str]) -> dict[str, dict]:
    """{stack: {logical id: {identifier: value}}} for the retained resources among the ARNs, by
    the one resource of their type in the synthesized stack."""
    mappings: dict[str, dict] = {}
    for arn in arns:
        kind = arn_type(arn)
        if kind not in CDK_IMPORTS:
            continue
        part, key, value = CDK_IMPORTS[kind]
        stack = next(s for s in templates if s.endswith(f"-{part}"))
        (logical,) = [k for k, r in templates[stack]["Resources"].items() if r["Type"] == kind]
        found = mappings.setdefault(stack, {})
        if logical in found:
            raise SystemExit(f"two retained {kind} for {stack}: delete one (make destroy PURGE=1)")
        found[logical] = {key: value(arn)}
    return mappings


def group_mappings(users: dict, pool_id: str, existing: list[str]) -> dict[str, dict]:
    """Groups of the Users template that exist in the adopted pool. Cognito groups have no tags,
    so they are found in the pool by the names the template gives them."""
    return {
        logical: {"UserPoolId": pool_id, "GroupName": r["Properties"]["GroupName"]}
        for logical, r in users["Resources"].items()
        if r["Type"] == "AWS::Cognito::UserPoolGroup" and r["Properties"]["GroupName"] in existing
    }


def key_imports(keys: list[tuple[str, str, str]]) -> dict[str, str]:
    """{logical id in vault-key.yaml: key id} from (key id, key spec, description) of the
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


def exists(session, arn: str) -> bool:
    kind, ident = arn_type(arn), arn.split("/", 1)[1]
    try:
        if kind == "AWS::KMS::Key":
            state = session.client("kms").describe_key(KeyId=ident)["KeyMetadata"]["KeyState"]
            return state == "Enabled"
        if kind == "AWS::DynamoDB::GlobalTable":
            session.client("dynamodb").describe_table(TableName=ident)
        elif kind == "AWS::Cognito::UserPool":
            session.client("cognito-idp").describe_user_pool(UserPoolId=ident)
        elif kind == "AWS::BedrockAgentCore::Memory":
            memory = session.client("bedrock-agentcore-control").get_memory(memoryId=ident)
            return memory["memory"]["status"] != "DELETING"
    except ClientError as e:
        if "NotFound" in e.response["Error"]["Code"]:
            return False
        raise
    return True


def retained_resources(session, env: str) -> list[str]:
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
    return n.vault_key_stack if kind == "AWS::KMS::Key" else n.stack(CDK_IMPORTS[kind][0])


def import_keys(session, n: Names, key_arns: list[str]) -> None:
    kms, cfn = session.client("kms"), session.client("cloudformation")
    meta = [kms.describe_key(KeyId=a)["KeyMetadata"] for a in key_arns]
    logical = key_imports([(m["KeyId"], m["KeySpec"], m.get("Description", "")) for m in meta])
    resources = {}
    for name, key in logical.items():
        props = {"KeyPolicy": json.loads(kms.get_key_policy(KeyId=key)["Policy"])}
        if name == "HmacKey":
            props |= {"KeySpec": "HMAC_256", "KeyUsage": "GENERATE_VERIFY_MAC"}
        resources[name] = {"Type": "AWS::KMS::Key", "DeletionPolicy": "Retain",
                           "UpdateReplacePolicy": "Retain", "Properties": props}  # fmt: skip
    print(f"--- {n.vault_key_stack}: import {', '.join(f'{k} {v}' for k, v in logical.items())}")
    cfn.create_change_set(
        StackName=n.vault_key_stack,
        ChangeSetName=IMPORT_CHANGE_SET,
        # An import may only add resources: no stack tags (the following deploy adds them).
        ChangeSetType="IMPORT",
        TemplateBody=json.dumps(
            {"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources}
        ),  # fmt: skip
        ResourcesToImport=[
            {
                "ResourceType": "AWS::KMS::Key",
                "LogicalResourceId": name,
                "ResourceIdentifier": {"KeyId": key},
            }  # fmt: skip
            for name, key in logical.items()
        ],
    )
    cfn.get_waiter("change_set_create_complete").wait(
        StackName=n.vault_key_stack, ChangeSetName=IMPORT_CHANGE_SET, WaiterConfig={"Delay": 5}
    )
    cfn.execute_change_set(StackName=n.vault_key_stack, ChangeSetName=IMPORT_CHANGE_SET)
    cfn.get_waiter("stack_import_complete").wait(
        StackName=n.vault_key_stack, WaiterConfig={"Delay": 10, "MaxAttempts": 180}
    )


def main() -> int:
    validate_env(os.environ["ENV"])
    session = boto3.Session()
    _, n = environment(session)
    cfn = session.client("cloudformation")
    left = [a for a in retained_resources(session, n.env) if not stack_exists(cfn, owners(n, a))]
    if not left:
        print("import: no retained data without its stack; nothing to do")
        return 0
    print("import: adopts " + ", ".join(left))
    keys = [a for a in left if arn_type(a) == "AWS::KMS::Key"]
    if keys:
        import_keys(session, n, keys)
    # The boundary, the key stack (its exports: a key added since the last deploy) and Masking
    # (the project key) before any cdk import; stacks without changes are left as they are.
    deploy(session, ["Masking"], require_approval="never")
    with tempfile.TemporaryDirectory() as out:
        synth(session, n, out, guardrail_version(cfn, n))
        templates = {p.name.removesuffix(".template.json"): json.loads(p.read_text())
                     for p in Path(out).glob("PiiToken-*.template.json")}  # fmt: skip
        mappings = cdk_mappings(templates, left)
        users = n.stack("Users")
        pools = [m["UserPoolId"] for m in mappings.get(users, {}).values() if "UserPoolId" in m]
        if pools:
            groups = session.client("cognito-idp").list_groups(UserPoolId=pools[0])["Groups"]
            names = [g["GroupName"] for g in groups]
            mappings[users] |= group_mappings(templates[users], pools[0], names)
        for stack, mapping in mappings.items():
            print(f"--- {stack}: import {mapping}")
            path = Path(out) / f"{stack}.mapping.json"
            path.write_text(json.dumps(mapping))
            run(["cdk", "import", stack, "--app", out, "--resource-mapping", str(path),
                 "--no-notices", "--change-set-name", IMPORT_CHANGE_SET], cwd=ROOT)  # fmt: skip
    print(f"import: done; run make deploy ENV={n.env} to add the rest of each stack")
    return 0


if __name__ == "__main__":
    sys.exit(main())
