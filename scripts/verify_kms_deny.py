"""Can the Runtime role use the project key and the Memory key outside the services it goes
through? Run by make verify-kms-deny.

The Runtime role trusts only bedrock-agentcore, so no real call can be made with it; the IAM
policy simulator (SimulatePrincipalPolicy) evaluates the role's identity policies with its
permissions boundary. It does not evaluate the key policy for a role ("Simulation of
resource-based policies isn't supported for IAM roles", IAM API Reference); both keys
delegate to the account, so the role's policies decide. The key's tags are passed as
aws:ResourceTag/ context, which KMS supplies live. The simulator makes no request and
"can differ from your live AWS environment" (IAM User Guide); the allowed cases are measured
live in CloudTrail (2026-12-07).

Each case is one action on one key with the context a caller could send: the Memory cases on
the Memory key (the Keys stack), the others on the project key. Exit code 0 only when every
decision is the expected one. Allowed cases are the control that the simulator sees the
role's statements. Results: results/kms-deny.json.
"""

from __future__ import annotations

import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

import boto3

from infra.naming import validate_env
from scripts.mcp_call import stack_outputs

ROOT = Path(__file__).resolve().parents[1]
RUNTIME_ROLE = "RuntimeExecutionRole304CF3D8"


def via(service: str, region: str) -> dict:
    return {"kms:ViaService": f"{service}.{region}.amazonaws.com"}


def cases(region: str, memory_id: str, guardrail_id: str, runtime_group_arn: str) -> list[dict]:
    """(name, key, action, context, expected allowed); key is "project" or "memory"."""
    other_group = runtime_group_arn.rsplit(":log-group:", 1)[0] + ":log-group:/aws/lambda/other"
    return [
        {"name": "Decrypt, no service, no context", "action": "kms:Decrypt",
         "context": {}, "key": "project", "allowed": False},
        {"name": "GenerateDataKey, no service, no context", "action": "kms:GenerateDataKey",
         "context": {}, "key": "project", "allowed": False},
        {"name": "Decrypt, Memory context, no service", "action": "kms:Decrypt",
         "context": {"kms:EncryptionContext:branchKeyId": memory_id},
         "key": "memory", "allowed": False},
        {"name": "Decrypt via AgentCore, own Memory", "action": "kms:Decrypt",
         "context": {**via("bedrock-agentcore", region),
                     "kms:EncryptionContext:branchKeyId": memory_id},
         "key": "memory", "allowed": True},
        {"name": "Decrypt via AgentCore, other Memory", "action": "kms:Decrypt",
         "context": {**via("bedrock-agentcore", region),
                     "kms:EncryptionContext:branchKeyId": "other_memory-0000000000"},
         "key": "memory", "allowed": False},
        {"name": "GenerateDataKey via AgentCore, own Memory", "action": "kms:GenerateDataKey",
         "context": {**via("bedrock-agentcore", region),
                     "kms:EncryptionContext:branchKeyId": memory_id},
         "key": "memory", "allowed": False},
        {"name": "Decrypt via Bedrock, own guardrail", "action": "kms:Decrypt",
         "context": {**via("bedrock", region),
                     "kms:EncryptionContext:aws:bedrock:guardrail-id": guardrail_id},
         "key": "project", "allowed": True},
        {"name": "Decrypt via Bedrock, other guardrail", "action": "kms:Decrypt",
         "context": {**via("bedrock", region),
                     "kms:EncryptionContext:aws:bedrock:guardrail-id": "other0000000"},
         "key": "project", "allowed": False},
        {"name": "GenerateDataKey via Logs, own log group", "action": "kms:GenerateDataKey",
         "context": {**via("logs", region),
                     "kms:EncryptionContext:aws:logs:arn": runtime_group_arn},
         "key": "project", "allowed": True},
        {"name": "GenerateDataKey via Logs, other log group", "action": "kms:GenerateDataKey",
         "context": {**via("logs", region),
                     "kms:EncryptionContext:aws:logs:arn": other_group},
         "key": "project", "allowed": False},
        {"name": "Decrypt via Logs, own log group", "action": "kms:Decrypt",
         "context": {**via("logs", region),
                     "kms:EncryptionContext:aws:logs:arn": runtime_group_arn},
         "key": "project", "allowed": False},
    ]  # fmt: skip


def context_entries(context: dict) -> list[dict]:
    return [
        {"ContextKeyName": k, "ContextKeyValues": [v], "ContextKeyType": "string"}
        for k, v in context.items()
    ]


def key_tags(tags: list[dict]) -> dict:
    """The key's tags as aws:ResourceTag/ context: the boundary's key statements require them,
    KMS supplies them from the key, the simulator does not."""
    return {f"aws:ResourceTag/{t['TagKey']}": t["TagValue"] for t in tags}


def decide(result: dict) -> dict:
    """The simulator's decision for one case, with the statements that matched."""
    return {
        "decision": result["EvalDecision"],
        "matched": [m.get("SourcePolicyId") for m in result.get("MatchedStatements", [])],
        "boundaryAllows": result.get("PermissionsBoundaryDecisionDetail", {}).get(
            "AllowedByPermissionsBoundary"
        ),
    }


def failures(results: list[dict]) -> list[str]:
    return [
        f"{r['name']}: {r['decision']}, expected {'allowed' if r['allowed'] else 'denied'}"
        for r in results
        if (r["decision"] == "allowed") != r["allowed"]
    ]


def main() -> int:
    env = validate_env(os.environ["ENV"])
    session = boto3.Session()
    account = session.client("sts").get_caller_identity()["Account"]
    if account != os.environ["ACCOUNT"]:
        raise SystemExit(f"profile is not in ACCOUNT_{env}; nothing done")
    region = session.region_name
    agent = stack_outputs(session, f"PiiToken-{env}-Agent")
    masking = stack_outputs(session, f"PiiToken-{env}-Masking")
    role = session.client("cloudformation").describe_stack_resource(
        StackName=f"PiiToken-{env}-Agent", LogicalResourceId=RUNTIME_ROLE
    )["StackResourceDetail"]["PhysicalResourceId"]
    role_arn = f"arn:aws:iam::{account}:role/{role}"
    group_arn = f"arn:aws:logs:{region}:{account}:log-group:{agent['AgentLogGroup']}"

    keys = {
        "project": masking["ProjectKeyArn"],
        "memory": stack_outputs(session, f"PiiToken-{env}-Keys")["MemoryKeyArn"],
    }
    kms = session.client("kms")
    tags = {k: key_tags(kms.list_resource_tags(KeyId=arn)["Tags"]) for k, arn in keys.items()}
    iam = session.client("iam")
    results = []
    for case in cases(region, agent["MemoryId"], masking["GuardrailIdentifier"], group_arn):
        [result] = iam.simulate_principal_policy(
            PolicySourceArn=role_arn,
            ActionNames=[case["action"]],
            ResourceArns=[keys[case["key"]]],
            ContextEntries=context_entries({**tags[case["key"]], **case["context"]}),
        )["EvaluationResults"]
        results.append({**case, **decide(result)})

    found = failures(results)
    out = ROOT / "results" / "kms-deny.json"
    out.write_text(
        json.dumps(
            {
                "test": "verify-kms-deny",
                "time": datetime.now(UTC).isoformat(timespec="seconds"),
                "role": role_arn,
                "keys": keys,
                "results": results,
                "failures": found,
            },
            indent=2,
        )
        + "\n"
    )
    for r in results:
        mark = "ok  " if (r["decision"] == "allowed") == r["allowed"] else "FAIL"
        print(f"{mark} {r['decision']:<13} {r['name']}")
    print(f"verify-kms-deny: {out.relative_to(ROOT)}; failures: {len(found)}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
