"""Customer managed keys of the environment and the statements that let roles use them.

Two data keys, by class of data (the HMAC key in VaultStack is a third, for tokens only):
- the vault key encrypts the token table, the only place holding plain personal data; its key
  policy names its users and admins and does not delegate to the account, so no IAM policy
  in the account can widen it;
- the project key encrypts what holds tokens or configuration: guardrail, secret, gateway,
  Memory and log groups; its key policy delegates to the account, and each role gets its use
  in IAM, limited by kms:ViaService to the service it goes through.

kms:ViaService values (kms_via): KMS developer guide, "kms:ViaService"
(https://docs.aws.amazon.com/kms/latest/developerguide/conditions-kms.html), DynamoDB and
Secrets Manager rows; bedrock-agentcore from the Gateway and Memory encryption pages of the
AgentCore guide; logs from "Encrypt log data in CloudWatch Logs using AWS KMS". Where no page
gives the value (guardrail use, Memory reads and writes) the statement is limited to the
account only (UNMEASURED), to be narrowed after CloudTrail shows the service.
"""

from __future__ import annotations

from aws_cdk import Stack
from aws_cdk import aws_iam as iam

USE = ["kms:Decrypt", "kms:Encrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:DescribeKey"]
READ = ["kms:Decrypt", "kms:DescribeKey"]
# The key's admins: metadata, policy, lifecycle and grants; no cryptographic operation.
ADMIN = [
    "kms:Describe*", "kms:Get*", "kms:List*", "kms:PutKeyPolicy", "kms:UpdateKeyDescription",
    "kms:EnableKey", "kms:DisableKey", "kms:EnableKeyRotation", "kms:DisableKeyRotation",
    "kms:TagResource", "kms:UntagResource", "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion",
    "kms:RevokeGrant",
]  # fmt: skip
OPERATOR = ["kms:Describe*", "kms:Get*", "kms:List*", "kms:RevokeGrant"]
UNMEASURED = "UNMEASURED"


def kms_via(service: str, region: str) -> str:
    return f"{service}.{region}.amazonaws.com"


def use_statement(
    stack: Stack, key_arn: str, actions: list[str], service: str, sid: str
) -> iam.PolicyStatement:
    """A role's use of a key through one service; UNMEASURED limits it to the account only."""
    if service == UNMEASURED:
        condition = {"StringEquals": {"kms:CallerAccount": stack.account}}
    else:
        condition = {"StringEquals": {"kms:ViaService": kms_via(service, stack.region)}}
    return iam.PolicyStatement(sid=sid, actions=actions, resources=[key_arn], conditions=condition)


def own_log_group_key(stack: Stack, key_arn: str, group_name: str) -> iam.PolicyStatement:
    """The writer's own log group key check. CloudWatch Logs calls GenerateDataKey as a DryRun
    with the session of the role that writes to a group encrypted with a customer key; without
    this it is AccessDenied, the logs are still written (CloudTrail, 2026-12-07). A name with
    * (a group named after an id not known before deployment) is matched with ArnLike."""
    arn = log_group_arns(stack, [group_name])[0]
    return iam.PolicyStatement(
        sid="OwnLogGroupKey",
        actions=["kms:GenerateDataKey"],
        resources=[key_arn],
        conditions={
            "StringEquals": {"kms:ViaService": kms_via("logs", stack.region)},
            "ArnLike" if "*" in group_name else "ArnEquals": {
                "kms:EncryptionContext:aws:logs:arn": arn
            },
        },
    )


def guardrail_key(stack: Stack, key_arn: str, guardrail_id: str | None) -> iam.PolicyStatement:
    """ApplyGuardrail on a guardrail with a customer key: Bedrock calls Decrypt as a DryRun with
    the caller's session and context aws:bedrock:guardrail-id; no other operation of the caller
    (CloudTrail, 2026-12-07). None: a guardrail whose id is not known in advance (probe)."""
    conditions: dict = {"StringEquals": {"kms:ViaService": kms_via("bedrock", stack.region)}}
    if guardrail_id is not None:
        conditions["StringEquals"]["kms:EncryptionContext:aws:bedrock:guardrail-id"] = guardrail_id
    return iam.PolicyStatement(
        sid="GuardrailKey", actions=["kms:Decrypt"], resources=[key_arn], conditions=conditions
    )


def memory_key(stack: Stack, key_arn: str, memory_id: str) -> iam.PolicyStatement:
    """Memory events with a customer key: AgentCore calls Decrypt with the caller's session and
    context branchKeyId, tenant-key-id (the memory id) and version; data keys are made by the
    service principal under the key policy (CloudTrail, 2026-12-07)."""
    return iam.PolicyStatement(
        sid="MemoryKey",
        actions=["kms:Decrypt"],
        resources=[key_arn],
        conditions={
            "StringEquals": {
                "kms:ViaService": kms_via("bedrock-agentcore", stack.region),
                "kms:EncryptionContext:branchKeyId": memory_id,
            }
        },
    )


def log_group_arns(stack: Stack, names: list[str]) -> list[str]:
    """Log group ARNs (with wildcards) for the kms:EncryptionContext:aws:logs:arn condition."""
    return [
        f"arn:{stack.partition}:logs:{stack.region}:{stack.account}:log-group:{n}" for n in names
    ]
