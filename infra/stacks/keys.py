"""The environment's data keys and the roles their policies name.

- Vault key: the token table, the only place holding plain personal data, and the register of
  erasures. Its policy names its users and delegates only kms:DescribeKey to the account, so no
  IAM policy can widen its use.
- HMAC key: the vault's index of values. Losing or replacing it leaves every stored value
  unfindable, so a value seen again gets a new token, and HMAC keys have no automatic or
  on-demand rotation (KMS guide, "Rotate AWS KMS keys"). Only the tokenizer, and the eraser for
  make erase, compute MACs.
- Memory key: session history. Its users are roles of later stacks (Runtime, developer), and a
  key policy may name only roles that exist (KMS PutKeyPolicy), so it delegates to the account
  and IAM decides (infra/stacks/encryption.py memory_key).
- Tokenizer, restorer and eraser roles: created here, without permissions, because the vault
  key policy names all three and the HMAC key policy the tokenizer and the eraser; VaultStack
  attaches their permissions.

Administrator of every key: pii-token-key-admin (infra/bootstrap/account.yaml). The release
stage (Names.release_stage) decides who else may manage them:
- test: the CloudFormation execution role creates the keys, so their policies let it manage
  them too (KMS refuses a policy that locks its creator out of PutKeyPolicy);
- prod: make keys deploys this stack as the key administrator, and every key policy denies
  policy, description, deletion, disabling, rotation and tag changes, grant revocation and
  non-service grants to every principal but the key administrator: no template deployed by
  the pipeline can change a key.
A pull request's environment (Names.ephemeral) deletes its keys with the stack (deletion
scheduled, 7 days); every other environment retains them.
Policy changes, disabling and scheduled deletion of the three keys are reported by a rule in
MaskingStack (infra/stacks/masking.py), outside the stack the key administrator deploys.
"""

from __future__ import annotations

from typing import Any

from aws_cdk import CfnOutput, Duration, RemovalPolicy, Stack
from aws_cdk import aws_iam as iam
from aws_cdk import aws_kms as kms
from constructs import Construct

from infra.naming import (
    BACKUP_SERVICE_ROLE,
    BOOTSTRAP_QUALIFIER,
    KEY_ADMIN_ROLE,
    PITR_AUTOMATION_ROLE,
    RESTORE_ROLE,
    RESTORE_SERVICE_ROLE,
    ROLE_PATH,
    Names,
)
from infra.stacks.l1 import l1

# Metadata, policy, lifecycle and grants; no cryptographic operation.
ADMIN = [
    "kms:Describe*", "kms:Get*", "kms:List*", "kms:PutKeyPolicy", "kms:UpdateKeyDescription",
    "kms:EnableKey", "kms:DisableKey", "kms:EnableKeyRotation", "kms:DisableKeyRotation",
    "kms:TagResource", "kms:UntagResource", "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion",
    "kms:RevokeGrant",
]  # fmt: skip
# Denied to every principal but a key's administrator: on the data keys in prod, on the backup
# key in both release stages (BackupStack).
PROTECTED = [
    "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion", "kms:DisableKey", "kms:DisableKeyRotation",
    "kms:UpdateKeyDescription", "kms:TagResource", "kms:UntagResource", "kms:RevokeGrant",
]  # fmt: skip
DATA = ["kms:Decrypt", "kms:Encrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*",
        "kms:DescribeKey", "kms:CreateGrant"]  # fmt: skip


def retention(n: Names) -> RemovalPolicy:
    """Data resources: deleted with a pull request's environment, retained otherwise."""
    return RemovalPolicy.DESTROY if n.ephemeral else RemovalPolicy.RETAIN


class KeysStack(Stack):
    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        n: Names,
        eraser_principals: list[str],
        **kwargs: Any,
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)
        self.n = n
        self.key_admin = self._role_arn(f"{ROLE_PATH.strip('/')}/{KEY_ADMIN_ROLE}")
        self.execution_role = self._role_arn(
            f"cdk-{BOOTSTRAP_QUALIFIER}-cfn-exec-role-{self.account}-{self.region}"
        )
        self.removal = retention(n)

        self.tokenizer_role, self.restorer_role = (
            iam.Role(
                self,
                f"{name.capitalize()}Role",
                role_name=n.resource(name),
                assumed_by=iam.ServicePrincipal("lambda.amazonaws.com"),
            )
            for name in ("tokenizer", "restorer")
        )
        # make erase: a person deletes the entries of one value (ADR 0004). Assumed only by the
        # principals of ERASER_PRINCIPALS in [account.<name>]; the Vault stack attaches its
        # permissions.
        self.eraser_role = iam.Role(
            self,
            "EraserRole",
            role_name=n.resource("eraser"),
            assumed_by=iam.AccountRootPrincipal().with_conditions(
                {"ArnLike": {"aws:PrincipalArn": eraser_principals}}
            ),
        )
        tokenizer = iam.ArnPrincipal(self.tokenizer_role.role_arn)
        restorer = iam.ArnPrincipal(self.restorer_role.role_arn)
        eraser = iam.ArnPrincipal(self.eraser_role.role_arn)
        via_dynamodb = {"StringEquals": {"kms:ViaService": f"dynamodb.{self.region}.amazonaws.com"}}

        # A restore from a backup (make restore) creates the table again under this key: the
        # role AWS Backup assumes for it calls Decrypt, DescribeKey and CreateGrant through
        # DynamoDB (CloudTrail). The backup and restore roles exist on every account
        # (infra/bootstrap/account.yaml, docs/adr/0018); a key policy may name only roles that
        # exist, so make bootstrap precedes the Keys stack.
        restore = []
        restore.append(
            iam.PolicyStatement(
                sid="RestoreServiceThroughDynamoDB",
                principals=[
                    iam.ArnPrincipal(
                        self._role_arn(f"{ROLE_PATH.strip('/')}/{RESTORE_SERVICE_ROLE}")
                    )
                ],
                actions=["kms:Decrypt", "kms:DescribeKey", "kms:CreateGrant"],
                resources=["*"],
                conditions=via_dynamodb,
            )
        )
        # A backup reads the table: the role AWS Backup assumes for it decrypts with this
        # key (measured: without the statement the backup job fails, "no resource-based
        # policy allows the kms:Decrypt action").
        restore.append(
            iam.PolicyStatement(
                sid="BackupServiceThroughDynamoDB",
                principals=[
                    iam.ArnPrincipal(
                        self._role_arn(f"{ROLE_PATH.strip('/')}/{BACKUP_SERVICE_ROLE}")
                    )
                ],
                actions=["kms:Decrypt"],
                resources=["*"],
                conditions=via_dynamodb,
            )
        )
        # A restore to a point in time (docs/adr/0016): the role of the AWS-owned runbook
        # calls RestoreTableToPointInTime with this key as the new table's key, which
        # DynamoDB uses as for any table under a customer managed key.
        restore.append(
            iam.PolicyStatement(
                sid="PitrAutomationThroughDynamoDB",
                principals=[
                    iam.ArnPrincipal(
                        self._role_arn(f"{ROLE_PATH.strip('/')}/{PITR_AUTOMATION_ROLE}")
                    )
                ],
                actions=DATA,
                resources=["*"],
                conditions=via_dynamodb,
            )
        )
        # After a restore the operator turns time to live on for the table (scripts/restore.py,
        # protect), and DynamoDB decrypts with this key for the caller of UpdateTimeToLive
        # (measured: "no resource-based policy allows the kms:Decrypt action"). The operator's
        # role has no permission to read an item (infra/bootstrap/account.yaml).
        restore.append(
            iam.PolicyStatement(
                sid="RestoreOperatorThroughDynamoDB",
                principals=[
                    iam.ArnPrincipal(self._role_arn(f"{ROLE_PATH.strip('/')}/{RESTORE_ROLE}"))
                ],
                actions=["kms:Decrypt"],
                resources=["*"],
                conditions=via_dynamodb,
            )
        )
        self.vault_key = self._key(
            "VaultKey",
            f"Encryption of the {n.resource('vault')} and {n.resource('erasures')} tables",
            [
                *restore,
                # The permissions DynamoDB requires of a principal on the table's key (DynamoDB
                # guide, "Key policy for a customer managed key"), reads and writes alike: which
                # items each role reaches is decided by its DynamoDB permissions (VaultStack).
                *(
                    iam.PolicyStatement(
                        sid=f"{sid}ThroughDynamoDB",
                        principals=[principal],
                        actions=DATA,
                        resources=["*"],
                        conditions=via_dynamodb,
                    )
                    for sid, principal in (
                        ("Tokenizer", tokenizer),
                        ("Restorer", restorer),
                        ("Eraser", eraser),
                    )
                ),
                # The execution role creates and deletes the two tables with the key (grant
                # to DynamoDB).
                iam.PolicyStatement(
                    sid="ExecutionRoleThroughDynamoDB",
                    principals=[iam.ArnPrincipal(self.execution_role)],
                    actions=DATA,
                    resources=["*"],
                    conditions=via_dynamodb,
                ),
                # The DynamoDB::GlobalTable handler calls DescribeKey with the execution role's
                # own session, not through DynamoDB (AccessDenied on create, 2026-12-07).
                iam.PolicyStatement(
                    sid="ExecutionRoleDescribe",
                    principals=[iam.ArnPrincipal(self.execution_role)],
                    actions=["kms:DescribeKey"],
                    resources=["*"],
                ),
            ],
            enable_key_rotation=True,
        )
        self.hmac_key = self._key(
            "HmacKey",
            f"HMAC key of the {n.resource('vault')} tokens",
            [
                iam.PolicyStatement(
                    sid="TokenizerMac",
                    principals=[tokenizer],
                    actions=["kms:GenerateMac"],
                    resources=["*"],
                ),
                # The eraser finds the index entry of a value by its MAC.
                iam.PolicyStatement(
                    sid="EraserMac",
                    principals=[eraser],
                    actions=["kms:GenerateMac"],
                    resources=["*"],
                ),
            ],
            key_spec=kms.KeySpec.HMAC_256,
            key_usage=kms.KeyUsage.GENERATE_VERIFY_MAC,
        )
        l1(self.hmac_key, kms.CfnKey).add_metadata("checkov", {"skip": [{
            "id": "CKV_AWS_7",
            "comment": "KMS does not rotate HMAC keys, and a new key gives new tokens for the "
                       "same values: replacing it is a planned migration of the vault.",
        }]})  # fmt: skip
        self.memory_key = self._key(
            "MemoryKey",
            f"Encryption of the {n.resource('memory')} events",
            [
                iam.PolicyStatement(
                    sid="AccountDelegation",
                    principals=[iam.AccountRootPrincipal()],
                    actions=["kms:*"],
                    resources=["*"],
                )
            ],
            enable_key_rotation=True,
        )
        for name, key in (("VaultKeyArn", self.vault_key), ("HmacKeyArn", self.hmac_key),
                          ("MemoryKeyArn", self.memory_key)):  # fmt: skip
            CfnOutput(self, name, value=key.key_arn)

    def _role_arn(self, name: str) -> str:
        return self.format_arn(service="iam", region="", resource="role", resource_name=name)

    def _key(
        self, construct_id: str, description: str, uses: list[iam.PolicyStatement], **props: Any
    ) -> kms.Key:
        statements = [
            iam.PolicyStatement(
                sid="KeyAdmin",
                principals=[iam.ArnPrincipal(self.key_admin)],
                actions=ADMIN,
                resources=["*"],
            ),
            # The key's existence and state for the account's audits (make verify-destroyed:
            # PendingDeletion after make keys-destroy); IAM decides who. Not its policy, so not who
            # may use it.
            iam.PolicyStatement(
                sid="AccountReadsState",
                principals=[iam.AccountRootPrincipal()],
                actions=["kms:DescribeKey"],
                resources=["*"],
            ),
            *uses,
        ]
        if self.n.release_stage == "prod":
            statements.extend(self._only_key_admin())
        else:
            statements.append(
                iam.PolicyStatement(
                    sid="ExecutionRoleAdmin",
                    principals=[iam.ArnPrincipal(self.execution_role)],
                    actions=ADMIN,
                    resources=["*"],
                )
            )
        return kms.Key(
            self,
            construct_id,
            description=description,
            policy=iam.PolicyDocument(statements=statements),
            pending_window=Duration.days(7),
            removal_policy=self.removal,
            **props,
        )

    def _only_key_admin(self) -> list[iam.PolicyStatement]:
        not_admin = {"ArnNotLike": {"aws:PrincipalArn": self.key_admin}}
        return [
            iam.PolicyStatement(
                sid="OnlyKeyAdminManages",
                effect=iam.Effect.DENY,
                principals=[iam.AnyPrincipal()],
                actions=PROTECTED,
                resources=["*"],
                conditions=not_admin,
            ),
            # Grants for AWS services (DynamoDB's own grant for the table) stay possible.
            iam.PolicyStatement(
                sid="OnlyKeyAdminGrants",
                effect=iam.Effect.DENY,
                principals=[iam.AnyPrincipal()],
                actions=["kms:CreateGrant"],
                resources=["*"],
                conditions={**not_admin, "Bool": {"kms:GrantIsForAWSResource": "false"}},
            ),
        ]
