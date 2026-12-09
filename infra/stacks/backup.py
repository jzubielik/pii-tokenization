"""Backups of the vault table, in the prod release stage only.

make backup deploys this stack as pii-token-backup-admin with its own credentials; the pipeline
has no part in it (infra/bootstrap). The table and the roles are named, not imported, so the
stack depends on no other and none depends on it.

- Backup key: with advanced DynamoDB backup (the account's AWS Backup setting), a recovery
  point is encrypted with the key of its backup vault, not with the table's. The backup
  administrator administers it; the key administrator of the data keys is not in its policy,
  so neither alone can make both the table and its backups unreadable.
- Backup vault: its access policy lets no principal delete a recovery point or change its
  lifecycle except the role AWS Backup assumes for the plan, which expires recovery points at
  the end of the retention. Only the backup administrator changes that policy.
- Plan: one daily rule, no cold storage, no copy.

The CloudFormation resource handlers call KMS with the deployer's credentials when the vault
is created (AWS::Backup::BackupVault type schema), which is why the backup administrator may
use the key through AWS Backup.
"""

from __future__ import annotations

from aws_cdk import ArnFormat, CfnOutput, Duration, RemovalPolicy, Stack
from aws_cdk import aws_backup as backup
from aws_cdk import aws_iam as iam
from aws_cdk import aws_kms as kms
from constructs import Construct

from infra.naming import (
    BACKUP_ADMIN_ROLE,
    BACKUP_SERVICE_ROLE,
    PROJECT,
    RESTORE_SERVICE_ROLE,
    ROLE_PATH,
    Names,
)
from infra.stacks.keys import ADMIN, PROTECTED

# The window of the table's point-in-time recovery: the daily backups reach as far back.
RETENTION_DAYS = 35
DAILY = "cron(0 5 * * ? *)"


class BackupStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, *, n: Names, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        admin = self._role_arn(BACKUP_ADMIN_ROLE)
        backup_service = self._role_arn(BACKUP_SERVICE_ROLE)
        restore_service = self._role_arn(RESTORE_SERVICE_ROLE)
        vault_name = n.resource("backup")
        vault_arn = self.format_arn(
            service="backup",
            resource="backup-vault",
            resource_name=vault_name,
            arn_format=ArnFormat.COLON_RESOURCE_NAME,
        )
        tags = {"project": PROJECT, "env": n.env}
        not_admin = {"ArnNotLike": {"aws:PrincipalArn": admin}}

        self.key = kms.Key(
            self,
            "BackupKey",
            description=f"Encryption of the {vault_name} vault",
            enable_key_rotation=True,
            pending_window=Duration.days(7),
            removal_policy=RemovalPolicy.RETAIN,
            policy=iam.PolicyDocument(
                statements=[
                    iam.PolicyStatement(
                        sid="BackupAdmin",
                        principals=[iam.ArnPrincipal(admin)],
                        actions=ADMIN,
                        resources=["*"],
                    ),
                    iam.PolicyStatement(
                        sid="BackupAdminCreatesVault",
                        principals=[iam.ArnPrincipal(admin)],
                        actions=[
                            "kms:CreateGrant",
                            "kms:GenerateDataKey",
                            "kms:Decrypt",
                            "kms:RetireGrant",
                            "kms:DescribeKey",
                        ],
                        resources=["*"],
                        conditions={
                            "StringEquals": {
                                "kms:ViaService": f"backup.{self.region}.amazonaws.com"
                            }
                        },
                    ),  # fmt: skip
                    # What AWS Backup calls with these roles is not documented per action: the
                    # first backup and restore are read from CloudTrail and this is narrowed.
                    iam.PolicyStatement(
                        sid="ServiceRolesUnmeasured",
                        principals=[
                            iam.ArnPrincipal(backup_service),
                            iam.ArnPrincipal(restore_service),
                        ],
                        actions=[
                            "kms:Decrypt",
                            "kms:GenerateDataKey*",
                            "kms:CreateGrant",
                            "kms:DescribeKey",
                        ],
                        resources=["*"],
                    ),  # fmt: skip
                    iam.PolicyStatement(
                        sid="AccountReadsState",
                        principals=[iam.AccountRootPrincipal()],
                        actions=["kms:DescribeKey"],
                        resources=["*"],
                    ),
                    iam.PolicyStatement(
                        sid="OnlyBackupAdminManages",
                        effect=iam.Effect.DENY,
                        principals=[iam.AnyPrincipal()],
                        actions=PROTECTED,
                        resources=["*"],
                        conditions=not_admin,
                    ),
                    iam.PolicyStatement(
                        sid="OnlyBackupAdminGrants",
                        effect=iam.Effect.DENY,
                        principals=[iam.AnyPrincipal()],
                        actions=["kms:CreateGrant"],
                        resources=["*"],
                        conditions={**not_admin, "Bool": {"kms:GrantIsForAWSResource": "false"}},
                    ),
                    # AWS Backup developer guide, "Cross-service confused deputy prevention".
                    iam.PolicyStatement(
                        sid="BackupStorageOnlyThisVault",
                        effect=iam.Effect.DENY,
                        principals=[iam.ServicePrincipal("backup-storage.amazonaws.com")],
                        actions=["kms:Decrypt", "kms:RetireGrant", "kms:GenerateDataKey"],
                        resources=["*"],
                        conditions={
                            "StringNotEquals": {"aws:SourceAccount": self.account},
                            "ArnNotLike": {"aws:SourceArn": vault_arn},
                        },
                    ),
                ]
            ),
        )

        vault = backup.CfnBackupVault(
            self,
            "Vault",
            backup_vault_name=vault_name,
            encryption_key_arn=self.key.key_arn,
            backup_vault_tags=tags,
            access_policy={
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "NoRecoveryPointRemoval",
                        "Effect": "Deny",
                        "Principal": {"AWS": "*"},
                        "Action": ["backup:DeleteRecoveryPoint",
                                   "backup:UpdateRecoveryPointLifecycle"],
                        "Resource": "*",
                        "Condition": {"ArnNotEquals": {"aws:PrincipalArn": backup_service}},
                    },
                    {
                        "Sid": "OnlyBackupAdminChangesPolicy",
                        "Effect": "Deny",
                        "Principal": {"AWS": "*"},
                        "Action": ["backup:PutBackupVaultAccessPolicy",
                                   "backup:DeleteBackupVaultAccessPolicy"],
                        "Resource": vault_arn,
                        "Condition": {"ArnNotEquals": {"aws:PrincipalArn": admin}},
                    },
                ],
            },
        )  # fmt: skip
        # A vault that holds recovery points cannot be deleted; make backup-destroy removes it.
        vault.apply_removal_policy(RemovalPolicy.RETAIN)

        plan = backup.CfnBackupPlan(
            self,
            "Plan",
            backup_plan=backup.CfnBackupPlan.BackupPlanResourceTypeProperty(
                backup_plan_name=vault_name,
                backup_plan_rule=[
                    backup.CfnBackupPlan.BackupRuleResourceTypeProperty(
                        rule_name="daily",
                        target_backup_vault=vault.ref,
                        schedule_expression=DAILY,
                        lifecycle=backup.CfnBackupPlan.LifecycleResourceTypeProperty(
                            delete_after_days=RETENTION_DAYS
                        ),
                    )
                ],
            ),
            backup_plan_tags=tags,
        )
        backup.CfnBackupSelection(
            self,
            "Selection",
            backup_plan_id=plan.attr_backup_plan_id,
            backup_selection=backup.CfnBackupSelection.BackupSelectionResourceTypeProperty(
                selection_name=n.resource("vault"),
                iam_role_arn=backup_service,
                resources=[
                    self.format_arn(
                        service="dynamodb", resource="table", resource_name=n.resource("vault")
                    )
                ],
            ),
        )
        CfnOutput(self, "BackupKeyArn", value=self.key.key_arn)
        CfnOutput(self, "BackupVaultName", value=vault.ref)
        CfnOutput(self, "BackupPlanId", value=plan.attr_backup_plan_id)

    def _role_arn(self, name: str) -> str:
        path = ROLE_PATH.strip("/")
        return self.format_arn(
            service="iam", region="", resource="role", resource_name=f"{path}/{name}"
        )
