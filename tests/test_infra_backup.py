import json

import pytest

from infra.app import build
from infra.naming import (
    BACKUP_ADMIN_ROLE,
    BACKUP_SERVICE_ROLE,
    KEY_ADMIN_ROLE,
    RESTORE_SERVICE_ROLE,
    ROLE_PATH,
)
from infra.stacks.backup import RETENTION_DAYS
from infra.stacks.keys import PROTECTED

STACK = "PiiToken-prod-Backup"


def stacks(test_context: dict, stage: str) -> dict:
    app = build({**test_context, "env": "prod", "releaseStage": stage})
    return {s.stack_name: s.template for s in app.synth().stacks}


@pytest.fixture(scope="module")
def template(test_context) -> dict:
    return stacks(test_context, "prod")[STACK]


def only(template: dict, kind: str) -> dict:
    (found,) = [r for r in template["Resources"].values() if r["Type"] == kind]
    return found


def key_statements(template: dict) -> dict:
    policy = only(template, "AWS::KMS::Key")["Properties"]["KeyPolicy"]
    return {s["Sid"]: s for s in policy["Statement"]}


def vault_statements(template: dict) -> dict:
    policy = only(template, "AWS::Backup::BackupVault")["Properties"]["AccessPolicy"]
    return {s["Sid"]: s for s in policy["Statement"]}


def role(name: str) -> str:
    return f"role{ROLE_PATH}{name}"


def test_the_backup_stack_exists_in_the_prod_release_stage_only(test_context):
    assert STACK in stacks(test_context, "prod")
    assert STACK not in stacks(test_context, "test")


def test_the_stack_creates_no_iam_and_imports_nothing(template):
    kinds = {r["Type"] for r in template["Resources"].values()}
    assert kinds == {
        "AWS::KMS::Key", "AWS::Backup::BackupVault", "AWS::Backup::BackupPlan",
        "AWS::Backup::BackupSelection",
    }  # fmt: skip
    assert "Fn::ImportValue" not in json.dumps(template)


def test_the_backup_administrator_administers_the_backup_key_without_using_it(template):
    admin = key_statements(template)["BackupAdmin"]
    assert role(BACKUP_ADMIN_ROLE) in json.dumps(admin["Principal"])
    use = ("kms:Decrypt", "kms:Encrypt", "kms:Generate", "kms:CreateGrant")
    assert not [a for a in admin["Action"] if a.startswith(use)]


def test_vault_creation_uses_the_key_only_through_aws_backup(template):
    st = key_statements(template)["BackupAdminCreatesVault"]
    assert role(BACKUP_ADMIN_ROLE) in json.dumps(st["Principal"])
    assert set(st["Action"]) == {
        "kms:CreateGrant", "kms:GenerateDataKey", "kms:Decrypt", "kms:RetireGrant",
        "kms:DescribeKey",
    }  # fmt: skip
    assert st["Condition"] == {"StringEquals": {"kms:ViaService": "backup.us-east-2.amazonaws.com"}}


def test_the_key_administrator_has_no_part_in_the_backup_key(template):
    assert KEY_ADMIN_ROLE not in json.dumps(only(template, "AWS::KMS::Key"))


def test_only_the_backup_administrator_manages_the_backup_key(template):
    found = key_statements(template)
    for sid in ("OnlyBackupAdminManages", "OnlyBackupAdminGrants"):
        assert found[sid]["Effect"] == "Deny" and found[sid]["Principal"] == {"AWS": "*"}
        assert role(BACKUP_ADMIN_ROLE) in json.dumps(
            found[sid]["Condition"]["ArnNotLike"]["aws:PrincipalArn"]
        )
    assert set(found["OnlyBackupAdminManages"]["Action"]) == set(PROTECTED)
    assert found["OnlyBackupAdminGrants"]["Condition"]["Bool"] == {
        "kms:GrantIsForAWSResource": "false"
    }


def test_backup_storage_uses_the_key_for_this_vault_only(template):
    st = key_statements(template)["BackupStorageOnlyThisVault"]
    assert st["Effect"] == "Deny"
    assert st["Principal"] == {"Service": "backup-storage.amazonaws.com"}
    assert st["Condition"]["StringNotEquals"] == {"aws:SourceAccount": "123456789012"}
    assert "backup-vault:pii-token-prod-backup" in json.dumps(st["Condition"]["ArnNotLike"])


@pytest.mark.xfail(strict=True, reason="narrowed from CloudTrail after the first backup, restore")
def test_no_unmeasured_key_statement_remains(template):
    assert "ServiceRolesUnmeasured" not in key_statements(template)


def test_the_service_roles_are_the_only_other_users_of_the_backup_key(template):
    found = key_statements(template)
    assert set(found) == {
        "BackupAdmin", "BackupAdminCreatesVault", "ServiceRolesUnmeasured", "AccountReadsState",
        "OnlyBackupAdminManages", "OnlyBackupAdminGrants", "BackupStorageOnlyThisVault",
    }  # fmt: skip
    users = json.dumps(found["ServiceRolesUnmeasured"]["Principal"])
    assert role(BACKUP_SERVICE_ROLE) in users and role(RESTORE_SERVICE_ROLE) in users
    assert found["AccountReadsState"]["Action"] == "kms:DescribeKey"


def test_the_backup_key_is_rotated_and_retained(template):
    key = only(template, "AWS::KMS::Key")
    assert key["Properties"]["EnableKeyRotation"] is True
    assert key["Properties"]["PendingWindowInDays"] == 7
    assert key["DeletionPolicy"] == "Retain" and key["UpdateReplacePolicy"] == "Retain"


def test_the_vault_is_named_encrypted_with_the_backup_key_tagged_and_retained(template):
    vault = only(template, "AWS::Backup::BackupVault")
    props = vault["Properties"]
    assert props["BackupVaultName"] == "pii-token-prod-backup"
    assert "Fn::GetAtt" in props["EncryptionKeyArn"]
    assert props["BackupVaultTags"] == {"project": "pii-tokenization", "env": "prod"}
    assert "LockConfiguration" not in props and "Notifications" not in props
    assert vault["DeletionPolicy"] == "Retain"


def test_no_one_but_the_backup_service_role_removes_a_recovery_point(template):
    st = vault_statements(template)["NoRecoveryPointRemoval"]
    assert st["Effect"] == "Deny" and st["Principal"] == {"AWS": "*"} and st["Resource"] == "*"
    assert set(st["Action"]) == {
        "backup:DeleteRecoveryPoint",
        "backup:UpdateRecoveryPointLifecycle",
    }
    assert role(BACKUP_SERVICE_ROLE) in json.dumps(st["Condition"]["ArnNotEquals"])


def test_only_the_backup_administrator_changes_the_vault_policy(template):
    st = vault_statements(template)["OnlyBackupAdminChangesPolicy"]
    assert st["Effect"] == "Deny" and st["Principal"] == {"AWS": "*"}
    assert set(st["Action"]) == {
        "backup:PutBackupVaultAccessPolicy", "backup:DeleteBackupVaultAccessPolicy"
    }  # fmt: skip
    assert role(BACKUP_ADMIN_ROLE) in json.dumps(st["Condition"]["ArnNotEquals"])


def test_one_daily_rule_keeps_backups_for_the_retention_and_never_moves_them_to_cold_storage(
    template,
):
    props = only(template, "AWS::Backup::BackupPlan")["Properties"]
    (rule,) = props["BackupPlan"]["BackupPlanRule"]
    assert rule["Lifecycle"] == {"DeleteAfterDays": RETENTION_DAYS} and RETENTION_DAYS == 35
    assert rule["ScheduleExpression"].startswith("cron(")
    assert "Ref" in rule["TargetBackupVault"]
    assert "CopyActions" not in rule
    assert props["BackupPlanTags"] == {"project": "pii-tokenization", "env": "prod"}


def test_the_plan_selects_only_the_vault_table_with_the_backup_service_role(template):
    selection = only(template, "AWS::Backup::BackupSelection")["Properties"]["BackupSelection"]
    assert role(BACKUP_SERVICE_ROLE) in json.dumps(selection["IamRoleArn"])
    (resource,) = selection["Resources"]
    assert json.dumps(resource).count("table/pii-token-prod-vault") == 1
    assert "ListOfTags" not in selection and "Conditions" not in selection
