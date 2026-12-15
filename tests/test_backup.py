import json

import pytest
from botocore.exceptions import ClientError

from infra.naming import names
from infra.stacks.backup import RETENTION_DAYS
from scripts.backup import (
    backup_now,
    check_backup,
    destroy,
    require_backup_admin,
    require_retained,
    retention_days,
)

N = names("prod", "111122223333", "us-east-2", "abcdef12", "prod")
KEY = "arn:aws:kms:us-east-2:111122223333:key/b1"
VAULT = "pii-token-prod-backup"
STACK = "PiiToken-prod-Backup"
POINTS = ["arn:aws:backup:us-east-2:111122223333:recovery-point:1",
          "arn:aws:backup:us-east-2:111122223333:recovery-point:2"]  # fmt: skip


def test_only_the_backup_administrator_runs_the_backup_targets():
    require_backup_admin("arn:aws:sts::1:assumed-role/pii-token-backup-admin/s", "backup")
    for arn in (
        "arn:aws:sts::1:assumed-role/pii-token-key-admin/s",
        "arn:aws:sts::1:assumed-role/pii-token-restore/s",
        "arn:aws:iam::1:user/pii-token-backup-admin",
    ):
        with pytest.raises(SystemExit, match="BACKUP_ADMIN_PROFILE"):
            require_backup_admin(arn, "backup")


@pytest.mark.parametrize("given, expected", [("", RETENTION_DAYS), ("1", 1), ("35", 35)])
def test_retention_of_a_backup_on_demand(given, expected):
    assert retention_days(given) == expected


@pytest.mark.parametrize("given", ["0", "-1", "x", "1.5"])
def test_invalid_retention_is_refused(given):
    with pytest.raises(SystemExit, match="DAYS"):
        retention_days(given)


class Kms:
    def __init__(self, state="Enabled", rotation=True, sids=None):
        self.state, self.rotation = state, rotation
        self.sids = sids or ["BackupAdmin", "OnlyBackupAdminManages", "OnlyBackupAdminGrants"]
        self.scheduled = []

    def describe_key(self, KeyId):
        return {"KeyMetadata": {"KeyState": self.state, "Arn": KeyId}}

    def get_key_rotation_status(self, KeyId):
        return {"KeyRotationEnabled": self.rotation}

    def get_key_policy(self, KeyId):
        return {"Policy": json.dumps({"Statement": [{"Sid": s} for s in self.sids]})}

    def schedule_key_deletion(self, KeyId, PendingWindowInDays):
        self.scheduled.append((KeyId, PendingWindowInDays))

    def get_paginator(self, name):
        assert name == "list_keys"

        class Pages:
            def paginate(self):
                return [{"Keys": []}]

        return Pages()


class Backup:
    """An in-memory backup vault with its plan; records the order of destructive calls."""

    def __init__(self, key=KEY, days=RETENTION_DAYS, points=(), states=("COMPLETED",), sids=None):
        self.key, self.days, self.points = key, days, list(points)
        self.states = list(states)
        designed = ["NoRecoveryPointRemoval", "OnlyBackupAdminChangesPolicy"]
        self.sids = designed if sids is None else sids
        self.calls = []
        self.vault = True
        self.started = None

    class exceptions:
        class ResourceNotFoundException(Exception):
            pass

    def describe_backup_vault(self, BackupVaultName):
        # AWS Backup answers a missing vault with AccessDeniedException, "Insufficient
        # privileges to perform this action" (measured), which a real denial also looks like.
        if not self.vault:
            raise ClientError({"Error": {"Code": "AccessDeniedException",
                                         "Message": "Insufficient privileges"}}, "x")  # fmt: skip
        return {"EncryptionKeyArn": self.key, "NumberOfRecoveryPoints": len(self.points)}

    def list_backup_vaults(self):
        return {"BackupVaultList": [{"BackupVaultName": VAULT}] if self.vault else []}

    def get_backup_vault_access_policy(self, BackupVaultName):
        if self.sids == []:
            raise self.exceptions.ResourceNotFoundException()
        return {"Policy": json.dumps({"Statement": [{"Sid": s} for s in self.sids]})}

    def get_backup_plan(self, BackupPlanId):
        return {"BackupPlan": {"Rules": [{"Lifecycle": {"DeleteAfterDays": self.days}}]}}

    def list_backup_selections(self, BackupPlanId):
        return {"BackupSelectionsList": [{"SelectionId": "s1"}]}

    def get_backup_selection(self, BackupPlanId, SelectionId):
        table = "arn:aws:dynamodb:us-east-2:111122223333:table/pii-token-prod-vault"
        return {"BackupSelection": {"Resources": [table]}}

    def get_paginator(self, name):
        assert name == "list_recovery_points_by_backup_vault"
        points = self.points

        class Pages:
            def paginate(self, BackupVaultName):
                return [{"RecoveryPoints": [{"RecoveryPointArn": p} for p in points]}]

        return Pages()

    def start_backup_job(self, **kwargs):
        self.started = kwargs
        return {"BackupJobId": "job-1", "RecoveryPointArn": POINTS[0]}

    def describe_backup_job(self, BackupJobId):
        state = self.states.pop(0) if len(self.states) > 1 else self.states[0]
        # The recovery point of the finished job differs from the one StartBackupJob returns
        # (measured).
        return {"State": state, "StatusMessage": "table not found", "RecoveryPointArn": POINTS[1]}

    def delete_backup_vault_access_policy(self, BackupVaultName):
        self.calls.append("delete-policy")
        self.sids = []

    def delete_recovery_point(self, BackupVaultName, RecoveryPointArn):
        self.calls.append(f"delete-point {RecoveryPointArn[-1]}")
        self.points.remove(RecoveryPointArn)

    def delete_backup_vault(self, BackupVaultName):
        self.calls.append("delete-vault")
        self.vault = False


class Cfn:
    def __init__(self, exists=True):
        self.exists, self.deleted = exists, []

    def describe_stacks(self, StackName):
        if not self.exists:
            raise ClientError({"Error": {"Code": "ValidationError",
                                         "Message": "does not exist"}}, "x")  # fmt: skip
        return {"Stacks": [{"StackStatus": "CREATE_COMPLETE", "Outputs": [
            {"OutputKey": "BackupKeyArn", "OutputValue": KEY},
            {"OutputKey": "BackupVaultName", "OutputValue": VAULT},
            {"OutputKey": "BackupPlanId", "OutputValue": "plan-1"},
        ]}]}  # fmt: skip

    def delete_stack(self, StackName):
        self.deleted.append(StackName)
        self.exists = False

    def get_waiter(self, name):
        class Waiter:
            def wait(self, **kwargs):
                return None

        return Waiter()


def test_a_backup_as_designed_has_no_problems():
    assert check_backup(Cfn(), Kms(), Backup(), N) == []


@pytest.mark.parametrize(
    "kms, vault, expected",
    [
        (Kms(state="Disabled"), Backup(), "BackupKeyArn: Disabled"),
        (Kms(rotation=False), Backup(), "rotation off"),
        (Kms(sids=["BackupAdmin"]), Backup(), "key policy statements"),
        (Kms(), Backup(key="arn:aws:kms:us-east-2:111122223333:key/other"), "not the stack's key"),
        (Kms(), Backup(sids=["NoRecoveryPointRemoval"]), "vault policy statements"),
        (Kms(), Backup(days=7), "retention 7"),
    ],
)
def test_each_departure_from_the_design_is_reported(kms, vault, expected):
    (problem,) = check_backup(Cfn(), kms, vault, N)
    assert expected in problem


def test_a_backup_on_demand_names_the_vault_table_and_the_backup_service_role():
    vault = Backup(states=["RUNNING", "COMPLETED"])
    assert backup_now(vault, N, 1, wait=0) == POINTS[1]
    assert vault.started["BackupVaultName"] == VAULT
    assert vault.started["ResourceArn"].endswith(":table/pii-token-prod-vault")
    assert vault.started["IamRoleArn"].endswith(":role/pii-token/pii-token-backup-service")
    assert vault.started["Lifecycle"] == {"DeleteAfterDays": 1}


@pytest.mark.parametrize("state", ["FAILED", "ABORTED", "EXPIRED", "PARTIAL"])
def test_a_backup_job_that_does_not_complete_stops_with_its_message(state):
    with pytest.raises(SystemExit, match=f"{state}: table not found"):
        backup_now(Backup(states=[state]), N, RETENTION_DAYS, wait=0)


def test_destroy_removes_in_order_stack_policy_points_vault_key():
    cfn, kms, vault = Cfn(), Kms(), Backup(points=POINTS)
    destroy(cfn, kms, vault, N, confirm=STACK, interactive=False, wait=0)
    assert cfn.deleted == [STACK]
    assert vault.calls == ["delete-policy", "delete-point 1", "delete-point 2", "delete-vault"]
    assert kms.scheduled == [(KEY, 7)]


def test_destroy_without_the_typed_stack_name_deletes_nothing():
    cfn, kms, vault = Cfn(), Kms(), Backup(points=POINTS)
    with pytest.raises(SystemExit, match="did not match"):
        destroy(cfn, kms, vault, N, confirm="", interactive=False, wait=0)
    assert cfn.deleted == [] and vault.calls == [] and kms.scheduled == []


def test_destroy_resumes_after_the_stack_is_gone():
    cfn, kms, vault = Cfn(exists=False), Kms(), Backup(points=POINTS[:1], sids=[])
    destroy(cfn, kms, vault, N, confirm=STACK, interactive=False, wait=0)
    assert cfn.deleted == []
    assert vault.calls == ["delete-point 1", "delete-vault"]
    assert kms.scheduled == [(KEY, 7)]


def test_destroy_with_nothing_left_reports_it():
    cfn, kms, vault = Cfn(exists=False), Kms(), Backup()
    vault.vault = False
    destroy(cfn, kms, vault, N, confirm=STACK, interactive=False, wait=0)
    assert vault.calls == [] and kms.scheduled == []


def test_a_pull_requests_environment_has_no_backups():
    require_retained(N)
    require_retained(names("dev", "111122223333", "us-east-2", "abcdef12", "test"))
    with pytest.raises(SystemExit, match="pull request"):
        require_retained(names("pr-1", "111122223333", "us-east-2", "abcdef12", "test"))
