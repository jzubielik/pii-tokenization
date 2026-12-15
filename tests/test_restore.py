from datetime import UTC, datetime

import pytest
from botocore.exceptions import ClientError

from infra.naming import names
from scripts.restore import (
    await_job,
    check_and_tag,
    choose_point,
    protect,
    require_restore,
    require_table_absent,
    start,
    vault_key_arn,
)

N = names("prod", "111122223333", "us-east-2", "abcdef12", "prod")
KEY = "arn:aws:kms:us-east-2:111122223333:key/v1"
TABLE = "arn:aws:dynamodb:us-east-2:111122223333:table/pii-token-prod-vault"
OLD = "arn:aws:backup:us-east-2:111122223333:recovery-point:old"
NEW = "arn:aws:backup:us-east-2:111122223333:recovery-point:new"


def test_only_the_restore_role_restores():
    require_restore("arn:aws:sts::1:assumed-role/pii-token-restore/s")
    for arn in (
        "arn:aws:sts::1:assumed-role/pii-token-backup-admin/s",
        "arn:aws:sts::1:assumed-role/pii-token-restore-service/s",
        "arn:aws:iam::1:user/pii-token-restore",
    ):
        with pytest.raises(SystemExit, match="RESTORE_PROFILE"):
            require_restore(arn)


class Cfn:
    def __init__(self, exists=True):
        self.exists = exists

    def describe_stacks(self, StackName):
        assert StackName == "PiiToken-prod-Keys"
        if not self.exists:
            raise ClientError({"Error": {"Code": "ValidationError",
                                         "Message": "does not exist"}}, "x")  # fmt: skip
        return {"Stacks": [{"StackStatus": "UPDATE_COMPLETE", "Outputs": [
            {"OutputKey": "VaultKeyArn", "OutputValue": KEY},
            {"OutputKey": "HmacKeyArn", "OutputValue": "arn:aws:kms:::key/h"},
        ]}]}  # fmt: skip


def test_the_vault_key_comes_from_the_keys_stack():
    assert vault_key_arn(Cfn(), N) == KEY
    with pytest.raises(SystemExit, match="make keys ENV=prod"):
        vault_key_arn(Cfn(exists=False), N)


class Dynamo:
    def __init__(self, exists=True, sse=None):
        self.exists = exists
        self.sse = {"SSEType": "KMS", "KMSMasterKeyArn": KEY} if sse is None else sse
        self.tagged = None

    class exceptions:
        class ResourceNotFoundException(Exception):
            pass

    def describe_table(self, TableName):
        assert TableName == "pii-token-prod-vault"
        if not self.exists:
            raise self.exceptions.ResourceNotFoundException()
        return {"Table": {"TableArn": TABLE, "SSEDescription": self.sse,
                          "DeletionProtectionEnabled": self.protected}}  # fmt: skip

    def tag_resource(self, ResourceArn, Tags):
        self.tagged = (ResourceArn, Tags)

    protected = False
    pitr = False

    updates = 0

    def update_table(self, TableName, DeletionProtectionEnabled):
        self.protected = DeletionProtectionEnabled
        self.updates += 1

    def update_continuous_backups(self, TableName, PointInTimeRecoverySpecification):
        self.pitr = PointInTimeRecoverySpecification["PointInTimeRecoveryEnabled"]

    def get_waiter(self, name):
        class Waiter:
            def wait(self, **kwargs):
                return None

        return Waiter()


def test_an_existing_table_stops_the_restore():
    require_table_absent(Dynamo(exists=False), N)
    with pytest.raises(SystemExit, match="pii-token-prod-vault exists"):
        require_table_absent(Dynamo(), N)


class Backup:
    def __init__(self, points=(), states=("COMPLETED",), created=TABLE):
        self.points, self.states, self.created = list(points), list(states), created
        self.started = None

    def get_paginator(self, name):
        assert name == "list_recovery_points_by_backup_vault"
        points = self.points

        class Pages:
            def paginate(self, BackupVaultName):
                assert BackupVaultName == "pii-token-prod-backup"
                return [{"RecoveryPoints": points}]

        return Pages()

    def start_restore_job(self, **kwargs):
        self.started = kwargs
        return {"RestoreJobId": "job-1"}

    def describe_restore_job(self, RestoreJobId):
        state = self.states.pop(0) if len(self.states) > 1 else self.states[0]
        return {"Status": state, "StatusMessage": "key is disabled",
                "CreatedResourceArn": self.created}  # fmt: skip


def point(arn: str, day: int, status: str = "COMPLETED") -> dict:
    return {"RecoveryPointArn": arn, "Status": status,
            "CreationDate": datetime(2026, 12, day, tzinfo=UTC)}  # fmt: skip


def test_the_latest_completed_recovery_point_is_chosen_unless_one_is_named():
    vault = Backup([point(OLD, 1), point(NEW, 3), point("arn:x:partial", 5, "PARTIAL")])
    assert choose_point(vault, N, "")[0] == NEW
    assert choose_point(vault, N, OLD)[0] == OLD


def test_a_named_recovery_point_must_be_a_completed_one_of_the_vault():
    vault = Backup([point(OLD, 1), point("arn:x:partial", 5, "PARTIAL")])
    for given in ("arn:aws:backup:us-east-2:111122223333:recovery-point:other", "arn:x:partial"):
        with pytest.raises(SystemExit, match="not a completed recovery point"):
            choose_point(vault, N, given)


def test_a_vault_without_completed_recovery_points_stops_the_restore():
    with pytest.raises(SystemExit, match="no completed recovery point"):
        choose_point(Backup([point(OLD, 1, "EXPIRED")]), N, "")


def test_the_restore_names_the_table_the_vault_key_and_the_restore_service_role():
    vault = Backup(states=["RUNNING", "COMPLETED"])
    assert start(vault, N, KEY, NEW) == "job-1"
    await_job(vault, N, "job-1", wait=0)
    assert vault.started["RecoveryPointArn"] == NEW
    assert vault.started["IamRoleArn"].endswith(":role/pii-token/pii-token-restore-service")
    assert vault.started["ResourceType"] == "DynamoDB"
    assert vault.started["Metadata"] == {
        "targetTableName": "pii-token-prod-vault",
        "encryptionType": "KMS",
        "kmsMasterKeyArn": KEY,
    }


@pytest.mark.parametrize("state", ["FAILED", "ABORTED"])
def test_a_restore_job_that_does_not_complete_stops_with_its_message(state):
    with pytest.raises(SystemExit, match=f"{state}: key is disabled"):
        await_job(Backup(states=[state]), N, "job-1", wait=0)


def test_a_table_under_the_vault_key_is_tagged_for_the_import():
    dynamo = Dynamo()
    check_and_tag(dynamo, N, KEY)
    assert dynamo.tagged == (TABLE, [
        {"Key": "project", "Value": "pii-tokenization"},
        {"Key": "env", "Value": "prod"},
    ])  # fmt: skip


def test_the_restored_table_gets_its_protection_and_point_in_time_recovery():
    """An import does not write them and the next deploy sees no change (measured), so the
    restore sets them."""
    dynamo = Dynamo()
    protect(dynamo, N)
    assert dynamo.protected is True and dynamo.pitr is True


def test_a_resumed_restore_protects_again_without_a_second_update():
    dynamo = Dynamo()
    protect(dynamo, N)
    protect(dynamo, N)
    assert dynamo.updates == 1 and dynamo.protected is True and dynamo.pitr is True


def test_a_resumed_job_that_created_another_table_stops():
    other = "arn:aws:dynamodb:us-east-2:111122223333:table/pii-token-prod-vault-copy"
    with pytest.raises(SystemExit, match="not pii-token-prod-vault"):
        await_job(Backup(created=other), N, "job-1", wait=0)
    with pytest.raises(SystemExit, match="created no resource"):
        await_job(Backup(created=""), N, "job-1", wait=0)


@pytest.mark.parametrize(
    "sse",
    [
        {},
        {"SSEType": "KMS", "KMSMasterKeyArn": "arn:aws:kms:us-east-2:111122223333:key/other"},
    ],
)
def test_a_table_under_any_other_key_stops_the_restore_untagged(sse):
    dynamo = Dynamo(sse=sse)
    with pytest.raises(SystemExit, match="not encrypted with the vault key"):
        check_and_tag(dynamo, N, KEY)
    assert dynamo.tagged is None
