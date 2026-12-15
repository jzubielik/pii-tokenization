import json
from datetime import UTC, datetime, timedelta

import pytest
from botocore.exceptions import ClientError

from infra.naming import names
from scripts.restore import (
    await_execution,
    await_job,
    await_table,
    check_and_tag,
    choose_point,
    point_in_time,
    protect,
    require_key,
    require_restore,
    require_table_absent,
    require_window,
    start,
    start_pitr,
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

    ttl = {"TimeToLiveStatus": "DISABLED"}
    ttl_updates = 0

    def describe_time_to_live(self, TableName):
        return {"TimeToLiveDescription": self.ttl}

    def update_time_to_live(self, TableName, TimeToLiveSpecification):
        self.ttl = {"TimeToLiveStatus": "ENABLING",
                    "AttributeName": TimeToLiveSpecification["AttributeName"]}  # fmt: skip
        assert TimeToLiveSpecification["Enabled"] is True
        self.ttl_updates += 1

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


def test_the_restored_table_gets_its_protection_point_in_time_recovery_and_time_to_live():
    """An import does not write them and the next deploy sees no change (measured for the
    first two), and a restored table has none of them (DynamoDB guide), so the restore sets
    them."""
    dynamo = Dynamo()
    protect(dynamo, N)
    assert dynamo.protected is True and dynamo.pitr is True
    assert dynamo.ttl == {"TimeToLiveStatus": "ENABLING", "AttributeName": "expiresAt"}


def test_a_resumed_restore_protects_again_without_a_second_update():
    dynamo = Dynamo()
    protect(dynamo, N)
    protect(dynamo, N)
    assert dynamo.updates == 1 and dynamo.ttl_updates == 1
    assert dynamo.protected is True and dynamo.pitr is True


def test_time_to_live_on_another_attribute_stops_the_restore():
    dynamo = Dynamo()
    dynamo.ttl = {"TimeToLiveStatus": "ENABLED", "AttributeName": "other"}
    with pytest.raises(SystemExit, match="expiresAt"):
        protect(dynamo, N)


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


# ---- A restore to a point in time (AWS-RestoreDynamoDbTable, docs/adr/0016) ----------------

PITR_TABLE = TABLE + "-pitr"
WHEN = datetime(2026, 12, 15, 10, 30, tzinfo=UTC)


@pytest.mark.parametrize(
    ("given", "expected"),
    [("2026-12-15T10:30:00Z", WHEN), ("2026-12-15T11:30:00+01:00", WHEN)],
)
def test_the_point_in_time_is_a_time_with_its_zone_read_as_utc(given, expected):
    assert point_in_time(given) == expected


@pytest.mark.parametrize("given", ["2026-12-15T10:30:00", "15/12/2026 10:30", "yesterday"])
def test_a_point_in_time_without_a_zone_or_not_iso_is_refused(given):
    with pytest.raises(SystemExit, match="POINT_IN_TIME"):
        point_in_time(given)


class Tables:
    """DynamoDB with tables by name: (arn, status, key)."""

    def __init__(self, tables, pitr=True):
        self.tables, self.pitr = dict(tables), pitr

    class exceptions:
        class ResourceNotFoundException(Exception):
            pass

    def describe_table(self, TableName):
        if TableName not in self.tables:
            raise self.exceptions.ResourceNotFoundException()
        arn, status, key = self.tables[TableName]
        sse = {"SSEType": "KMS", "KMSMasterKeyArn": key}
        return {"Table": {"TableArn": arn, "TableStatus": status, "SSEDescription": sse}}

    def describe_continuous_backups(self, TableName):
        found = {"PointInTimeRecoveryStatus": "ENABLED" if self.pitr else "DISABLED"}
        if self.pitr:
            found |= {"EarliestRestorableDateTime": WHEN - timedelta(days=35),
                      "LatestRestorableDateTime": WHEN + timedelta(minutes=5)}  # fmt: skip
        return {"ContinuousBackupsDescription": {"PointInTimeRecoveryDescription": found}}


def test_the_point_must_lie_in_the_recovery_window_of_the_vault():
    tables = Tables({"pii-token-prod-vault": (TABLE, "ACTIVE", KEY)})
    require_window(tables, "pii-token-prod-vault", WHEN)
    for outside in (WHEN - timedelta(days=36), WHEN + timedelta(hours=1)):
        with pytest.raises(SystemExit, match="outside the recovery window"):
            require_window(tables, "pii-token-prod-vault", outside)
    with pytest.raises(SystemExit, match="point-in-time recovery is off"):
        require_window(Tables(tables.tables, pitr=False), "pii-token-prod-vault", WHEN)


class Ssm:
    def __init__(self, states=("Success",), document="AWS-RestoreDynamoDbTable",
                 target="pii-token-prod-vault-pitr"):  # fmt: skip
        self.states, self.document, self.target = list(states), document, target
        self.started = None

    def start_automation_execution(self, **kwargs):
        self.started = kwargs
        return {"AutomationExecutionId": "exec-1"}

    def get_automation_execution(self, AutomationExecutionId):
        state = self.states.pop(0) if len(self.states) > 1 else self.states[0]
        return {"AutomationExecution": {
            "AutomationExecutionStatus": state, "DocumentName": self.document,
            "Parameters": {"TargetTableName": [self.target]},
            "FailureMessage": "AccessDenied on RestoreTableToPointInTime"}}  # fmt: skip


def test_the_copy_restores_the_vault_at_the_point_into_the_temporary_table_under_the_vault_key():
    ssm = Ssm()
    assert start_pitr(ssm, N, TABLE, "pii-token-prod-vault-pitr", KEY, WHEN) == "exec-1"
    assert ssm.started["DocumentName"] == "AWS-RestoreDynamoDbTable"
    assert ssm.started["DocumentVersion"] == "1"
    p = ssm.started["Parameters"]
    assert p["SourceTableArn"] == [TABLE] and p["TargetTableName"] == ["pii-token-prod-vault-pitr"]
    assert p["RestoreDateTime"] == ["15/12/2026 10:30:00"]
    # The vault has point-in-time recovery: the runbook must not turn it on and restore the
    # latest time instead of the one asked for.
    assert p["EnablePointInTimeRecoverAsNeeded"] == ["false"]
    assert json.loads(p["SseSpecificationOverride"][0]) == {
        "Enabled": True, "SSEType": "KMS", "KMSMasterKeyId": KEY
    }  # fmt: skip
    assert p["AutomationAssumeRole"] == [
        "arn:aws:iam::111122223333:role/pii-token/pii-token-pitr-automation"
    ]  # fmt: skip


def test_the_finish_restores_the_temporary_table_to_the_vaults_name_at_its_latest_time():
    ssm = Ssm()
    start_pitr(ssm, N, PITR_TABLE, "pii-token-prod-vault", KEY, None)
    p = ssm.started["Parameters"]
    assert p["SourceTableArn"] == [PITR_TABLE] and p["TargetTableName"] == ["pii-token-prod-vault"]
    # The copy has no point-in-time recovery: the runbook turns it on and restores the latest
    # time, ignoring RestoreDateTime, which its parameters require all the same.
    assert p["EnablePointInTimeRecoverAsNeeded"] == ["true"]
    assert p["RestoreDateTime"][0]


def test_an_execution_is_awaited_and_its_failure_stops_with_its_message():
    await_execution(Ssm(states=["InProgress", "Success"]), "exec-1",
                    "pii-token-prod-vault-pitr", wait=0)  # fmt: skip
    for state in ("Failed", "TimedOut", "Cancelled"):
        with pytest.raises(SystemExit, match=f"{state}: AccessDenied"):
            await_execution(Ssm(states=[state]), "exec-1", "pii-token-prod-vault-pitr", wait=0)


def test_a_resumed_execution_of_another_document_or_table_stops():
    with pytest.raises(SystemExit, match="not a restore into pii-token-prod-vault-pitr"):
        await_execution(Ssm(document="AWS-Other"), "exec-1", "pii-token-prod-vault-pitr", wait=0)
    with pytest.raises(SystemExit, match="not a restore into pii-token-prod-vault-pitr"):
        await_execution(Ssm(target="pii-token-prod-vault"), "exec-1",
                        "pii-token-prod-vault-pitr", wait=0)  # fmt: skip


def test_the_restored_table_is_awaited_until_active():
    class Creating(Tables):
        calls = 0

        def describe_table(self, TableName):
            self.calls += 1
            if self.calls == 1:
                raise self.exceptions.ResourceNotFoundException()
            status = "CREATING" if self.calls == 2 else "ACTIVE"
            return {"Table": {"TableArn": PITR_TABLE, "TableStatus": status}}

    tables = Creating({})
    await_table(tables, "pii-token-prod-vault-pitr", wait=0)
    assert tables.calls == 3


def test_the_temporary_table_must_be_under_the_vault_key():
    other = "arn:aws:kms:us-east-2:111122223333:key/other"
    require_key(Tables({"pii-token-prod-vault-pitr": (PITR_TABLE, "ACTIVE", KEY)}),
                "pii-token-prod-vault-pitr", KEY)  # fmt: skip
    with pytest.raises(SystemExit, match="not encrypted with the vault key"):
        require_key(Tables({"pii-token-prod-vault-pitr": (PITR_TABLE, "ACTIVE", other)}),
                    "pii-token-prod-vault-pitr", KEY)  # fmt: skip
