"""The vault table restored, as the restore operator (pii-token-restore, RESTORE_PROFILE in
[account.<name>]), in either release stage (docs/adr/0018). From a recovery point of AWS
Backup: make restore ENV=<env> [RECOVERY_POINT=<arn>]. To a point in time (docs/adr/0016):
make restore ENV=<env> POINT_IN_TIME=<ISO 8601 time with its zone>, then, after the damaged
table was deleted, make restore ENV=<env> FROM_PITR=1.

From a recovery point:

1. the vault key comes from the Keys stack, which a destroy leaves in place on a prod account
   and with KEEP_KEYS=1 on a test account;
2. the table must not exist: DynamoDB restores into a new table only;
3. the recovery point is the one named, or the latest completed one of the vault;
4. AWS Backup restores it with the restore service role under the table's fixed name,
   encrypted with the vault key. The key is always named: a recovery point managed by AWS
   Backup is otherwise restored under a key owned by DynamoDB (AWS Backup developer guide,
   "Restore a Amazon DynamoDB table"), outside the vault key's policy;
5. the table's key is checked, and the table gets the project and env tags by which make
   import-plan finds retained data;
6. deletion protection, point-in-time recovery and time to live are turned on (protect).

A run that stops after step 4 started the job is resumed with RESTORE_JOB=<id>, the job it
printed: the job is awaited, its recovery point and created table are checked, and steps 5
and 6 run, each of which may run again. The table is then adopted like any retained data: make
import-plan, make import, make deploy (scripts/adopt.py), and make erase-replay deletes the
entries of the erasures recorded after the recovery point was taken (runbook, Erase a person's
data).

To a point in time, with the AWS-owned runbook AWS-RestoreDynamoDbTable at the version
reviewed, run by Systems Manager Automation with pii-token-pitr-automation, the role DynamoDB
requires to read and write a restored table; the operator reads no item. DynamoDB restores into
a new table only, and a deleted table keeps no earlier point, so:

1. copy: while the damaged vault table exists, the point must lie in its recovery window; the
   runbook restores it at that point into pii-token-<env>-vault-pitr under the vault key, whose
   key is then checked;
2. the account administrator removes the stacks and deletes the damaged table (runbook,
   Restore from a backup);
3. finish (FROM_PITR=1): the runbook restores the temporary table under the vault's name, at
   its latest time, after turning its point-in-time recovery on; steps 5 and 6 above follow,
   and the account administrator deletes the temporary table.

Each run prints the execution it starts; RESTORE_EXECUTION=<id> resumes it.
"""

from __future__ import annotations

import json
import os
import sys
import time
from datetime import UTC, datetime
from typing import Any

import boto3

from infra.naming import (
    PITR_AUTOMATION_ROLE,
    PITR_DOCUMENT,
    PITR_DOCUMENT_VERSION,
    PROJECT,
    RESTORE_ROLE,
    RESTORE_SERVICE_ROLE,
    ROLE_PATH,
)
from piitoken.vault import EXPIRES_AT
from scripts.backup import ATTEMPTS, outputs, require_retained
from scripts.deploy import environment, stack_exists
from scripts.keys import require_role

NOT_COMPLETED = ("FAILED", "ABORTED")
# AutomationExecutionStatus values after which the execution makes no further progress.
EXECUTION_ENDED = ("Failed", "TimedOut", "Cancelled", "CompletedWithFailure", "Rejected")


def require_restore(caller_arn: str) -> None:
    require_role(caller_arn, RESTORE_ROLE, "restore", "RESTORE_PROFILE")


def vault_key_arn(cfn: Any, n: Any) -> str:
    stack = n.stack("Keys")
    if not stack_exists(cfn, stack):
        raise SystemExit(f"{stack} is not deployed, so the vault key is unknown: "
                         f"make keys ENV={n.env} first on a prod account, "
                         f"make deploy ENV={n.env} on a test account; nothing done")  # fmt: skip
    return outputs(cfn, stack)["VaultKeyArn"]


def require_table_absent(dynamodb: Any, n: Any) -> None:
    table = n.resource("vault")
    try:
        dynamodb.describe_table(TableName=table)
    except dynamodb.exceptions.ResourceNotFoundException:
        return
    raise SystemExit(f"{table} exists: DynamoDB restores into a new table only; nothing done")


def choose_point(backup: Any, n: Any, given: str) -> tuple[str, datetime]:
    """The recovery point to restore and its creation time: the one given, or the latest
    completed one of the environment's vault."""
    vault = n.resource("backup")
    pages = backup.get_paginator("list_recovery_points_by_backup_vault")
    completed = {
        p["RecoveryPointArn"]: p["CreationDate"]
        for page in pages.paginate(BackupVaultName=vault)
        for p in page["RecoveryPoints"]
        if p["Status"] == "COMPLETED"
    }
    if given:
        if given not in completed:
            raise SystemExit(f"{given} is not a completed recovery point of {vault}; nothing done")
        return given, completed[given]
    if not completed:
        raise SystemExit(f"{vault} holds no completed recovery point; nothing done")
    latest = max(completed, key=lambda arn: completed[arn])
    return latest, completed[latest]


def start(backup: Any, n: Any, key: str, point: str, partition: str = "aws") -> str:
    path = ROLE_PATH.strip("/")
    job: str = backup.start_restore_job(
        RecoveryPointArn=point,
        IamRoleArn=f"arn:{partition}:iam::{n.account}:role/{path}/{RESTORE_SERVICE_ROLE}",
        ResourceType="DynamoDB",
        Metadata={
            "targetTableName": n.resource("vault"),
            "encryptionType": "KMS",
            "kmsMasterKeyArn": key,
        },
    )["RestoreJobId"]
    return job


def await_job(backup: Any, n: Any, job: str, wait: int = 10) -> None:
    """Returns when the job completed and created the vault table; stops on a failed job, on
    a job that restored into another table, or after ATTEMPTS."""
    for _ in range(ATTEMPTS):
        found = backup.describe_restore_job(RestoreJobId=job)
        if found["Status"] == "COMPLETED":
            created = found.get("CreatedResourceArn", "")
            if not created.endswith(f":table/{n.resource('vault')}"):
                raise SystemExit(f"restore job {job} created {created or 'no resource'}, not "
                                 f"{n.resource('vault')}; nothing done")  # fmt: skip
            return
        if found["Status"] in NOT_COMPLETED:
            raise SystemExit(f"restore job {job}: {found['Status']}: "
                             f"{found.get('StatusMessage', 'no message')}")  # fmt: skip
        time.sleep(wait)
    raise SystemExit(f"restore job {job}: not completed after {ATTEMPTS * wait} s; "
                     "see the AWS Backup console")  # fmt: skip


def require_key(dynamodb: Any, name: str, key: str) -> dict[str, Any]:
    """The table's description; stops unless it is encrypted with the vault key."""
    table: dict[str, Any] = dynamodb.describe_table(TableName=name)["Table"]
    sse = table.get("SSEDescription", {})
    if sse.get("SSEType") != "KMS" or sse.get("KMSMasterKeyArn") != key:
        raise SystemExit(
            f"{name} is not encrypted with the vault key {key} "
            f"(found {sse.get('KMSMasterKeyArn', 'a key owned by DynamoDB')}): it holds personal "
            "data outside the vault key's policy. Delete it as the account administrator "
            f"(aws dynamodb delete-table --table-name {name}) and restore again."
        )
    return table


def check_and_tag(dynamodb: Any, n: Any, key: str) -> None:
    """Stops unless the restored table is encrypted with the vault key; then tags it."""
    table = require_key(dynamodb, n.resource("vault"), key)
    dynamodb.tag_resource(
        ResourceArn=table["TableArn"],
        Tags=[{"Key": "project", "Value": PROJECT}, {"Key": "env", "Value": n.env}],
    )


def protect(dynamodb: Any, n: Any) -> None:
    """Deletion protection, point-in-time recovery and time to live, as the Vault stack declares
    them. A restored table has none of them (DynamoDB guide, "Restore a table in DynamoDB"),
    make import does not write them and the following deploy sees no change in the template,
    so without this the table would stay unprotected (measured for the first two) and expired
    entries would never be deleted (docs/adr/0004)."""
    table = n.resource("vault")
    if not dynamodb.describe_table(TableName=table)["Table"].get("DeletionProtectionEnabled"):
        dynamodb.update_table(TableName=table, DeletionProtectionEnabled=True)
        dynamodb.get_waiter("table_exists").wait(TableName=table)
    dynamodb.update_continuous_backups(
        TableName=table,
        PointInTimeRecoverySpecification={"PointInTimeRecoveryEnabled": True},
    )
    ttl = dynamodb.describe_time_to_live(TableName=table)["TimeToLiveDescription"]
    if ttl.get("TimeToLiveStatus") in ("ENABLED", "ENABLING"):
        if ttl.get("AttributeName") != EXPIRES_AT:
            raise SystemExit(f"{table}: time to live is on {ttl.get('AttributeName')}, not "
                             f"{EXPIRES_AT}; change it as the account administrator")  # fmt: skip
        return
    dynamodb.update_time_to_live(
        TableName=table, TimeToLiveSpecification={"Enabled": True, "AttributeName": EXPIRES_AT}
    )


def point_in_time(value: str) -> datetime:
    """POINT_IN_TIME: an ISO 8601 time with its zone, as UTC."""
    try:
        when = datetime.fromisoformat(value)
    except ValueError:
        when = None
    if when is None or when.tzinfo is None:
        raise SystemExit(f"POINT_IN_TIME={value!r}: an ISO 8601 time with its zone, for example "
                         "2026-12-15T10:30:00Z; nothing done")  # fmt: skip
    return when.astimezone(UTC)


def require_window(dynamodb: Any, table: str, when: datetime) -> None:
    """Stops unless the table's point-in-time recovery holds the time."""
    found = dynamodb.describe_continuous_backups(TableName=table)
    pitr = found["ContinuousBackupsDescription"]["PointInTimeRecoveryDescription"]
    if pitr.get("PointInTimeRecoveryStatus") != "ENABLED":
        raise SystemExit(f"{table}: point-in-time recovery is off; nothing done")
    earliest, latest = pitr["EarliestRestorableDateTime"], pitr["LatestRestorableDateTime"]
    if not earliest <= when <= latest:
        raise SystemExit(f"{when:%Y-%m-%d %H:%M:%S} UTC is outside the recovery window of "
                         f"{table}, {earliest:%Y-%m-%d %H:%M:%S} to {latest:%Y-%m-%d %H:%M:%S} "
                         "UTC; nothing done")  # fmt: skip


def start_pitr(
    ssm: Any, n: Any, source_arn: str, target: str, key: str, when: datetime | None,
    partition: str = "aws",
) -> str:  # fmt: skip
    """Starts AWS-RestoreDynamoDbTable: source_arn at the time when into the table target, under
    the vault key, as pii-token-pitr-automation. when=None is for a source without
    point-in-time recovery: the runbook turns it on and restores the latest time."""
    path = ROLE_PATH.strip("/")
    # The runbook requires RestoreDateTime even when it restores the latest time.
    at = when or datetime.now(UTC)
    execution: str = ssm.start_automation_execution(
        DocumentName=PITR_DOCUMENT,
        DocumentVersion=PITR_DOCUMENT_VERSION,
        Parameters={
            "SourceTableArn": [source_arn],
            "TargetTableName": [target],
            "RestoreDateTime": [at.strftime("%d/%m/%Y %H:%M:%S")],
            "EnablePointInTimeRecoverAsNeeded": ["false" if when else "true"],
            "SseSpecificationOverride": [
                json.dumps({"Enabled": True, "SSEType": "KMS", "KMSMasterKeyId": key})
            ],
            "AutomationAssumeRole": [
                f"arn:{partition}:iam::{n.account}:role/{path}/{PITR_AUTOMATION_ROLE}"
            ],
        },
    )["AutomationExecutionId"]
    return execution


def await_execution(ssm: Any, execution: str, target: str, wait: int = 10) -> None:
    """Returns when the execution of AWS-RestoreDynamoDbTable into target succeeded; stops on
    an execution of anything else, on an ended one, or after ATTEMPTS."""
    for _ in range(ATTEMPTS):
        found = ssm.get_automation_execution(AutomationExecutionId=execution)
        found = found["AutomationExecution"]
        if (found.get("DocumentName") != PITR_DOCUMENT
                or found.get("Parameters", {}).get("TargetTableName") != [target]):  # fmt: skip
            raise SystemExit(f"execution {execution} is not a restore into {target}; nothing done")
        status = found["AutomationExecutionStatus"]
        if status == "Success":
            return
        if status in EXECUTION_ENDED:
            raise SystemExit(f"execution {execution}: {status}: "
                             f"{found.get('FailureMessage', 'no message')}")  # fmt: skip
        time.sleep(wait)
    raise SystemExit(f"execution {execution}: not completed after {ATTEMPTS * wait} s; see "
                     "the Systems Manager console")  # fmt: skip


def await_table(dynamodb: Any, table: str, wait: int = 10) -> None:
    """Returns when the table a restore creates is ACTIVE: the runbook succeeds once the
    restore has started."""
    for _ in range(ATTEMPTS):
        try:
            if dynamodb.describe_table(TableName=table)["Table"]["TableStatus"] == "ACTIVE":
                return
        except dynamodb.exceptions.ResourceNotFoundException:
            pass
        time.sleep(wait)
    raise SystemExit(f"{table}: not ACTIVE after {ATTEMPTS * wait} s")


def table_arn(dynamodb: Any, table: str, missing: str) -> str:
    try:
        arn: str = dynamodb.describe_table(TableName=table)["Table"]["TableArn"]
    except dynamodb.exceptions.ResourceNotFoundException:
        raise SystemExit(f"{table} does not exist: {missing}; nothing done") from None
    return arn


def restore_copy(dynamodb: Any, ssm: Any, n: Any, key: str, partition: str) -> None:
    """Phase 1 of a restore to a point in time: the vault at POINT_IN_TIME into the temporary
    table."""
    vault, copy = n.resource("vault"), n.resource("vault-pitr")
    when = point_in_time(os.environ["POINT_IN_TIME"])
    execution = os.environ.get("RESTORE_EXECUTION", "")
    if execution:
        print(f"restore: resuming execution {execution} into {copy}")
    else:
        source = table_arn(dynamodb, vault, "a deleted table keeps no earlier point; restore "
                           "from a recovery point of AWS Backup instead")  # fmt: skip
        try:
            dynamodb.describe_table(TableName=copy)
        except dynamodb.exceptions.ResourceNotFoundException:
            pass
        else:
            raise SystemExit(f"{copy} exists: finish with FROM_PITR=1, or have the account "
                             "administrator delete it; nothing done")  # fmt: skip
        require_window(dynamodb, vault, when)
        print(f"restore: {vault} at {when:%Y-%m-%d %H:%M:%S} UTC into {copy}, vault key {key}")
        execution = start_pitr(ssm, n, source, copy, key, when, partition=partition)
        print(f"restore: execution {execution}; if this command stops, run it again with "
              f"RESTORE_EXECUTION={execution}")  # fmt: skip
    await_execution(ssm, execution, copy)
    await_table(dynamodb, copy)
    require_key(dynamodb, copy, key)
    print(f"restore: {copy} holds the vault at {when:%Y-%m-%d %H:%M:%S} UTC under the vault key")
    print(f"restore: the account administrator now runs make destroy ENV={n.env} and deletes "
          f"{vault} (runbook, Restore from a backup), then make restore ENV={n.env} "
          "FROM_PITR=1")  # fmt: skip


def restore_finish(dynamodb: Any, ssm: Any, n: Any, key: str, partition: str) -> None:
    """Phase 2 of a restore to a point in time: the temporary table under the vault's name."""
    vault, copy = n.resource("vault"), n.resource("vault-pitr")
    execution = os.environ.get("RESTORE_EXECUTION", "")
    if execution:
        print(f"restore: resuming execution {execution} into {vault}")
    else:
        require_table_absent(dynamodb, n)
        source = table_arn(dynamodb, copy, f"run make restore ENV={n.env} POINT_IN_TIME=<time> "
                           "first, while the vault table exists")  # fmt: skip
        require_key(dynamodb, copy, key)
        print(f"restore: {copy} into {vault}, vault key {key}")
        execution = start_pitr(ssm, n, source, vault, key, None, partition=partition)
        print(f"restore: execution {execution}; if this command stops, run it again with "
              f"FROM_PITR=1 RESTORE_EXECUTION={execution}")  # fmt: skip
    await_execution(ssm, execution, vault)
    await_table(dynamodb, vault)


def main() -> int:
    session = boto3.Session()
    me, n = environment(session)
    require_restore(me["Arn"])
    require_retained(n)
    cfn, dynamodb, backup, ssm = (
        session.client(c) for c in ("cloudformation", "dynamodb", "backup", "ssm")
    )
    copy, finish = os.environ.get("POINT_IN_TIME", ""), os.environ.get("FROM_PITR", "") == "1"
    if copy and finish or (copy or finish) and os.environ.get("RECOVERY_POINT"):
        raise SystemExit("POINT_IN_TIME, FROM_PITR=1 and RECOVERY_POINT are separate restores; "
                         "name one; nothing done")  # fmt: skip
    if os.environ.get("RESTORE_EXECUTION") and not (copy or finish):
        raise SystemExit("RESTORE_EXECUTION resumes a restore to a point in time: add the "
                         "POINT_IN_TIME or FROM_PITR=1 of its start; nothing done")  # fmt: skip
    key = vault_key_arn(cfn, n)
    table = n.resource("vault")
    partition = me["Arn"].split(":")[1]
    if copy:
        restore_copy(dynamodb, ssm, n, key, partition)
        return 0
    job = os.environ.get("RESTORE_JOB", "")
    if finish:
        restore_finish(dynamodb, ssm, n, key, partition)
    elif job:
        print(f"restore: resuming restore job {job} into {table}")
    else:
        require_table_absent(dynamodb, n)
        point, created = choose_point(backup, n, os.environ.get("RECOVERY_POINT", ""))
        print(f"restore: {point} ({created:%Y-%m-%d %H:%M} UTC) into {table}, vault key {key}")
        job = start(backup, n, key, point, partition=partition)
        print(f"restore: restore job {job}; if this command stops, run it again with "
              f"RESTORE_JOB={job}")  # fmt: skip
    if not finish:
        await_job(backup, n, job)
    check_and_tag(dynamodb, n, key)
    protect(dynamodb, n)
    print(f"restore: {table} restored, encrypted with the vault key, tagged, protected against "
          "deletion, point-in-time recovery and time to live on")  # fmt: skip
    if finish:
        print(f"restore: the account administrator deletes {n.resource('vault-pitr')} once "
              "the restored table is adopted")  # fmt: skip
    print(f"restore: adopt it with make import-plan ENV={n.env}, make import ENV={n.env}, "
          f"make deploy ENV={n.env}, then make erase-replay ENV={n.env} as the eraser before "
          "the environment is used")  # fmt: skip
    return 0


if __name__ == "__main__":
    sys.exit(main())
