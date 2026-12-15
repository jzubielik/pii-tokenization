"""The vault table restored from a backup, as the restore operator (pii-token-restore,
RESTORE_PROFILE in [account.<name>]), in the prod release stage only: make restore ENV=<env>
[RECOVERY_POINT=<arn>].

1. the vault key comes from the Keys stack, which a destroy leaves in place on a prod account;
2. the table must not exist: DynamoDB restores into a new table only;
3. the recovery point is the one named, or the latest completed one of the vault;
4. AWS Backup restores it with the restore service role under the table's fixed name,
   encrypted with the vault key. The key is always named: a recovery point managed by AWS
   Backup is otherwise restored under a key owned by DynamoDB (AWS Backup developer guide,
   "Restore a Amazon DynamoDB table"), outside the vault key's policy;
5. the table's key is checked, and the table gets the project and env tags by which make
   import-plan finds retained data;
6. deletion protection and point-in-time recovery are turned on (protect).

A run that stops after step 4 started the job is resumed with RESTORE_JOB=<id>, the job it
printed: the job is awaited, its recovery point and created table are checked, and steps 5
and 6 run, each of which may run again. The table is then adopted like any retained data: make
import-plan, make import, make deploy (scripts/adopt.py), and make erase-replay deletes the
entries of the erasures recorded after the recovery point was taken (runbook, section 18.2).
"""

from __future__ import annotations

import os
import sys
import time
from datetime import datetime
from typing import Any

import boto3

from infra.naming import PROJECT, RESTORE_ROLE, RESTORE_SERVICE_ROLE, ROLE_PATH
from scripts.backup import ATTEMPTS, outputs, require_prod
from scripts.deploy import environment, stack_exists
from scripts.keys import require_role

NOT_COMPLETED = ("FAILED", "ABORTED")


def require_restore(caller_arn: str) -> None:
    require_role(caller_arn, RESTORE_ROLE, "restore", "RESTORE_PROFILE")


def vault_key_arn(cfn: Any, n: Any) -> str:
    stack = n.stack("Keys")
    if not stack_exists(cfn, stack):
        raise SystemExit(f"{stack} is not deployed, so the vault key is unknown: "
                         f"make keys ENV={n.env} first; nothing done")  # fmt: skip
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


def check_and_tag(dynamodb: Any, n: Any, key: str) -> None:
    """Stops unless the restored table is encrypted with the vault key; then tags it."""
    table = dynamodb.describe_table(TableName=n.resource("vault"))["Table"]
    sse = table.get("SSEDescription", {})
    if sse.get("SSEType") != "KMS" or sse.get("KMSMasterKeyArn") != key:
        raise SystemExit(
            f"{n.resource('vault')} is not encrypted with the vault key {key} "
            f"(found {sse.get('KMSMasterKeyArn', 'a key owned by DynamoDB')}): it holds personal "
            "data outside the vault key's policy. Delete it as the account administrator "
            f"(aws dynamodb delete-table --table-name {n.resource('vault')}) and restore again."
        )
    dynamodb.tag_resource(
        ResourceArn=table["TableArn"],
        Tags=[{"Key": "project", "Value": PROJECT}, {"Key": "env", "Value": n.env}],
    )


def protect(dynamodb: Any, n: Any) -> None:
    """Deletion protection and point-in-time recovery, as the Vault stack declares them. A
    restored table has neither, make import does not write them and the following deploy sees
    no change in the template, so without this the table would stay unprotected (measured)."""
    table = n.resource("vault")
    if not dynamodb.describe_table(TableName=table)["Table"].get("DeletionProtectionEnabled"):
        dynamodb.update_table(TableName=table, DeletionProtectionEnabled=True)
        dynamodb.get_waiter("table_exists").wait(TableName=table)
    dynamodb.update_continuous_backups(
        TableName=table,
        PointInTimeRecoverySpecification={"PointInTimeRecoveryEnabled": True},
    )


def main() -> int:
    session = boto3.Session()
    me, n = environment(session)
    require_restore(me["Arn"])
    require_prod(n)
    cfn, dynamodb, backup = (session.client(c) for c in ("cloudformation", "dynamodb", "backup"))
    key = vault_key_arn(cfn, n)
    table = n.resource("vault")
    job = os.environ.get("RESTORE_JOB", "")
    if job:
        print(f"restore: resuming restore job {job} into {table}")
    else:
        require_table_absent(dynamodb, n)
        point, created = choose_point(backup, n, os.environ.get("RECOVERY_POINT", ""))
        print(f"restore: {point} ({created:%Y-%m-%d %H:%M} UTC) into {table}, vault key {key}")
        job = start(backup, n, key, point, partition=me["Arn"].split(":")[1])
        print(f"restore: restore job {job}; if this command stops, run it again with "
              f"RESTORE_JOB={job}")  # fmt: skip
    await_job(backup, n, job)
    check_and_tag(dynamodb, n, key)
    protect(dynamodb, n)
    print(f"restore: {table} restored, encrypted with the vault key, tagged, protected against "
          "deletion, point-in-time recovery on")  # fmt: skip
    print(f"restore: adopt it with make import-plan ENV={n.env}, make import ENV={n.env}, "
          f"make deploy ENV={n.env}, then make erase-replay ENV={n.env} as the eraser before "
          "the environment is used")  # fmt: skip
    return 0


if __name__ == "__main__":
    sys.exit(main())
