"""PiiToken-<env>-Backup as the backup administrator (pii-token-backup-admin,
BACKUP_ADMIN_PROFILE in [account.<name>]), in either release stage (docs/adr/0018):

  deploy   make backup: the stack through a change set with the caller's credentials
           (scripts/keys.py apply_as_caller): changes printed, a replacement or removal of the
           backup key or vault refused, applied after "yes" (APPROVE=never without asking);
           then the result is checked against the design (check_backup).
  now      make backup-now: one backup of the vault table on demand, kept DAYS days (the
           plan's retention by default); waits for the job and prints the recovery point.
  destroy  make backup-destroy: deletes the environment's backups for good, after the stack
           name is typed (CONFIRM without a terminal): the stack (its plan stops; the vault and
           the key are retained), the vault's access policy, every recovery point, the vault,
           and the key scheduled for deletion (7 days, cancellable until then). A run that
           stopped half way is resumed by running it again.

The vault's access policy denies the deletion of recovery points to every person, this role
included: destroy removes the policy first, a separate call recorded in CloudTrail.
"""

from __future__ import annotations

import json
import os
import sys
import time
from typing import Any

import boto3

from infra.naming import (
    BACKUP_ADMIN_ROLE,
    BACKUP_SERVICE_ROLE,
    BACKUP_STACK_PART,
    ROLE_PATH,
)
from infra.stacks.backup import RETENTION_DAYS
from scripts.deploy import environment, stack_exists
from scripts.destroy import confirmed
from scripts.keys import apply_as_caller, orphan_keys, require_role

KEY_STATEMENTS = {"BackupAdmin", "OnlyBackupAdminManages", "OnlyBackupAdminGrants"}
VAULT_STATEMENTS = {"NoRecoveryPointRemoval", "OnlyBackupAdminChangesPolicy"}
# Backup job states that end a job without a usable recovery point (AWS Backup API,
# DescribeBackupJob).
NOT_COMPLETED = ("FAILED", "ABORTED", "EXPIRED", "PARTIAL")
ATTEMPTS = 360


def require_backup_admin(caller_arn: str, target: str) -> None:
    require_role(caller_arn, BACKUP_ADMIN_ROLE, target, "BACKUP_ADMIN_PROFILE")


def require_retained(n: Any) -> None:
    if n.ephemeral:
        raise SystemExit(f"{n.env} is a pull request's environment: its data goes with its "
                         "stacks, so it has no backups; nothing done")  # fmt: skip


def retention_days(given: str) -> int:
    """DAYS of make backup-now: whole days, at least 1; the plan's retention when not given."""
    if not given:
        return RETENTION_DAYS
    if not given.isdigit() or int(given) < 1:
        raise SystemExit(f"DAYS must be a whole number of days, at least 1: {given!r}")
    return int(given)


def table_arn(n: Any, partition: str) -> str:
    return f"arn:{partition}:dynamodb:{n.region}:{n.account}:table/{n.resource('vault')}"


def outputs(cfn: Any, stack: str) -> dict[str, str]:
    found = cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])
    return {o["OutputKey"]: o["OutputValue"] for o in found}


def sids(policy: str) -> set[str]:
    return {s.get("Sid") for s in json.loads(policy)["Statement"]}


def check_backup(cfn: Any, kms: Any, backup: Any, n: Any, partition: str = "aws") -> list[str]:
    """Problems found in the deployed backup; none when all is as designed. A policy is checked
    by the ids of its statements, not by their text."""
    out = outputs(cfn, n.stack(BACKUP_STACK_PART))
    key, vault, plan = out["BackupKeyArn"], out["BackupVaultName"], out["BackupPlanId"]
    problems = []
    state = kms.describe_key(KeyId=key)["KeyMetadata"]["KeyState"]
    if state != "Enabled":
        problems.append(f"BackupKeyArn: {state}")
    if not kms.get_key_rotation_status(KeyId=key)["KeyRotationEnabled"]:
        problems.append("BackupKeyArn: rotation off")
    found = sids(kms.get_key_policy(KeyId=key)["Policy"])
    if not KEY_STATEMENTS <= found:
        problems.append(f"BackupKeyArn: key policy statements {sorted(found)}")
    if backup.describe_backup_vault(BackupVaultName=vault)["EncryptionKeyArn"] != key:
        problems.append(f"{vault}: encrypted with a key that is not the stack's key")
    found = sids(backup.get_backup_vault_access_policy(BackupVaultName=vault)["Policy"])
    if not VAULT_STATEMENTS <= found:
        problems.append(f"{vault}: vault policy statements {sorted(found)}")
    for rule in backup.get_backup_plan(BackupPlanId=plan)["BackupPlan"]["Rules"]:
        days = rule.get("Lifecycle", {}).get("DeleteAfterDays")
        if days != RETENTION_DAYS:
            problems.append(f"plan {plan}: retention {days}, expected {RETENTION_DAYS}")
    selected = [
        resource
        for s in backup.list_backup_selections(BackupPlanId=plan)["BackupSelectionsList"]
        for resource in backup.get_backup_selection(
            BackupPlanId=plan, SelectionId=s["SelectionId"]
        )["BackupSelection"].get("Resources", [])
    ]
    if selected != [table_arn(n, partition)]:
        problems.append(f"plan {plan}: selects {selected}, expected the vault table only")
    return problems


def backup_now(backup: Any, n: Any, days: int, wait: int = 10, partition: str = "aws") -> str:
    """Starts a backup of the vault table, waits for it and returns its recovery point."""
    path = ROLE_PATH.strip("/")
    job = backup.start_backup_job(
        BackupVaultName=n.resource("backup"),
        ResourceArn=table_arn(n, partition),
        IamRoleArn=f"arn:{partition}:iam::{n.account}:role/{path}/{BACKUP_SERVICE_ROLE}",
        Lifecycle={"DeleteAfterDays": days},
    )
    for _ in range(ATTEMPTS):
        found = backup.describe_backup_job(BackupJobId=job["BackupJobId"])
        if found["State"] == "COMPLETED":
            # The finished job names the recovery point; the one StartBackupJob returns
            # differs and does not exist (measured).
            return str(found["RecoveryPointArn"])
        if found["State"] in NOT_COMPLETED:
            raise SystemExit(f"backup job {job['BackupJobId']}: {found['State']}: "
                             f"{found.get('StatusMessage', 'no message')}")  # fmt: skip
        time.sleep(wait)
    raise SystemExit(f"backup job {job['BackupJobId']}: not completed after "
                     f"{ATTEMPTS * wait} s; see the AWS Backup console")  # fmt: skip


def vault_key(backup: Any, vault: str) -> str | None:
    """The vault's key; None when the vault does not exist. Existence comes from the listing:
    DescribeBackupVault answers a missing vault with AccessDeniedException, as it would a real
    denial, and the two must not be confused."""
    token: dict[str, str] = {}
    while True:
        page = backup.list_backup_vaults(**token)
        if vault in [v["BackupVaultName"] for v in page["BackupVaultList"]]:
            return str(backup.describe_backup_vault(BackupVaultName=vault)["EncryptionKeyArn"])
        if not page.get("NextToken"):
            return None
        token = {"NextToken": page["NextToken"]}


def recovery_points(backup: Any, vault: str) -> list[str]:
    pages = backup.get_paginator("list_recovery_points_by_backup_vault")
    return [
        p["RecoveryPointArn"]
        for page in pages.paginate(BackupVaultName=vault)
        for p in page["RecoveryPoints"]
    ]


def empty_vault(backup: Any, vault: str, wait: int) -> None:
    """Removes the access policy if it is still there, then every recovery point."""
    try:
        backup.get_backup_vault_access_policy(BackupVaultName=vault)
    except backup.exceptions.ResourceNotFoundException:
        pass
    else:
        print(f"--- {vault}: access policy removed", flush=True)
        backup.delete_backup_vault_access_policy(BackupVaultName=vault)
    for point in recovery_points(backup, vault):
        print(f"--- {point}: deleted", flush=True)
        backup.delete_recovery_point(BackupVaultName=vault, RecoveryPointArn=point)
    for _ in range(ATTEMPTS):
        if not backup.describe_backup_vault(BackupVaultName=vault)["NumberOfRecoveryPoints"]:
            return
        time.sleep(wait)
    raise SystemExit(f"{vault}: recovery points remain after {ATTEMPTS * wait} s; "
                     "run make backup-destroy again")  # fmt: skip


def destroy(
    cfn: Any, kms: Any, backup: Any, n: Any, confirm: str, interactive: bool, wait: int = 10
) -> None:
    stack, vault = n.stack(BACKUP_STACK_PART), n.resource("backup")
    has_stack = stack_exists(cfn, stack)
    key = vault_key(backup, vault)
    has_vault = key is not None
    # Without stack and vault, the key is found by its tags among those this role may read.
    keys = [key] if key else orphan_keys(kms, n.env)
    live = [
        k for k in keys if kms.describe_key(KeyId=k)["KeyMetadata"]["KeyState"] != "PendingDeletion"
    ]
    if not has_stack and not has_vault and not live:
        print("backup-destroy: nothing to delete")
        return
    points = recovery_points(backup, vault) if has_vault else []
    print(f"backup-destroy: deletes {stack if has_stack else '(no stack)'}, "
          f"{vault if has_vault else '(no vault)'} with {len(points)} recovery point(s); "
          f"schedules deletion (7 days) of {', '.join(live) or 'no key'}")  # fmt: skip
    if confirmed(stack, confirm, interactive) != stack:
        raise SystemExit("the name did not match; nothing deleted")
    if has_stack:
        print(f"--- {stack} (its vault and key are retained)", flush=True)
        cfn.delete_stack(StackName=stack)
        cfn.get_waiter("stack_delete_complete").wait(
            StackName=stack, WaiterConfig={"Delay": 10, "MaxAttempts": 180}
        )
    if has_vault:
        empty_vault(backup, vault, wait)
        backup.delete_backup_vault(BackupVaultName=vault)
        print(f"--- {vault}: deleted")
    for k in live:
        kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7)
        print(f"--- {k}: PendingDeletion (7 days)")
    print("backup-destroy: done")


def main(argv: list[str] | None = None) -> int:
    (command,) = argv or sys.argv[1:] or ["deploy"]
    targets = {"deploy": "backup", "now": "backup-now", "destroy": "backup-destroy"}
    session = boto3.Session()
    me, n = environment(session)
    require_backup_admin(me["Arn"], targets[command])
    require_retained(n)
    partition = me["Arn"].split(":")[1]
    cfn, kms, backup = (session.client(c) for c in ("cloudformation", "kms", "backup"))
    if command == "destroy":
        destroy(cfn, kms, backup, n, os.environ.get("CONFIRM", ""), sys.stdin.isatty())
    elif command == "now":
        days = retention_days(os.environ.get("DAYS", ""))
        print(f"backup-now: {n.resource('vault')} into {n.resource('backup')}, kept {days} day(s)",
              flush=True)  # fmt: skip
        print(f"backup-now: {backup_now(backup, n, days, partition=partition)}")
    else:
        stack = n.stack(BACKUP_STACK_PART)
        print(f"backup: {stack} as {BACKUP_ADMIN_ROLE}, no service role")
        apply_as_caller(cfn, n, BACKUP_STACK_PART, "the backups")
        problems = check_backup(cfn, kms, backup, n, partition)
        if problems:
            raise SystemExit("backup: " + "; ".join(problems))
        print("backup: key enabled and rotated; the key policy and the vault policy hold their "
              f"statements; daily backups kept {RETENTION_DAYS} days")  # fmt: skip
    return 0


if __name__ == "__main__":
    sys.exit(main())
