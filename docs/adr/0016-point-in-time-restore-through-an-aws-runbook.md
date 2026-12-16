# ADR 0016: A restore of the vault to a point in time, through an AWS-owned runbook

**Status:** accepted, 2026-12-15. Amends [ADR 0004](0004-vault-retention-and-erasure.md) and [ADR 0015](0015-a-register-of-erasures-replayed-after-a-restore.md): the point-in-time recovery of the
vault table is a restore path of its own, executed by a role that the restore operator cannot use
directly. Amended by [ADR 0018](0018-backups-and-restores-in-both-release-stages.md), 2026-12-15: the roles of this procedure exist in both release
stages.

## Context

Sources of a restore of the vault table:

| Source | Restore point | Procedure before this decision |
| --- | --- | --- |
| Daily recovery points of AWS Backup ([ADR 0004](0004-vault-retention-and-erasure.md), [runbook, Back up the vault](../runbook.md#back-up-the-vault)) | Up to 24 hours old; a restore loses every token issued since the last backup | `make restore` ([runbook, Restore from a backup](../runbook.md#restore-from-a-backup)) |
| Point-in-time recovery of the table | Any second of the last 35 days, up to about five minutes before the present (DynamoDB developer guide, "Enable point-in-time recovery in DynamoDB") | None |

Properties of DynamoDB that determine the procedure:

1. `RestoreTableToPointInTime` creates a new table and cannot overwrite an existing one. The
   resources and policies of the vault are bound to its fixed name, `pii-token-<env>-vault`.
2. When a table is deleted, its point-in-time recovery keeps only a system backup of the state at
   the deletion (DynamoDB developer guide, "Enable point-in-time recovery in DynamoDB", section
   "Delete a table with PITR enabled"). An earlier point is reachable only while the damaged table
   exists.
3. The caller of `RestoreTableToPointInTime` requires, besides that action on the source,
   `dynamodb:Scan`, `Query`, `GetItem`, `PutItem`, `UpdateItem`, `DeleteItem` and
   `BatchWriteItem` on the target table (DynamoDB developer guide, "Using IAM with DynamoDB
   backup and restore"). A restored table has no time to live, no point-in-time recovery, no
   deletion protection and no tags ("Restore a table in DynamoDB").

Separation of duties: the restore operator, `pii-token-restore`, reads no item of the vault
([operations, Roles](../operations.md#roles)). The actions of point 3 would allow it to read and change every entry.

## Decision

1. **The restore runs as `pii-token-pitr-automation`, a role assumed by Systems Manager
   Automation, not by the operator.** AWS names this pattern delegated administration and
   recommends it as a security best practice (AWS Systems Manager user guide, "Run an automated
   operation powered by Systems Manager Automation"): the operator may start the runbook and pass
   the role; only the role holds the table permissions.
   - Trust: `ssm.amazonaws.com`, with the conditions `aws:SourceAccount` and `aws:SourceArn` on
     the automation executions of the account ("Cross-service confused deputy prevention").
   - Permissions: `RestoreTableToPointInTime` and `DescribeContinuousBackups` on the vault and the
     temporary table; the data actions of point 3 on those two tables only;
     `UpdateContinuousBackups` on the temporary table only; the vault key through DynamoDB
     (`kms:ViaService`, as the restore service role of AWS Backup).
   - The `DenyAccountRoles` statement of the execution policies keeps the pipeline away from the
     role ([`infra/bootstrap/account.yaml`](../../infra/bootstrap/account.yaml), [`infra/bootstrap/execution-policies.yaml`](../../infra/bootstrap/execution-policies.yaml)).
2. **The runbook is AWS-owned, `AWS-RestoreDynamoDbTable`, pinned to the reviewed version.** The
   `ssm:StartAutomationExecution` permission of the operator names that document and requires
   `ssm:DocumentVersion` = `1` (`PITR_DOCUMENT_VERSION` in [`infra/naming.py`](../../infra/naming.py)). A new version
   published by AWS is used only after a review and a change of the constant. The condition is on
   the statement for the document only: with the same condition on the
   `automation-execution/*` resource, which the action also requires, the call was refused on an
   account (`AccessDenied`, 2026-12-16), so a second statement allows that resource without a
   condition. The project contains
   no code that restores the table. The document name is case-sensitive. The spelling used here
   was confirmed with `aws ssm describe-document` on an account in `us-east-2` (owner Amazon,
   version 1, active, 2026-12-16); the spelling `AWS-RestoreDynamoDBTable` of the Systems Manager
   Automation runbook reference is answered with `InvalidDocument`.
3. **The restore has two phases around the deletion of the damaged table:**
   1. copy (`make restore POINT_IN_TIME=<time>`): the time must lie in the recovery window of the
      vault; the runbook restores the vault at that time into `pii-token-<env>-vault-pitr`,
      encrypted with the vault key; the command verifies the key;
   2. the account administrator removes the stacks and deletes the damaged table, as for a
      restore from a recovery point;
   3. finish (`make restore FROM_PITR=1`): the runbook restores the temporary table under the name
      of the vault at its latest time, after enabling its point-in-time recovery, which only the
      temporary table permits; the command then verifies the key, tags the table and enables its
      protection, point-in-time recovery and time to live (`protect` in [`scripts/restore.py`](../../scripts/restore.py)).

   The adoption, the replay of erasures and the deletion of the temporary table follow
   ([runbook, Restore to a point in time](../runbook.md#restore-to-a-point-in-time)).
4. **`make restore` enables time to live on every restored table**, including a restore from a
   recovery point. Without it, expired entries are never deleted ([ADR 0004](0004-vault-retention-and-erasure.md)).
   `UpdateTimeToLive` on a table under a customer managed key requires `kms:Decrypt` of the
   caller (refused on an account without it, 2026-12-16): the policy of the vault key allows the
   restore operator `kms:Decrypt` through DynamoDB only (`kms:ViaService`). The operator still
   holds no DynamoDB action that reads an item.
5. **`make restore` resumes an execution it started** with `RESTORE_EXECUTION=<id>`, and stops if
   that execution is of another document or into another table, as [ADR 0015](0015-a-register-of-erasures-replayed-after-a-restore.md), decision 7, does for
   restore jobs.

## Consequences

- Recovery point objective of the vault: about five minutes with point-in-time recovery; up to
  24 hours with AWS Backup. The recovery time of either path is not measured.
- A restore to a point in time writes the table twice: it takes about twice the time of one
  restore and is billed per gigabyte for both (DynamoDB pricing).
- The temporary table holds the plain values of the vault until the account administrator deletes
  it. It is encrypted with the vault key; only the automation role reaches its items.
- The operator determines the encryption parameter of the runbook. A run started outside
  `make restore` can create the temporary table under a key owned by DynamoDB; the automation
  role cannot read such a table through the policy of the vault key, but the table exists until
  the administrator deletes it. `make restore` verifies the key of both tables and stops on any
  other key ([`docs/threat-model.md`](../threat-model.md)).
- The runbook restores no secondary index that its override parameters do not name, and
  `make restore` names none; the vault table has no secondary index ([`infra/stacks/vault.py`](../../infra/stacks/vault.py)). An
  index added to the table requires the override in `start_pitr`.
- The erasures recorded after the restored time are replayed as after any restore ([ADR 0015](0015-a-register-of-erasures-replayed-after-a-restore.md)).
  The retention of the register, `RETENTION_DAYS + 1` days, covers the 35 days of point-in-time
  recovery.

## Alternatives considered

### The data permissions on the restore operator

The operator would read and change every entry of the vault, which [operations, Roles](../operations.md#roles) denies
it, so that restoring and reading data remain separate duties.

### A state machine or a function of the project

A Step Functions state machine or a Lambda function with the same role is functionally
equivalent, but adds project code to an infrequent, sensitive procedure. Systems Manager
Automation with an AWS-owned runbook is the pattern AWS documents for this delegation; its
executions are recorded with their parameters and the identity that started them.

### Point-in-time recovery disabled, AWS Backup only

The vault would lose up to one day of tokens on every restore. Continuous backups of AWS Backup do
not support DynamoDB (AWS Backup developer guide, "Feature availability by resource"); its
scheduled backups run at most once an hour.
