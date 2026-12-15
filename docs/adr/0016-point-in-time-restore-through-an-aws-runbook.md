# ADR 0016: A restore of the vault to a point in time, through an AWS-owned runbook

**Status:** accepted, 2026-12-15. Amends ADR 0004 and ADR 0015: the point-in-time recovery of
the vault table becomes a restore path of its own, run by a role that the restore operator
cannot use directly.

## Context

On an account in the `prod` release stage the vault table has two sources of a restore: the
daily recovery points of AWS Backup (ADR 0004, runbook section 11) and the table's
point-in-time recovery. Only the first had a procedure (`make restore`, runbook section 12). A
recovery point is up to 24 hours old, so a restore from it loses every token issued since the
last backup, while point-in-time recovery reaches any second of the last 35 days up to about
five minutes before the present (DynamoDB developer guide, "Enable point-in-time recovery in
DynamoDB").

Three properties of DynamoDB shape the procedure:

1. `RestoreTableToPointInTime` creates a new table and cannot overwrite an existing one. The
   vault's resources and policies are bound to its fixed name, `pii-token-<env>-vault`.
2. When a table is deleted, its point-in-time recovery keeps only a system backup of the state
   at the deletion (DynamoDB developer guide, "Enable point-in-time recovery in DynamoDB",
   section "Delete a table with PITR enabled"): an earlier point is reachable only while the
   damaged table still exists.
3. The caller of `RestoreTableToPointInTime` needs, besides that action on the source,
   `dynamodb:Scan`, `Query`, `GetItem`, `PutItem`, `UpdateItem`, `DeleteItem` and
   `BatchWriteItem` on the target table (DynamoDB developer guide, "Using IAM with DynamoDB
   backup and restore"). A restored table also has no time to live, no point-in-time recovery,
   no deletion protection and no tags ("Restore a table in DynamoDB").

The restore operator, `pii-token-restore`, reads no item of the vault (runbook, section 2):
restoring and reading data are separate duties. Granting it the actions of point 3 would let
it read and change every entry.

## Decision

1. **The restore runs as `pii-token-pitr-automation`, a role that Systems Manager Automation
   assumes, not the operator.** AWS calls this pattern delegated administration and recommends
   it as a security best practice (AWS Systems Manager user guide, "Run an automated operation
   powered by Systems Manager Automation"): the operator may start the runbook and pass the role, and only the role
   holds the table permissions. The role trusts `ssm.amazonaws.com` with the conditions
   `aws:SourceAccount` and `aws:SourceArn` on the account's automation executions ("Cross-service
   confused deputy prevention"). It holds `RestoreTableToPointInTime` and
   `DescribeContinuousBackups` on the vault and the temporary table, the data actions of point 3
   on those two tables only, `UpdateContinuousBackups` on the temporary table only, and the
   vault key through DynamoDB (`kms:ViaService`, as the restore service role of AWS Backup).
   The `DenyAccountRoles` statement of the execution policies keeps the pipeline away from it
   (`infra/bootstrap/account.yaml`, `infra/bootstrap/execution-policies.yaml`).
2. **The runbook is AWS-owned, `AWS-RestoreDynamoDbTable`, pinned to the reviewed version.**
   The operator's `ssm:StartAutomationExecution` names that document and requires
   `ssm:DocumentVersion` = `1` (`infra/naming.py`, `PITR_DOCUMENT_VERSION`), so a new version
   published by AWS is used only after a review and a change of the constant. The project
   writes no code that restores the table.
3. **The restore has two phases around the deletion of the damaged table:**
   1. copy (`make restore POINT_IN_TIME=<time>`): the time must lie in the vault's recovery
      window; the runbook restores the vault at that time into `pii-token-<env>-vault-pitr`,
      encrypted with the vault key, and the command checks the key;
   2. the account administrator removes the stacks and deletes the damaged table, as for a
      restore from a recovery point;
   3. finish (`make restore FROM_PITR=1`): the runbook restores the temporary table under the
      vault's name at its latest time, after turning on its point-in-time recovery, which only
      the temporary table permits; the command then checks the key, tags the table and turns on
      its protection, point-in-time recovery and time to live (`scripts/restore.py`, `protect`).
   The adoption, the replay of erasures and the deletion of the temporary table follow (runbook,
   section 12.1).
4. **`make restore` turns on time to live for every restored table,** from a recovery point as
   well: without it, expired entries would never be deleted (ADR 0004).
5. **`make restore` resumes an execution it started** with `RESTORE_EXECUTION=<id>`, and stops
   if that execution is of another document or into another table, as ADR 0015, point 7, does
   for restore jobs.

## Consequences

- The recovery point objective of the vault on a `prod` account is about five minutes with
  point-in-time recovery, against up to 24 hours with AWS Backup. The recovery time of either
  path is not measured.
- Each restore to a point in time writes the table twice, so it takes about twice the time of
  one restore and is billed per gigabyte for both (DynamoDB pricing).
- The temporary table holds the plain values of the vault until the account administrator
  deletes it. It is encrypted with the vault key, and only the automation role reaches its
  items.
- The operator chooses the encryption parameter of the runbook. A run started outside
  `make restore` can create the temporary table under a key owned by DynamoDB; the automation
  role cannot read such a table through the vault key's policy, but the table exists until the
  administrator deletes it. `make restore` checks the key of both tables and stops on any
  other key (docs/threat-model.md).
- The runbook restores no secondary index that its override parameters do not name, and
  `make restore` names none; the vault table has no secondary index (`infra/stacks/vault.py`).
  An index added to the table requires the override in `start_pitr`.
- The erasures recorded after the restored time are replayed as after any restore (ADR 0015).
  The register's retention of `RETENTION_DAYS + 1` days also covers the 35 days of
  point-in-time recovery.

## Alternatives considered

### The data permissions on the restore operator

The operator would read and change every entry of the vault, which section 2 of the runbook
denies it so that restoring and reading data stay separate duties.

### A state machine or a function of the project

A Step Functions state machine or a Lambda function with the same role would work, but adds
code of the project to an infrequent, sensitive procedure. Systems Manager Automation with an
AWS-owned runbook is the pattern AWS documents for this delegation, and its executions are
recorded with their parameters and the identity that started them.

### Point-in-time recovery switched off, AWS Backup only

The vault would lose up to a day of tokens on every restore. Continuous backups of AWS Backup
do not support DynamoDB (AWS Backup developer guide, "Feature availability by resource"), and
its scheduled backups run at most once an hour.
