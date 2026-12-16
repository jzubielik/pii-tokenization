# ADR 0018: Backups and restores in both release stages

**Status:** accepted, 2026-12-15. Amends [ADR 0004](0004-vault-retention-and-erasure.md) and [ADR 0016](0016-point-in-time-restore-through-an-aws-runbook.md).

## Context

The release stage of an account (`BOOTSTRAP_RELEASE_STAGE`, [operations, Release stage](../operations.md#release-stage)) determines the
controls applied to its environments:

- `test`: the roles and settings of the checks (tester and probe roles, scripted model, rule
  variants);
- `prod`: the restrictions on the pipeline (no stack deletion, no change to a `Keys` or `Backup`
  stack) and key administration by the key administrator only.

The recovery time of a restore depends on the permissions of the roles involved, the order of
the steps and the duration of each step. These are established only by performing the restore.
A restore procedure available in the `prod` release stage only cannot be performed outside a
production account.

## Decision

1. `make bootstrap` creates the backup and restore roles in either release stage:
   `pii-token-backup-admin`, `pii-token-restore`, `pii-token-backup-service`,
   `pii-token-restore-service`, `pii-token-pitr-automation`, and AWS Backup's service-linked
   role if the account has none ([`infra/bootstrap/account.yaml`](../../infra/bootstrap/account.yaml)). `BACKUP_ADMIN_PRINCIPALS` and
   `RESTORE_PRINCIPALS` are required in either stage ([`ops/plan.py`](../../ops/plan.py), [`scripts/bootstrap.py`](../../scripts/bootstrap.py)).
2. The vault key policy admits the roles of AWS Backup and of the point-in-time restore in
   either stage ([`infra/stacks/keys.py`](../../infra/stacks/keys.py)). A key policy can name only an existing role;
   `make bootstrap` therefore precedes the deployment of a `Keys` stack.
3. The CDK app builds the `Backup` stack for every environment except a pull request
   environment ([`infra/app.py`](../../infra/app.py)). A pull request environment deletes its data with its stacks;
   `make backup` and `make restore` refuse it (`require_retained` in [`scripts/backup.py`](../../scripts/backup.py)).
4. `make destroy KEEP_KEYS=1` retains the `Keys` stack on a `test` account
   ([`scripts/destroy.py`](../../scripts/destroy.py)). A restore reads the vault key from that stack; on a `prod` account
   the stack is always retained. The restore procedures use the option in either stage
   ([runbook, Restore from a backup](../runbook.md#restore-from-a-backup) and [runbook, Restore to a point in time](../runbook.md#restore-to-a-point-in-time)).
5. Backups are enabled per environment. `make deploy` does not deploy the `Backup` stack;
   `make backup`, run by the backup administrator, does.

## Consequences

- Both restore procedures can be performed and measured on a `test` account.
- A backed-up environment on a `test` account incurs the cost of the backup key and of its
  recovery points. Its complete removal requires `make backup-destroy` ([runbook, Remove](../runbook.md#remove)).
- On a `test` account the pipeline is not denied changes to a `Backup` stack. The stack is
  deployed with the backup administrator's credentials and without a service role, and the
  pipeline holds no AWS Backup permission, so a deletion by the pipeline fails. The separation
  of duties between the pipeline and the backup administrator is enforced in the `prod`
  release stage, as for the keys.
- Pull request environments have no `Backup` stack.

## Alternatives considered

### Backups in the `prod` release stage only

The restore procedures cannot be performed before they are needed on a production account.

### A separate account in the `prod` release stage for restore tests

Requires a second account to bootstrap and maintain. A `test` account performs the same
procedures; the `prod` controls are verified by their own tests.
