# ADR 0015: A register of erasures, replayed after a restore of the vault

**Status:** accepted, 2026-12-15. Amends ADR 0004: the repetition of erasures after a restore
is performed from a register in the environment, not from the controller's register of
requests.

## Context

An erasure (`make erase`, ADR 0004) deletes the entries of a value from the vault table. It
does not reach the vault's recovery points in AWS Backup or its point-in-time recovery, which
hold the table for 35 days. A restore from either returns every entry erased after the restored
time, and the restored tokens can be resolved to their values again.

Under ADR 0004 the controller records each request in its own register, and every erasure
recorded after the restored time is repeated with `make erase` before the environment is used
again. That repetition has two requirements that the procedure cannot guarantee:

1. `make erase` needs the value. The controller's register refers to the request and does not
   copy the value, so the repetition depends on the controller still holding the person's data
   that the erasure was meant to remove.
2. The repetition is a manual step per value and spelling. Until every value is erased again,
   the restored environment holds erased values that its users can have restored.

The vault already finds the entries of a value without the value: the index key of an entry is
the MAC of the kind and the normalized value (ADR 0001), and `make erase` deletes by that key.

## Decision

1. **The register of erasures is a table of the environment, `pii-token-<env>-erasures`,** in
   the `Vault` stack (`infra/stacks/vault.py`). An entry holds the index key (`mac:<MAC>`), the
   time of the erasure (`erasedAt`) and an expiry (`expiresAt`); it holds no value and no
   reference to the person.
2. **`make erase` records the index key before it deletes** (`scripts/erase.py`,
   `erase_recorded`). A run that stops after the record leaves a key whose replay deletes
   nothing; a delete without a record would return with the next restore.
3. **`make erase-replay` deletes again the entries of every recorded key,** as
   `pii-token-<env>-eraser`, after a restore and before the environment is used. It prints the
   number of recorded erasures and the number whose entries were found and deleted.
4. **An entry of the register expires one day after the last recovery point that can predate
   the erasure,** `(RETENTION_DAYS + 1)` days after the erasure, with `RETENTION_DAYS` of the
   backup plan (`infra/stacks/backup.py`, 35). DynamoDB deletes it by TTL; no role deletes from
   the register.
5. **Only the eraser role reaches the register:** `dynamodb:PutItem` to record and
   `dynamodb:Scan` to replay. The restore operator (`pii-token-restore`) reads no item of the
   vault and none of the register, so the replay is a step of the eraser, not of `make
   restore`.
6. **The register is outside the backup plan and keeps its own point-in-time recovery.** The
   backup selection names the vault table (`infra/stacks/backup.py`). A restore of the register
   together with the vault would return it to the same time and lose the erasures recorded
   after it. The register is encrypted with the vault key, protected against deletion and
   retained when its stack is deleted, like the vault table.
7. **`make restore` resumes a job it started.** It prints the restore job's identifier; with
   `RESTORE_JOB=<id>` it awaits that job, checks that it created the vault table, and repeats
   the tagging and the protection, each of which may run again (`scripts/restore.py`). AWS
   Backup offers no search of restore jobs by target table, so the job is named.

## Consequences

- The replay needs neither the value nor the controller's register. The controller's register
  remains the record of the requests (GDPR Article 5(2)) and the source from which the register
  of erasures can be rebuilt with `make erase` if the register itself is lost with its
  point-in-time recovery.
- The register shows that an erasure took place and when; with the HMAC key, a principal who
  knows a value can test whether it was erased. The register is therefore readable by the
  eraser only and encrypted with the vault key.
- After a replacement of the HMAC key, recorded keys find no entry written under the new key,
  as `make erase` does not (docs/threat-model.md, section 10).
- Entries restored after their expiry hold values until TTL deletes them; the restorer resolves
  only tokens whose entries expire after the current time (`piitoken/vault.py`), so such
  entries are not restored to users.
- `make import-plan` maps each retained table of the `Vault` stack to its template resource by
  table name (`scripts/adopt.py`); `make destroy PURGE=1` deletes the register with the other
  retained data.

## Alternatives considered

### Replay from the controller's register (ADR 0004)

Kept as the procedure for a lost register only. It depends on the values and on a manual step
per value, as described in the context.

### Records of erasures in the vault table

A restore returns the vault table to the restored time, and with it the records, so the
erasures recorded after that time would be lost exactly when they are needed.

### The replay as part of `make restore`

The restore operator would need to read index entries and delete vault entries, which it is
denied so that restoring and reading data are separate duties (runbook, section 2).
