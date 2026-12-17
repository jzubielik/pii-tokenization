# ADR 0004: Vault entries expire, and one value's entries can be erased by a dedicated role

**Status:** accepted, 2026-12-10. Amended by [ADR 0015](0015-a-register-of-erasures-replayed-after-a-restore.md), 2026-12-15: erasures are repeated after a
restore from a register of erasures in the environment, not from the register of requests of the
controller. Amended by [ADR 0016](0016-point-in-time-restore-through-an-aws-runbook.md) (restore to a point in time) and [ADR 0018](0018-backups-and-restores-in-both-release-stages.md) (backups and restores in
both release stages).

## Context

The vault holds the plain value of every token ([ADR 0001](0001-random-tokens-with-a-mac-index.md)). Without this decision, an entry is kept
for the lifetime of the table: the vault holds every value the environment has processed, and no
command deletes the entries of one person.

Requirements of the GDPR:

| Requirement | Source | Application to the vault |
| --- | --- | --- |
| Storage limitation | Article 5(1)(e) | Personal data is kept no longer than the purpose requires. Purpose of the vault: restoration of tokens in answers and tool arguments. A token recurs only while a Memory event, a log entry or a running session holds it. |
| Right to erasure | Article 17 | A data subject can request the deletion of their data. The data controller decides the request, not this system. Exceptions: Article 17(3); for an insurer usually a legal obligation to keep records (point b) and the establishment, exercise or defence of legal claims (point e), such as an open claim. |

The source records of policies and claims are held by the systems behind the tools. The vault is a
technical copy of values that passed through the gateways. When the controller grants a request,
or data must be removed that should not have been processed (personal data of another person
entered in a question, an order of the data protection officer), every entry that holds the value
must be deletable.

The periods are settings of the environment ([`infra/retention.py`](../../infra/retention.py)), except the model invocation log, a
setting of the account (`INVOCATION_LOG_RETENTION_DAYS`); the defaults are demonstration values:

| Setting | Default | Limits |
| --- | --- | --- |
| Memory event expiry | 7 days | 3–3650 days (`EventExpiryDuration`) |
| Log retention | 30 days | A period accepted by CloudWatch Logs |
| Vault retention | 30 days | Longer than the reissue window (Decision, retention, item 2) |
| Runtime idle timeout, maximum lifetime | 60 s, 28800 s | 60–28800 s; idle timeout not above lifetime |
| Model invocation log (one per account) | 1 day | A period accepted by CloudWatch Logs |

## Decision

### Retention: every entry expires; a token is reissued before Memory can outlive it

1. **Expiry attribute.** Both entries written by the tokenizer, the token entry and the index
   entry, carry `expiresAt`: time of writing plus the vault retention. `expiresAt` is the Time to Live
   (TTL) attribute of the table; DynamoDB deletes the entries after that time.
2. **Reissue window.** A Memory event written now is kept for the Memory expiry. A token issued now
   can be written into an event until the Runtime instance answering the question ends, at most the
   maximum lifetime later. Reissue window: the sum of the two. The tokenizer returns an existing
   token only while more than the reissue window remains before its expiry; otherwise it issues a
   new token for the value and replaces the index entry. A token the tokenizer issues for a
   question or a tool result therefore outlives every Memory event written with it. A token the
   model repeats from older history of a continued session ([ADR 0013](0013-conversation-history-from-memory.md)) can expire before the
   new event; the answer then shows the token in place of the value. The vault retention must
   exceed the reissue window; `make deploy` refuses other values.
3. **Concurrent reissue.** The index entry is replaced on condition that it still names the token
   the tokenizer read (`attribute_not_exists(token) OR ref = :old`). Of two concurrent reissues one
   succeeds; the other reads the index again.
4. **Replaced token.** The replaced token is restored until its own expiry. The new index entry
   lists it with its expiry under `previous` for up to 30 days after that expiry (`KEPT_AFTER_EXPIRY`):
   an expired entry holds its value until TTL deletes it, and an erasure deletes it as
   well. `make deploy` refuses periods with which one value would receive more tokens than one
   transaction deletes (`MAX_PREVIOUS`).
5. **Expired entries.** DynamoDB deletes expired items within a few days; an expired item is
   readable until then (DynamoDB Developer Guide, "Using time to live (TTL) in DynamoDB"). The
   restorer ignores a token entry whose `expiresAt` has passed, and an entry without `expiresAt`.

### Erasure: `make erase`, run as `pii-token-<env>-eraser`

1. **Role.** `pii-token-<env>-eraser` is assumed by the principals of the account setting
   `ERASER_PRINCIPALS` (`local.toml`). It is created in the `Keys` stack, because a key policy can
   name only an existing role; on an account in the `prod` release stage the key administrator
   therefore determines who may erase.
2. **Permissions.**
   - MAC computation with the HMAC key (key policy statement `EraserMac`);
   - read of index entries only (`GetItem` with `dynamodb:LeadingKeys` `mac:*`);
   - deletion of entries (`DeleteItem`, only with `dynamodb:ReturnValues` `NONE`). A delete can
     return the deleted item, and a failed condition the item found; the condition denies both, so
     the role reads no value (DynamoDB Developer Guide, "Using IAM with DynamoDB transactions",
     example 4).
3. **Procedure of `make erase ENV=<env> KIND=<kind>`:**
   1. Read the value from standard input, without echo on a terminal.
   2. Compute the MAC of the kind and the normalized value; read the index entry.
   3. Delete the index entry, its token and the tokens under `previous` in one transaction. The
      transaction applies only while the index entry names the token that was read
      (`attribute_not_exists(token) OR ref = :bound`). A token reissued in the meantime has an
      entry the read did not list; the command reads the index entry again, three times at most,
      and then fails without a deletion (DynamoDB Developer Guide, "Optimistic locking with
      version number").
   4. Print the number of tokens that were restorable.

   The session name `make-erase` identifies the call in CloudTrail.

## Consequences

- **Retention of a value.** The reissue cycle is the vault retention minus the reissue window. The
  vault holds a value for at most the vault retention after its last tokenization, plus one
  cycle. A value seen daily receives a new token once per cycle; the previous token remains until its own expiry.
- **Token stability.** A value receives a new token after each reissue. Conversations more than one
  cycle apart refer to the same person by different tokens; within one Memory expiry the token is
  stable.
- **Tokens after an erasure.** The tokens of the value in Memory events and log entries are no
  longer restorable. They remain until the retention of their store ends and show that the
  conversations concerned one person.
- **Backups.** An erasure does not reach the recovery points of the vault (35 days in AWS Backup)
  or its point-in-time recovery (35 days). A restore from either returns the erased entries; every
  erasure is therefore repeated after a restore ([runbook, Erase a person's data](../runbook.md#erase-a-persons-data); [ADR 0015](0015-a-register-of-erasures-replayed-after-a-restore.md): from the
  register of erasures).
- **Spellings.** Spellings not joined by normalization (`Zoe` and `Zoë`) are separate values, each
  with its own erasure.
- **Later tokenization.** A question that tokenizes the value again after an erasure creates a new
  entry; an erasure removes the entries existing at its time.
- **Undeleted expired entries.** A replaced token whose entry TTL has not deleted 30 days after
  its expiry is dropped from `previous` of the index entry and is not reached by an erasure; DynamoDB states no limit for the deletion.
- **Verification.** The conditional delete and the condition on the `DeleteItem` of the role are
  covered by unit tests, not measured on a deployed environment.

Measured on an account:

| Property | Evidence |
| --- | --- |
| The eraser role deletes the index entry and the tokens of a value in one transaction; a second erasure of the same value finds no entry. | [`acceptance/test_erasure.py`](../../acceptance/test_erasure.py); record in [`docs/evidence/erasure-tests.json`](../evidence/erasure-tests.json) |
| The answer of DynamoDB to a writer whose index entry was bound or replaced first by another writer, read by the tokenizer to take the token of the other writer; Time to Live on the attribute written by the tokenizer. | [`acceptance/test_vault_table.py`](../../acceptance/test_vault_table.py); record in [`docs/evidence/environment-tests.json`](../evidence/environment-tests.json) |

## Alternatives considered

| ID | Alternative | Reason for rejection |
| --- | --- | --- |
| R1 | Retention without reissue | A token that expires a fixed time after its creation can expire while a Memory event holds it; the answer built from that event is no longer restorable. A retention long enough for any session keeps every value for that long. |
| R2 | Expiry refreshed on every use | A new `expiresAt` on each tokenization keeps one token per value, but makes every tokenization of a known value a write, and a value seen regularly is never deleted; storage limitation is not met for frequent values. |
| E1 | Erasure by the account administrator through the console or CLI | Without the HMAC key, which the administrator may not use, the entries of a value are found only by scanning the table and reading every value, which requires granting the administrator the use of the vault key. All values are exposed to the operator, and CloudTrail records no dedicated role or session for the erasure. |
