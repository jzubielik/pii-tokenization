# ADR 0004: Vault entries expire, and one value's entries can be erased by a dedicated role

**Status:** accepted, 2026-12-10. Amended by ADR 0015, 2026-12-15: erasures are repeated
after a restore from a register of erasures in the environment, not from the controller's
register of requests.

## Context

The vault holds the plain value behind every token (ADR 0001). Before this decision an entry was
kept for as long as the table existed, so the vault held every value the environment had ever
seen, and no command deleted the entries of one person.

Two requirements follow from the GDPR:

- **Storage limitation** (Article 5(1)(e)): personal data is kept no longer than the purpose
  requires. The vault's purpose is to restore tokens in answers and tool arguments. A token is
  only met again while a Memory event, a log entry or a running session holds it.
- **Right to erasure** (Article 17): a data subject can request the deletion of their data. The
  request is decided by the data controller, not by this system. Article 17(3) lists the
  exceptions; for an insurer the usual ones are a legal obligation to keep records (point b) and
  the establishment, exercise or defence of legal claims (point e), for example an open claim.
  The source records of policies and claims are held by the systems behind the tools, not by the
  vault; the vault is a technical copy of values that passed through the gateways. When the
  controller grants a request, or must remove data that should not have been processed (another
  person's data entered in a question, an order of the data protection officer), the vault needs
  a way to delete every entry that holds the value.

The periods involved are settings of the environment (`infra/retention.py`), with demo values as
defaults:

| Setting | Default | Limits |
| --- | --- | --- |
| Memory event expiry | 7 days | 3–3650 days (`EventExpiryDuration`) |
| Log retention | 30 days | one of the periods CloudWatch Logs accepts |
| Vault retention | 30 days | longer than the reissue window below |
| Runtime idle timeout, maximum lifetime | 60 s, 28800 s | 60–28800 s, idle not above lifetime |
| Model invocation log (one per account) | 1 day | one of the periods CloudWatch Logs accepts |

## Decision

### Retention: every entry expires, and a token is reissued before Memory can outlive it

1. Both entries the tokenizer writes, the token entry and the index entry, carry `expiresAt`, set
   to the time of writing plus the vault retention. `expiresAt` is the table's TTL attribute, so
   DynamoDB deletes the entries after that time.
2. A Memory event written now is kept for the Memory expiry. A token handed out now can still be
   written into an event until the Runtime instance answering the question ends, at most the
   maximum lifetime later. The sum of the two is the **reissue window**. The tokenizer returns an
   existing token only while more than the reissue window remains before its expiry; otherwise it
   issues a new token for the value and replaces the index entry. Every Memory event therefore
   holds a token that outlives it, and the vault retention must exceed the reissue window
   (`make deploy` refuses other values).
3. The index entry is replaced with the condition that it still names the token the tokenizer
   read (`attribute_not_exists(token) OR ref = :old`). Two concurrent reissues cannot both win;
   the loser reads the index again.
4. The replaced token keeps restoring until its own expiry. The new index entry lists it with
   its expiry under `previous` until 30 days after that expiry (`KEPT_AFTER_EXPIRY`): an expired
   entry holds its value until Time to Live deletes it, so an erasure deletes it as well.
   `make deploy` refuses periods with which one value would get more tokens than one
   transaction deletes (`MAX_PREVIOUS`).
5. DynamoDB deletes expired items within a few days, and an expired item can be read until then
   (DynamoDB Developer Guide, "Using time to live (TTL) in DynamoDB"). The restorer therefore
   ignores a token entry whose `expiresAt` has passed, and an entry without `expiresAt`.

### Erasure: `make erase`, run as `pii-token-<env>-eraser`

1. A separate role, `pii-token-<env>-eraser`, is assumed by the principals of
   the account's setting `ERASER_PRINCIPALS` (`local.toml`). It is created in the `Keys` stack, because a key policy can
   name only a role that exists, and on an account in the `prod` release stage the key
   administrator therefore decides who may erase.
2. The role may compute MACs with the HMAC key (key policy statement `EraserMac`), read index
   entries only (`GetItem` with `dynamodb:LeadingKeys` `mac:*`) and delete entries
   (`DeleteItem`, only with `dynamodb:ReturnValues` `NONE`). A delete can return the item it
   deletes, and a failed condition the item it found; the condition denies both, so the role
   reads no value (DynamoDB Developer Guide, "Using IAM with DynamoDB transactions",
   example 4).
3. `make erase ENV=<env> KIND=<kind>` reads the value from standard input (without echo on a
   terminal), computes the MAC of the kind and the normalized value, reads the index entry, and
   deletes the index entry, its token and the tokens under `previous` in one transaction. The
   transaction applies only while the index entry names the token that was read
   (`attribute_not_exists(token) OR ref = :bound`): a token reissued in between has an entry
   the read did not list, so the command reads the index entry again, three times at most, and
   then fails without a deletion (DynamoDB Developer Guide, "Optimistic locking with version
   number"). It prints the number of tokens that could still be restored. The session name
   `make-erase` identifies the call in CloudTrail.

## Consequences

- The vault holds a value for at most the vault retention after it was last tokenized, plus the
  reissue cycle: a value seen every day is held under a new token every
  (vault retention − reissue window) days, and the old token lives on until its own expiry.
- A value is given a new token after each reissue. Conversations more than one cycle apart
  refer to the same person by different tokens; within one Memory expiry the token is stable.
- After an erasure, the tokens of the value in Memory events and log entries can no longer be
  restored. They remain until their own retention ends and still show that the conversations
  concerned one person.
- An erasure does not reach the vault's recovery points (35 days in AWS Backup on an account in
  the `prod` release stage) or its point-in-time recovery (35 days). A restore from either brings
  the erased entries back, so every erasure is recorded by the controller and repeated after a
  restore (runbook, section 18.2).
- Spellings that the normalization does not join (`Zoe` and `Zoë`) are other values, and each
  needs its own erasure.
- A question that tokenizes the value again after an erasure creates a new entry; the erasure
  removes what existed at its time.
- An entry that Time to Live has not deleted 30 days after its expiry is no longer listed and
  is not reached by an erasure; DynamoDB states no limit for the deletion.
- The conditional delete and the condition on the role's `DeleteItem` are covered by unit tests
  and are not measured on a deployed environment.

Measured on an account: the eraser role deletes the index entry and the tokens of a value in one
transaction, and a second erasure of the same value finds no entry (`acceptance/test_erasure.py`,
record in `docs/evidence/erasure-tests.json`). The answer of DynamoDB to a writer
whose index entry was bound or replaced by another writer first, which the tokenizer reads to
take the other writer's token, and Time to Live on the attribute the tokenizer writes are
verified on an account by `acceptance/test_vault_table.py` (record in
`docs/evidence/environment-tests.json`).

## Alternatives considered

- **Retention without reissue (R1).** A token that expires a fixed time after its creation can
  expire while a Memory event still holds it, and the answer built from that event can no longer
  be restored. Making the retention long enough to avoid this for any session keeps every value
  for that long.
- **Expiry refreshed on every use (R3).** Writing a new `expiresAt` on each tokenization keeps one
  token per value, but turns every tokenization of a known value into a write, and a value that
  is seen regularly is never deleted. Storage limitation is then not met for frequent values.
- **Erasure by the account administrator through the console or CLI (E2).** Without the HMAC
  key, which the administrator may not use, the entries of a value can be found only by scanning
  the table and reading every value, which would require granting the administrator the use of
  the vault key. That exposes all values to the operator, and CloudTrail records no dedicated
  role or session for the erasure.
