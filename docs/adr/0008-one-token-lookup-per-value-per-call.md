# ADR 0008: A value is looked up once per question or tool result

**Status:** accepted, 2026-12-10.

## Context

- **Cost of one lookup.** The token of a value is found with one `GenerateMac` call to AWS KMS and
  one strongly consistent `GetItem` on the vault table (`Vault.tokenize` and `index_of` in
  [`piitoken/vault.py`](../../piitoken/vault.py)).
- **Repetition.** The tokenizer replaces values sequentially. Without a memo, a tool result that
  lists one person in ten records makes ten MAC calls and ten reads, sequentially, for one token.
- **Quota.** `GenerateMac` counts against the AWS KMS quota "Cryptographic operations (symmetric)
  request rate": per account and Region, shared by every application of the account that uses
  symmetric or HMAC keys, including calls made by AWS services on behalf of the account;
  adjustable; default 10,000 requests per second, higher in some Regions (AWS Key Management
  Service Developer Guide, "Request quotas").
- **Effect of throttling.** A throttled call refuses the question with HTTP 503, or withholds the
  tool result (`result_withheld`).

## Decision

1. For the duration of one question or one tool result, the tokenizer keeps the token of each value
   already looked up (the memo), keyed by the kind and the normalized form (`normalize` in [`piitoken/vault.py`](../../piitoken/vault.py),
   the form from which the MAC is computed).
2. A repeated value in the same call receives that token without a MAC or a read.
3. The memo is created by `tokenize`, `tokenize_tool_result` and `tokenize_question` and discarded
   on their return (`_Call` in [`piitoken/tokenizer.py`](../../piitoken/tokenizer.py)). Tests: [`tests/test_tokenizer_memo.py`](../../tests/test_tokenizer_memo.py).

## Consequences

- **Cost by distinct values.** One question or tool result makes as many MAC requests and reads as
  it has distinct values of each kind, not as many as occurrences.
- **No state between requests.** Plain values and their tokens exist in the memory of the function
  only during the tokenization of one call; a warm Lambda execution environment carries none of them
  to the next request, which may come from another user.
- **No stale token.** Every call reads the vault; a token erased by `make erase`, or reissued before
  Memory can outlive it ([ADR 0004](0004-vault-retention-and-erasure.md)), is never returned by a later call.
- **One token per value within a call.** Without the memo, the vault also returns one token for a
  repeated value: the consistent read of the second lookup finds the entry written by the first.
  With the memo, a value also keeps one token when its entry enters the reissue window between two
  occurrences. The
  `replacements` count in the log entry of a call is the same with and without the memo.
- **One round trip per distinct value.** Distinct values are looked up sequentially; a result with
  many distinct persons incurs the latency of each.

## Alternatives considered

### A cache across invocations

A token cache in the Lambda execution environment, kept between requests with a time to live,
saves the lookups of values from earlier requests. Rejected:

- Plain values, or their MACs with tokens, are held in memory across the requests of different
  users, outside the access control, retention and erasure of the vault ([ADR 0004](0004-vault-retention-and-erasure.md)).
- An erasure or a reissue does not reach the cache: until its entries expire, a warm environment
  issues a token no longer held by the vault, which the restorer cannot restore, or a token already
  removed by `make erase`.
- The gain depends on the recurrence of values across requests in one environment, which is not
  measured.

### No memo

Every occurrence makes its own MAC call and read. The result is correct and requires no memo. Rejected: KMS requests and
latency grow with repeated values rather than with distinct values, against a quota shared with the
rest of the account.

### Batched lookups

The distinct values of a call are collected first and their index entries read with one
`BatchGetItem`, which also reduces the round trips of distinct values. Not adopted: it changes the
order of tokenization and the handling of a token drawn twice (`TokenTaken`), and each distinct
value still requires its own MAC call. Applicable when the latency per distinct value is shown to be
significant.
