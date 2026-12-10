# ADR 0008: A value is looked up once per question or tool result

**Status:** accepted, 2026-12-10

## Context

Finding the token of a value takes one `GenerateMac` call to AWS KMS and one strongly consistent
`GetItem` on the vault table (`Vault.tokenize` and `index_of` in `piitoken/vault.py`). The
tokenizer replaces values one after another, so a tool result that lists the same person in ten
records made ten MAC calls and ten reads, one after another, for one token.

`GenerateMac` counts against the AWS KMS quota "Cryptographic operations (symmetric) request
rate". The quota is per account and Region, shared by every application of the account that uses
symmetric or HMAC keys, including calls that AWS services make on the account's behalf, and
adjustable; its default is 10,000 requests per second, higher in some Regions (AWS Key Management
Service Developer Guide, "Request quotas"). A throttled call refuses the question with HTTP 503,
or withholds the tool result (`result_withheld`).

## Decision

The tokenizer keeps, for the duration of one question or one tool result, the token of each value
it has already looked up, keyed by the kind and the normalized form (`normalize` in
`piitoken/vault.py`, the same form the MAC is computed from). A repeated value in the same call
receives that token without a MAC or a read. The memo is created by `tokenize`,
`tokenize_tool_result` and `tokenize_question` and is discarded when they return (`_Call` in
`piitoken/tokenizer.py`). Tested in `tests/test_tokenizer_memo.py`.

## Consequences

- **Cost follows distinct values.** One call makes as many MAC calls and reads as it has distinct
  values of each kind, not as many as it has occurrences.
- **Nothing is held between requests.** Plain values and their tokens exist in the function's
  memory only while one call is being tokenized; a warm Lambda execution environment carries none
  of them to the next request, which may come from another user.
- **No stale token.** Every call reads the vault, so a token erased by `make erase` or reissued
  before Memory could outlive it (ADR 0004) is never returned by a later call.
- **One token per value within a call.** Without the memo the vault returns the same token for a
  repeated value too, because the consistent read of the second lookup finds the entry the first
  one wrote; the memo also holds when the entry reaches the reissue window between two lookups of
  one call. The replacement count reported in the logs is unchanged.
- **The first occurrence still costs a round trip each.** Distinct values are still looked up one
  after another; a result with many distinct people pays the latency of each.

## Alternatives considered

### A cache across invocations

A token cache in the Lambda execution environment, kept between requests with a time to live,
would also save the lookups of values seen in earlier requests. Rejected:

- It keeps plain values, or their MACs together with tokens, in memory across the requests of
  different users, outside the vault's access control, retention and erasure (ADR 0004).
- An erasure or a reissue does not reach it: until its entries expire, a warm environment would
  issue a token the vault no longer holds, which the restorer could not restore, or a token
  `make erase` has already removed.
- Its gain depends on how often the same values recur across requests in one environment, which
  the project has not measured.

### No memo

Every occurrence makes its own MAC call and read. Simplest, and correct, at the cost of KMS
requests and latency that grow with repeated values rather than with distinct ones, against a
quota shared with the rest of the account.

### Batched lookups

Collecting the distinct values of a call first and reading their index entries with one
`BatchGetItem` would cut the round trips of distinct values as well. It changes the order of
tokenization and the handling of a token drawn twice (`TokenTaken`), and each distinct value still
needs its own MAC call. It is the next measure if latency per distinct value is shown to matter.
