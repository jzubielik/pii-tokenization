# ADR 0006: A token is valid in the whole environment, not in one session

**Status:** accepted, 2026-12-10.

## Context

Scope of a token: the set of places where one value receives one token. The scope determines two
properties with opposite requirements:

| Property | Requirement |
| --- | --- |
| Relations available to the agent | The agent compares persons across tools by their tokens: the scripted model concludes that a claim belongs to a policy holder when the token of the holder equals that of the claimant ([`agent/scripted_model.py`](../../agent/scripted_model.py)). Two tool results of one question must give one person the same token. |
| Links available to a reader | Logs, traces and Memory hold tokens only, but one token in two conversations shows that they concern the same person. Pseudonymised data remains personal data under the GDPR (Recital 26); a token that links conversations extends what a reader of those stores learns. |

## Decision

1. **The scope of a token is the environment.** The index entry of a value is keyed by the MAC of
   its kind and its normalized form ([ADR 0001](0001-random-tokens-with-a-mac-index.md)); the MAC contains no session, user or claim.
2. Every session and every user of the environment receives the same token for the same value
   until the token is reissued, while it still outlives every Memory event that can hold it ([ADR 0004](0004-vault-retention-and-erasure.md)).

## Consequences

- **Relations.** The agent relates a person across tools, questions and sessions.
- **Erasure by value.** `make erase` computes one MAC from the value and finds every live entry of
  it ([ADR 0004](0004-vault-retention-and-erasure.md)). This property excludes a narrower scope (Alternatives considered).
- **Linkability for readers.** A reader of logs, traces or Memory determines that conversations
  concern one person. Bounded by the retention of each store and by the reissue cycle: a value seen
  regularly receives a new token at intervals of the vault retention minus the reissue window
  ([threat model, section 10](../threat-model.md#10-limitations-of-the-deployment); [runbook, Retention](../runbook.md#retention)).
- **Restoration not bound to a session.** Every member of the adjusters' group can have any token of
  the environment restored ([threat model, section 10](../threat-model.md#10-limitations-of-the-deployment) and [T6](../threat-model.md#t6-token-of-another-person-restored-for-an-adjuster)).

## Alternatives considered

### A token per session

The session identifier in the MAC makes tokens of different sessions unrelated; a reader cannot
link conversations. Rejected:

- **Erasure.** The index entries of a value are keyed by sessions unknown to the eraser. The entries
  of a person are found only by scanning the table and reading every value, which requires the use
  of the vault key for all values by the eraser ([ADR 0004](0004-vault-retention-and-erasure.md), E1), or by a second index from the MAC of
  the value to its sessions, which links the sessions again inside the vault.
- **Session required at both gateways.** The tokenizer tokenizes tool results under the session of
  the question. The tools gateway receives the tool calls of the agent, not the request of the user;
  the session is carried by the requests of the agent, and the transfer of a session identifier to
  the interceptor there is not measured.
- **Memory across sessions.** A conversation that reads earlier sessions from Memory receives tokens
  that differ from the current ones for the same person.

### A token per claim

The claim identifier in the MAC separates the claims of a person. Rejected: the values of the
question are tokenized before any tool call, so the claim is unknown at that time; the comparison
across claims, part of the work of an adjuster, is lost. Erasure has the same cost as per session.

### A new random token for every occurrence

Without an index, neither a reader nor the agent can link two occurrences of a value. Rejected: the agent cannot determine that the claimant of
a claim is the holder of a policy, which is the purpose of tokens over masking
([README, Requirements](../../README.md#requirements)).
