# ADR 0006: A token is valid in the whole environment, not in one session

**Status:** accepted, 2026-12-10

## Context

A token stands for one value of one kind. The scope of a token is the set of places where the
same value receives the same token. The scope decides two things that pull in opposite
directions:

- **What the agent can relate.** The agent compares people across tools by their tokens: the
  scripted model concludes that a claim belongs to a policy holder when the holder's token equals
  the claimant's (`agent/scripted_model.py`). Two tool results of one question must therefore
  give one person the same token.
- **What a reader can link.** Logs, traces and Memory hold tokens only, but the same token in two
  conversations shows that they concern the same person. Pseudonymised data remains personal
  data under the GDPR (Recital 26), and a token that links conversations widens what a reader of
  those stores learns.

## Decision

The scope is the environment. The index entry of a value is keyed by the MAC of its kind and its
normalized form (ADR 0001), with no session, user or claim in the MAC. Every session and every
user of the environment receives the same token for the same value, until the token is reissued
before Memory could outlive it (ADR 0004).

## Consequences

- The agent relates a person across tools, questions and sessions.
- **Erasure by value works.** `make erase` computes one MAC from the value and finds every live
  entry of it (ADR 0004). This is the reason the scope is not narrower: see the alternatives.
- **Linkability for readers.** A reader of logs, traces or Memory sees that conversations
  concern one person. It is bounded by the retention of each store and by the reissue cycle: a
  value seen regularly receives a new token every vault retention minus the reissue window
  (docs/threat-model.md, section 10; runbook, section 18.1).
- **Restoration is not tied to a session.** Every member of the adjusters' group can have any
  token of the environment restored (docs/threat-model.md, section 10 and T6).

## Alternatives considered

### A token per session

The session identifier in the MAC would make tokens of different sessions unrelated, so a reader
could not link conversations. Costs:

- **Erasure.** A value's index entries would be keyed by sessions the eraser does not know. Every
  entry of a person could then be found only by scanning the table and reading every value, which
  would require giving the eraser the use of the vault key for all values (ADR 0004, E2), or by a
  second index from the value's MAC to its sessions, which links the sessions again inside the
  vault.
- **Both gateways need the session.** The tokenizer would tokenize tool results under the
  session of the question. The tools gateway receives the agent's tool calls, not the user's
  request, so the session would be carried by the agent's own requests; the project has not
  measured how a session identifier reaches the interceptor there.
- **Memory across sessions.** A conversation that later reads earlier sessions from Memory would
  meet tokens that no longer match the current ones for the same person.

### A token per claim

The claim identifier in the MAC would separate a person's claims. The question's values are
tokenized before any tool is called, so the claim is not known when the question is tokenized,
and the comparison across claims, which is part of an adjuster's work, would be lost. Erasure has
the same cost as per session.

### A new random token for every occurrence

No index at all: nothing could be linked, by the agent either. The agent could not tell that the
claimant of a claim is the holder of a policy, which is the purpose of tokens instead of masks
(README, "Problem").
