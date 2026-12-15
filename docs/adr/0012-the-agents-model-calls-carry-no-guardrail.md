# ADR 0012: The agent's model calls carry no guardrail

**Status:** accepted, 2026-12-12. Amends ADR 0010: decision 7 (the agent's guardrail keeps the
sensitive information filter) is replaced. The tokenizer's detector, `InvokeGuardrailChecks`, is
unchanged.

## Context

The agent's model calls carried an Amazon Bedrock guardrail with the sensitive information
filter for the four types of the detector, action `ANONYMIZE` on input and output, as a second
layer for personal data the tokenizer missed (ADR 0010, decision 7).

The pilot of the agent evaluation ran 116 model calls with that guardrail. It intervened in
three, and in two it masked the end of a token as an address. The answer the user received for
claim `CLM-4007` (`docs/evidence/agent-eval-pilot.json`):

```
- Claimant Name: Victor Example
- Claimant Address: ADDRESS_d1ca8613-e8201e43-d{ADDRESS}
```

The restorer cannot restore a token whose end is gone, so the user received the fragment in
place of the address, and Memory recorded it. No value was disclosed.

What the layer covered was narrow:

- "This filter evaluates text content only. In tool use (function calling) workloads, it does
  not evaluate" the arguments of tool calls, "PII in tool results your application returns to
  the model", or the tool definitions (Amazon Bedrock User Guide, "Remove PII from conversations
  by using sensitive information filters"). In a model call it therefore assessed the question
  and the text of the answer only.
- The question had already passed the tokenizer, which uses the same detector; the probe
  measured the same recall on both paths and the same three missed values (ADR 0010).
- The filter is "a probabilistic machine learning (ML) based solution that is context-dependent"
  (the same page), and its configuration offers the actions block, mask and detect per type and
  direction, with no way to exempt a pattern such as the project's tokens.

## Decision

1. **The agent calls the model without a guardrail** (`model_config` in `agent/app.py`).
2. **The guardrail resource is removed** with everything that existed for it: its version in the
   context of the CDK app, the second synthesis of `make deploy` that read that version, the
   deletion of old versions, the permissions of the Runtime role and the probe role, and the
   guardrail statements of the execution role, the pipeline role and the permissions boundary
   (`infra/bootstrap/`).
3. **Detection stays where the placement is under the project's control.** The tokenizer calls
   `InvokeGuardrailChecks`, receives offsets, and never rewrites a token (ADR 0010, decision 5).

## Consequences

- A token in an answer is no longer altered between the model and the restorer.
- `make deploy` synthesizes the app once, and no stack depends on a value read from another
  deployed stack. The account's bootstrap must be updated before the next deploy (`make
  bootstrap`), because the templates of `infra/bootstrap/` changed.
- **A value the detector missed is not masked a second time.** A name or an address that the
  tokenizer did not find in a claim description, and that the model repeats, reaches the user,
  Memory and the spans as written. The user is an adjuster entitled to plain values; the log
  groups carry the data protection policy; Memory is not covered (docs/threat-model.md, section 10).
- **A national ID assembled by the model is not masked.** A question that spells the digits as
  words passes the tokenizer, and the model can write the number in its answer. The removed
  guardrail replaced such a run of digits with `{PHONE}`. The same number in a tool argument was
  never covered by it (`make test-env`, `acceptance/test_logs.py`).
- The model calls are no longer billed for a guardrail: 0.10 USD per 1,000 text units, on every
  message of the conversation at each call (Amazon Bedrock pricing).

## Alternatives considered

### Keep the guardrail on input only

The alteration was observed on output. With the history of a conversation in the model's
context, earlier answers, tokens included, become input of every later call, where the same
filter assesses them.

### Detect without masking

The action `NONE` reports a finding in the guardrail's trace and changes no text. The agent does
not request the trace, because it carries the detected text unmasked; a layer whose findings
nothing reads protects nothing and is still billed.

### Assess the answer in the agent's own code

The agent could call `InvokeGuardrailChecks` on its answer and mask the places outside tokens
with the tokenizer's rules. It is the same detector a second time: it would miss what the
tokenizer missed, apart from the calls whose result differs between runs (2 of 50 repeated texts
in `docs/evidence/detector-eval.json`). A second layer worth its cost needs a detector of
another kind; ADR 0007 records why none is used.

### Change the token's format

A format the filter does not take for an address could only be found by trial against a model
whose behaviour is not specified, and every change of format is a migration of the vault, the
log masks and the tests.
