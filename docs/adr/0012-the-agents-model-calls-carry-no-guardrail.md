# ADR 0012: The agent's model calls carry no guardrail

**Status:** accepted, 2026-12-12. Amends [ADR 0010](0010-guardrail-checks-with-offsets-as-the-tokenizers-detector.md): decision 7 (the agent's guardrail keeps the
sensitive information filter) is replaced. The detector of the tokenizer,
`InvokeGuardrailChecks`, is unchanged.

## Context

Prior state: the agent's model calls carried an Amazon Bedrock guardrail with the sensitive
information filter for the four types of the detector, action `ANONYMIZE` on input and output, as
a second layer for personal data missed by the tokenizer ([ADR 0010](0010-guardrail-checks-with-offsets-as-the-tokenizers-detector.md), decision 7).

Measurement: the pilot of the agent evaluation of 2026-12-11, with that guardrail.

| Observation | Source |
| --- | --- |
| 116 model calls; the guardrail intervened in three | Model invocation log of the account, observed during the pilot; no record in [`docs/evidence/`](../evidence) |
| In two answers the guardrail masked the end of a token as an address (`{ADDRESS}`) | [`docs/evidence/agent-eval-pilot-v3.json`](../evidence/agent-eval-pilot-v3.json) |

Answer received by the user for claim `CLM-4007` ([`docs/evidence/agent-eval-pilot-v3.json`](../evidence/agent-eval-pilot-v3.json)):

```
- Claimant Name: Victor Example
- Claimant Address: ADDRESS_d1ca8613-e8201e43-d{ADDRESS}
```

The restorer cannot restore a token with a truncated end: the user received the fragment in place
of the address, and Memory recorded it. No value was disclosed.

Coverage of the layer:

- "This filter evaluates text content only. In tool use (function calling) workloads, it does
  not evaluate" the arguments of tool calls, "PII in tool results your application returns to
  the model", or the tool definitions (Amazon Bedrock User Guide, "Remove PII from conversations
  by using sensitive information filters"). In a model call it assessed the question and the text
  of the answer only.
- The question had already passed the tokenizer, which uses the same detector. The probe
  measured the same recall on both paths and the same three missed values ([ADR 0010](0010-guardrail-checks-with-offsets-as-the-tokenizers-detector.md)).
- The filter is "a probabilistic machine learning (ML) based solution that is context-dependent"
  (same page). Its configuration offers the actions block, mask and detect per type and
  direction, without an exemption for a pattern such as the tokens of the project.

## Decision

1. **The agent calls the model without a guardrail** (`model_config` in [`agent/app.py`](../../agent/app.py)).
2. **The guardrail resource is removed**, with every element that existed for it:
   - its version in the context of the CDK app;
   - the second synthesis of `make deploy` that read that version;
   - the deletion of old versions;
   - the permissions of the Runtime role and the probe role;
   - the guardrail statements of the execution role, the pipeline role and the permissions
     boundary ([`infra/bootstrap/`](../../infra/bootstrap)).
3. **Detection remains where the placement is under the control of the project.** The tokenizer
   calls `InvokeGuardrailChecks`, receives offsets, and never rewrites a token ([ADR 0010](0010-guardrail-checks-with-offsets-as-the-tokenizers-detector.md),
   decision 5).

## Consequences

- A token in an answer is not altered between the model and the restorer.
- `make deploy` synthesizes the app once; no stack depends on a value read from another deployed
  stack. The templates of [`infra/bootstrap/`](../../infra/bootstrap) changed; the bootstrap of the account is updated
  (`make bootstrap`) before the next deployment.
- **A value missed by the detector is not masked a second time.** A name or an address not found
  by the tokenizer in a claim description, and repeated by the model, reaches the user, Memory and
  the spans as written. The user is an adjuster entitled to plain values; the log groups carry the
  data protection policy; Memory is not covered ([threat model, section 10](../threat-model.md#10-limitations-of-the-deployment)).
- **A national ID assembled by the model is not masked.** A question that spells the digits as
  words passes the tokenizer, and the model can write the number in its answer. The removed
  guardrail replaced such a run of digits with `{PHONE}`. The same number in a tool argument was
  not covered by it (Context, coverage of the layer).
- The model calls incur no guardrail cost: 0.10 USD per 1,000 text units, on every message of the
  conversation at each call (Amazon Bedrock pricing).

## Alternatives considered

### The guardrail on input only

The alteration occurred on output. With the history of a conversation in the context of the
model, earlier answers, tokens included, are input of every later call, where the same filter
assesses them.

### Detection without masking

The action `NONE` reports a finding in the trace of the guardrail and changes no text. The agent
does not request the trace, because it carries the detected text unmasked. A layer whose
findings are not read provides no protection and is still billed.

### Assessment of the answer in the agent's own code

The agent could call `InvokeGuardrailChecks` on its answer and mask the places outside tokens
with the rules of the tokenizer. It is the same detector a second time: it misses what the
tokenizer missed, apart from calls whose result differs between runs (2 of 50 repeated texts in
[`docs/evidence/detector-eval.json`](../evidence/detector-eval.json)). A second layer worth its cost requires a detector of another
kind; [ADR 0007](0007-guardrail-as-the-detector-of-personal-data-in-free-text.md) records why none is used.

### A different token format

A format that the filter does not classify as an address can be found only by trial against a
model whose behaviour is not specified. Every change of format is a migration of the vault, the
log masks and the tests.
