# ADR 0003: The places of personal data in a question come from the guardrail's masked text

**Status:** superseded by [ADR 0010](0010-guardrail-checks-with-offsets-as-the-tokenizers-detector.md), 2026-12-11. The tokenizer places personal data by the offsets
of `InvokeGuardrailChecks`; the rules below and `_masked_spans` no longer exist. The sections below
record the decision as made.

## Context

The tokenizer replaces the personal data that the guardrail detects in a question of the user with
tokens. `ApplyGuardrail` reports each detection as a type and a text (`GuardrailPiiEntityFilter`:
`type`, `match`, `action`, `detected`), without a position in the text. A detection is therefore a
text, and one text can occur in more than one place.

Previous design: the question is searched for the text of each detection, longest first, and every
occurrence is replaced. Defects:

| Defect | Example | Effect |
| --- | --- | --- |
| Replacement inside another word | A detected `Ann` replaces the first letters of `Annual`: `Annual report` reaches the agent as `NAME_… ual report`. | No value disclosed; the question read by the agent is altered. |
| Overlapping detections leave part of a value in plain form | `NAME` `Jane Doe` and `ADDRESS` `Doe Street 12, Springfield` in `Write to Jane Doe Street 12, Springfield`: the longer detection is replaced first, the shorter one is no longer found. | `Jane` reaches the agent in plain form, without an error. |

A rule that replaces whole words only does not resolve the first defect: the guardrail can detect a
name joined to a word without a space (`JaneDoe`), which must also become a token.

## Decision

1. **Source of the places.** The places come from the masked text returned by the same
   `ApplyGuardrail` call in `outputs`. With the anonymize action the guardrail replaces each
   detected value with its type in braces, such as `{NAME}` (Amazon Bedrock User Guide, "Remove
   PII from conversations by using sensitive information filters"). The tokenizer lays the masked
   text over the question (`_masked_spans` in [`piitoken/tokenizer.py`](../../piitoken/tokenizer.py)).
2. **Rules of the overlay.** In this decision, a guardrail marker is a type in braces in the masked
   text, and a covered part is the part of the question that a guardrail marker replaces.
   1. The text between guardrail markers equals the text of the question, character for
      character. Each guardrail marker covers the part of the question between the texts around
      it; that part becomes a token of the type of the marker.
   2. Only the detected types count as guardrail markers; a `{NAME}` typed by the user is text
      when no name was detected.
   3. A covered part holds a detection of its type, equal to it or containing it: the guardrail
      can mask overlapping detections as one place.
   4. Adjacent guardrail markers (`{NAME}{ADDRESS}`) are split only where each part is a
      detection of its type.
   5. The text between two guardrail markers can also occur inside a covered part (the space in
      `{NAME} {NAME}` over `Anna Nowak Jan Kowalski`). Every overlay of the masked text on the
      question is tried; exactly one must fit.
   6. Every detection lies inside a covered part.
   7. A covered part that lies inside a token is not replaced; the token stays. A covered part across the edge of a
      token stops the question: a token is never rewritten.
3. **Refusal.** A masked text that fails any rule stops the question with HTTP 503
   `tokenization unavailable`, as a failure of the guardrail or of the vault does.

## Consequences

- **The agent receives the masked text with tokens in place of the guardrail markers.** No part of
  the question masked by the guardrail reaches the agent, independently of the handling of
  overlapping detections by the guardrail. Rule 2.3 determines only which value the vault stores
  under the token.
- **Only the places masked by the guardrail change.** `Annual` remains a word; a name joined
  to a word without a space becomes a token, separated by a space.
- **Refused questions.** A masked text that fits the question in two ways is refused, such as
  `{NAME} {NAME}` over `Jan Kowalski Jan` with the detections `Jan` and `Jan Kowalski`. The rules
  and each kind of refusal are covered by the question tests in [`tests/test_interceptor_agent.py`](../../tests/test_interceptor_agent.py).
- **No additional call or permission.** The masked text is part of the response the tokenizer
  already receives.
- **Not measured on an account:** the masking of overlapping detections by the guardrail (one
  marker, two adjacent markers, or a detection left out), and whether the text outside the
  guardrail markers always equals the input. Where it does not, rule 2.1 refuses the question.

## Alternatives considered

### Refusal of a question with overlapping detections

The question is searched for every detection and refused when two detections overlap. Rejected:
closes the disclosure but keeps the replacement inside other words, and refuses every question in
which the guardrail reports a name and an address that share words.

### Overlapping detections joined into one token

Overlapping occurrences form one place with the type of the longer detection. Rejected: closes the
disclosure without a refusal but keeps the replacement inside other words; the positions come only
from the search for the text, so a detection that also occurs inside another word joins the place
of that word.

### Replacement of whole words only

An occurrence is replaced only between word boundaries. Rejected: keeps `Annual` but leaves a name
joined to a word without a space in plain form, and does not resolve overlapping detections.
