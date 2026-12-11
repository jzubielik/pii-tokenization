# ADR 0003: The places of personal data in a question come from the guardrail's masked text

**Status:** superseded by ADR 0010, 2026-12-11. The tokenizer places personal data by the
offsets of `InvokeGuardrailChecks`; the rules below and `_masked_spans` no longer exist.

## Context

The tokenizer turns the personal data the guardrail detects in a user's question into tokens.
`ApplyGuardrail` reports each detection as a type and a text (`GuardrailPiiEntityFilter`: `type`,
`match`, `action`, `detected`); it gives no position in the text. A detection is therefore a
text, and the same text can stand in more than one place.

The previous design searched the question for each detection's text, longest first, and replaced
every occurrence. Two defects followed from it:

- **Replacement inside another word.** A detected `Ann` also replaced the first letters of
  `Annual`: `Annual report` reached the agent as `NAME_… ual report`. No value leaked, but the
  question the agent read was altered.
- **Overlapping detections left part of a value in the clear.** With `NAME` `Jane Doe` and
  `ADDRESS` `Doe Street 12, Springfield` in `Write to Jane Doe Street 12, Springfield`, the longer
  detection was replaced first, the shorter one was no longer found, and `Jane` reached the agent
  in plain form, without an error.

A rule that replaces only whole words does not resolve the first defect: the guardrail can detect
a name written against a word (`JaneDoe`), which has to become a token as well.

## Decision

The places come from the masked text the same `ApplyGuardrail` call returns in `outputs`. With the
anonymize action the guardrail replaces each detected value by its type in braces, such as
`{NAME}` (Amazon Bedrock User Guide, "Remove PII from conversations by using sensitive information
filters"). The tokenizer lays the masked text over the question (`_masked_spans` in
`piitoken/tokenizer.py`):

1. The text between markers must be the question's own text, character for character. Each
   marker covers the part of the question between the texts around it, and that part becomes a
   token of the marker's type.
2. Only the types the guardrail detected count as markers, so a `{NAME}` typed by the user is
   text when no name was detected.
3. A covered part must hold a detection of its type, equal to it or containing it: the guardrail
   can mask overlapping detections as one place.
4. Adjacent markers (`{NAME}{ADDRESS}`) are split only where each part is a detection of its type.
5. The text between two markers can also stand inside a covered part (the space in
   `{NAME} {NAME}` over `Anna Nowak Jan Kowalski`). Every way of laying the masked text over the
   question is tried, and exactly one must fit.
6. Every detection must lie inside a covered part.
7. A covered part inside a token is left to the token. A covered part across a token's edge stops
   the question: a token is never rewritten.

A masked text that fails any of these rules stops the question with HTTP 503
`tokenization unavailable`, as a failure of the guardrail or of the vault does.

## Consequences

- **The agent receives the masked text with tokens in place of its markers.** No part of the
  question that the guardrail masked reaches the agent, whatever the guardrail does with
  overlapping detections. Rule 3 decides only which value the vault stores under the token.
- **Only the places the guardrail masked change.** `Annual` stays a word; a name written against
  a word still becomes a token, set apart by a space.
- **Some questions are refused.** A masked text that fits the question in two ways is
  refused, for example `{NAME} {NAME}` over `Jan Kowalski Jan` with the detections `Jan` and
  `Jan Kowalski`. The rules and each kind of refusal are covered by the question tests in
  `tests/test_interceptor_agent.py`.
- **No additional call and no additional permission.** The masked text is part of the response
  the tokenizer already receives.
- **Not yet measured on an account:** how the guardrail masks overlapping detections (one marker,
  two adjacent markers, or a detection left out), and whether the text outside the markers is
  always the input unchanged. If it is not, rule 1 refuses the question.

## Alternatives considered

### Refuse a question with overlapping detections

Search the question for every detection and refuse it when two detections overlap. This closes
the leak but keeps the replacement inside other words, and it refuses every question in which the
guardrail reports a name and an address that share words.

### Join overlapping detections into one token

Join overlapping occurrences into one place and give it the type of the longer detection. This
closes the leak without a refusal, but it also keeps the replacement inside other words, and it
needs positions that only the search for the text provides, so a detection that also occurs inside
another word joins that word's place.

### Replace whole words only

Replace an occurrence only between word boundaries. This keeps `Annual` but leaves a name written
against a word in plain form, and it does not resolve overlapping detections.
