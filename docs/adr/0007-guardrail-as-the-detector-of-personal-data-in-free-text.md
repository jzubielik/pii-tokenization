# ADR 0007: Amazon Bedrock Guardrails finds personal data in free text

**Status:** accepted, 2026-12-10; amended by ADR 0010, 2026-12-11. The detector remains the
sensitive information filter of Amazon Bedrock Guardrails, called through
`InvokeGuardrailChecks`, which returns offsets; the consequence "No positions" no longer applies,
and recall is measured for English and Polish. `make verify-free-text`, named below, is replaced
by `make eval-detector` (docs/evaluation.md).

## Context

Fields with a kind are tokenized by name, and national IDs are found by the project's own
pattern with a check digit (`piitoken/identifiers.py`). The national ID rules of the data
protection policy in `piitoken/identifiers.json`, and the finding of national IDs by the
tokenizer's pattern and not by a guardrail pattern, rest on the record of `make probe-patterns`
(`docs/evidence/pattern-probe.json`). Names, addresses, phone numbers and
e-mail addresses inside prose, in a question or in a tool's free-text field, need a detector. A
detector is probabilistic, and its recall decides how much personal data reaches the model.

## Decision

The sensitive information filter of Amazon Bedrock Guardrails, called by the tokenizer with
`ApplyGuardrail`, detects the types listed in `guardrailTypes` of `piitoken/identifiers.json`. The
guardrail is built from the same list, and the interceptor refuses an answer that does not cover
every type (`_assess` in `lambdas/interceptor.py`). Its recall and precision per type are measured
by `make verify-free-text` against a minimum recall per type (runbook, section 8.2).

Reasons:

- **One component for detection and for the prompt attack filter.** The same `ApplyGuardrail`
  call returns the detections, the masked text and the prompt attack assessment (ADR 0005), so a
  text is sent to one service once.
- **Languages.** Amazon Bedrock Guardrails lists further languages as supported for sensitive
  information filters, among them Polish (docs/threat-model.md, section 10). Amazon Comprehend detects PII in
  English and Spanish only (Amazon Comprehend Developer Guide, "Languages supported by Amazon
  Comprehend features").
- **No model to operate.** The project trains, hosts and versions no model of its own.

## Consequences

- **No positions.** `ApplyGuardrail` reports a detection as a type and a text, without offsets. The
  places in a question come from the guardrail's masked text instead (ADR 0003), and a masked text
  that fits the question in more than one way refuses it with HTTP 503.
- **Probabilistic recall.** A value the guardrail does not detect reaches the model in plain form
  (docs/threat-model.md, section 10). Recall is measured for English only.
- **Cost.** The sensitive information filter costs 0.10 USD per 1,000 text units of up to 1,000
  characters (Amazon Bedrock pricing), for every question and every free-text field.
- **Version.** A guardrail version fixes the guardrail's configuration. The documentation does not
  state that it also fixes the detection model behind the filter, so `make verify-free-text` is
  repeated after a change of the guardrail and periodically.

## Alternatives considered

### Amazon Comprehend `DetectPiiEntities`

It returns each entity with its offsets and a confidence score, which would make the placement of
ADR 0003 unnecessary. It supports English and Spanish only, so a question or a tool result in
Polish would not be assessed; and the prompt attack assessment would remain a second call to
another service.

### A second detector next to the guardrail

The union of two detectors raises recall and adds false positives, latency and a second service on
the path of every text. It is the measure to take when `make verify-free-text` shows a recall below
the minimum for a type that matters, in the language that matters; without that measurement the
gain is not known.

### A model of the project's own (named entity recognition)

Control over languages, formats and versions, at the cost of labeled training data, hosting,
monitoring and a measurement process of the project's own. Outside the scope of a demonstration;
the measurement of section 8.2 is the part that carries over to any detector.
