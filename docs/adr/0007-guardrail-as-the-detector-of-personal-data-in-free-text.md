# ADR 0007: Amazon Bedrock Guardrails finds personal data in free text

**Status:** accepted, 2026-12-10. Amended by [ADR 0010](0010-guardrail-checks-with-offsets-as-the-tokenizers-detector.md), 2026-12-11: the detector remains the
sensitive information filter of Amazon Bedrock Guardrails, called through `InvokeGuardrailChecks`,
which returns offsets; the consequence "No positions" no longer applies; recall is measured for
English and Polish; `make verify-free-text` is replaced by `make eval-detector` ([`docs/evaluation.md`](../evaluation.md)).
Amended by [ADR 0012](0012-the-agents-model-calls-carry-no-guardrail.md), 2026-12-12: the guardrail resource is removed; decision 2 and
the consequence "Version" no longer apply.
The sections below record the decision as made.

## Context

| Data | Detection |
| --- | --- |
| Fields with a kind | Tokenized by field name. |
| National IDs | The pattern of the project with a check digit ([`piitoken/identifiers.py`](../../piitoken/identifiers.py)). The national ID rules of the data protection policy in [`piitoken/identifiers.json`](../../piitoken/identifiers.json), and the detection of national IDs by the pattern of the tokenizer rather than by a guardrail pattern, are based on the record of `make probe-patterns` ([`docs/evidence/pattern-probe.json`](../evidence/pattern-probe.json)). |
| Names, addresses, phone numbers and e-mail addresses in prose (a question or a free-text field of a tool) | Require a detector. A detector is probabilistic; its recall determines how much personal data reaches the model. |

## Decision

1. **Detector.** The sensitive information filter of Amazon Bedrock Guardrails, called by the
   tokenizer with `ApplyGuardrail`, detects the types listed in `guardrailTypes` of
   [`piitoken/identifiers.json`](../../piitoken/identifiers.json).
2. **Coverage check.** The guardrail is built from the same list. The interceptor refuses a response
   that does not cover every type (`checked_findings` and `assessed` in [`lambdas/interceptor.py`](../../lambdas/interceptor.py)).
3. **Measurement.** Recall and precision per type are measured by `make verify-free-text` against a
   minimum recall per type ([runbook, Check the environment](../runbook.md#check-the-environment)).

Reasons:

| Reason | Basis |
| --- | --- |
| One component for detection and for the prompt attack filter | One `ApplyGuardrail` call returns the detections, the masked text and the prompt attack assessment ([ADR 0005](0005-instructions-in-data-and-links-in-answers.md)); a text is sent to one service once. |
| Languages | Amazon Bedrock Guardrails lists further languages as supported for sensitive information filters, among them Polish ([threat model, section 10](../threat-model.md#10-limitations-of-the-deployment)). Amazon Comprehend detects PII in English and Spanish only (Amazon Comprehend Developer Guide, "Languages supported by Amazon Comprehend features"). |
| No model to operate | The project trains, hosts and versions no model of its own. |

## Consequences

- **No positions.** `ApplyGuardrail` reports a detection as a type and a text, without offsets. The
  places in a question come from the masked text of the guardrail ([ADR 0003](0003-question-places-from-the-guardrails-masked-text.md)); a masked text that
  fits the question in more than one way refuses it with HTTP 503.
- **Probabilistic recall.** A value not detected by the guardrail reaches the model in plain form
  ([threat model, section 10](../threat-model.md#10-limitations-of-the-deployment)). Recall is measured for English only.
- **Cost.** The sensitive information filter costs 0.10 USD per 1,000 text units of up to 1,000
  characters (Amazon Bedrock pricing), for every question and every free-text field.
- **Version.** A guardrail version fixes the configuration of the guardrail. The documentation does
  not state that it fixes the detection model behind the filter; `make verify-free-text` is
  repeated after a change of the guardrail and periodically.

## Alternatives considered

### Amazon Comprehend `DetectPiiEntities`

Returns each entity with its offsets and a confidence score; the placement of [ADR 0003](0003-question-places-from-the-guardrails-masked-text.md) would be
unnecessary. Rejected: English and Spanish only, so a question or a tool result in Polish is not
assessed; the prompt attack assessment remains a second call to another service.

### A second detector beside the guardrail

The union of two detectors raises recall and adds false positives, latency and a second service on
the path of every text. Applicable when `make verify-free-text` shows a recall below the minimum for
a relevant type in a relevant language; without that measurement the gain is unknown.

### A model of the project (named entity recognition)

Control over languages, formats and versions, at the cost of labelled training data, hosting,
monitoring and a measurement process of the project. Outside the scope of a demonstration; the
measurement of [runbook, Check the environment](../runbook.md#check-the-environment) applies to any detector.
