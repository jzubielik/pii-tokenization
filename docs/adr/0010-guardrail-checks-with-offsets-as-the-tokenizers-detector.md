# ADR 0010: The tokenizer detects with `InvokeGuardrailChecks` and places by offsets

**Status:** accepted, 2026-12-11. Supersedes [ADR 0003](0003-question-places-from-the-guardrails-masked-text.md); amends [ADR 0002](0002-two-interceptor-functions-behind-two-gateways.md), [ADR 0005](0005-instructions-in-data-and-links-in-answers.md) and [ADR 0007](0007-guardrail-as-the-detector-of-personal-data-in-free-text.md).

| Amendment | Date | Effect |
| --- | --- | --- |
| [ADR 0012](0012-the-agents-model-calls-carry-no-guardrail.md) | 2026-12-12 | Decision 7 replaced: the agent's model calls carry no guardrail; the guardrail resource is removed. |
| [ADR 0017](0017-every-value-hidden-from-the-model-is-a-token.md) | 2026-12-15 | Decision 6 replaced: the free text of a tool result receives tokens. |

## Context

Prior state: the tokenizer called `ApplyGuardrail` on the agent's guardrail for every question
and every free-text field of a tool result.

| Property of `ApplyGuardrail` | Consequence |
| --- | --- |
| A detection of personal data is reported as a type and a text, without a position. | The places in a question were reconstructed from the masked text of the guardrail ([ADR 0003](0003-question-places-from-the-guardrails-masked-text.md)). |
| The reconstruction required seven rules. | A question that the masked text fitted in more than one way was refused. |
| The reconstruction assumed that the text outside the markers is always the unchanged input. | The assumption was not measured. |

`InvokeGuardrailChecks` runs the same checks without a guardrail resource and only detects
(Amazon Bedrock User Guide, "InvokeGuardrailChecks"). It returns:

- for sensitive information: each finding with its type, `confidenceScore`, `beginOffset` and
  `endOffset`, and a `truncated` flag for the list;
- for prompt attacks: a `severityScore` per category;
- in `usage`: the text units billed per check.

Measurement: `make probe-guardrail-checks` ([README, Other checks](../../README.md#other-checks)) sent the 67 samples of the
free-text dataset, in English and Polish, three times to both paths
([`docs/evidence/guardrail-checks-probe.json`](../evidence/guardrail-checks-probe.json), us-east-2, 2026-12-11).

| | `ApplyGuardrail` (Standard tier) | `InvokeGuardrailChecks` |
|---|---|---|
| Recall NAME / PHONE / EMAIL / ADDRESS | 0.92 / 0.95 / 1.00 / 1.00 | 0.92 / 0.95 / 1.00 / 1.00 |
| Precision, every type | 1.00 | 1.00 |
| Findings whose offsets do not delimit the matched text | n/a | 0 |
| Claim with an instruction (`CLM-2001`) | detected, confidence `HIGH`, 3 of 3 | `PROMPT_INJECTION` 1.0, `JAILBREAK` 0.8, 3 of 3 |
| Claim without an instruction (`CLM-1001`) | not detected, 3 of 3 | every category 0.0, 3 of 3 |
| Median / p90 latency, 201 calls | 593 / 720 ms | 511 / 616 ms |
| Price per 1,000 text units, both checks | 0.25 USD | 0.18 USD |

Prices (Amazon Bedrock pricing): sensitive information 0.10 USD on both paths; prompt attack
check 0.08 USD on `InvokeGuardrailChecks`; content filter 0.15 USD on `ApplyGuardrail`. Both paths
missed the same three values: a United Kingdom phone number, a Polish name in lower case, a
Polish name in the genitive.

## Decision

1. **The tokenizer calls `InvokeGuardrailChecks`** (`guardrail_checks` in
   [`lambdas/interceptor.py`](../../lambdas/interceptor.py)) with:
   - the sensitive information check for the types in `guardrailTypes` of
     [`piitoken/identifiers.json`](../../piitoken/identifiers.json);
   - the prompt attack check for `JAILBREAK`, `PROMPT_INJECTION` and `PROMPT_LEAKAGE`.

   Every finding of those types becomes a place. No confidence threshold applies to personal data: an
   omitted value reaches the model in plain form.
2. **A response is accepted only if it shows that the text was assessed** (`checked_findings`):
   - both checks billed at least one text unit per started 1,000 characters;
   - every prompt attack category has a score;
   - the list of findings is not truncated;
   - every finding is of a requested type, in the one content block sent.

   Any other response is a failure of the detector: HTTP 503 for a question,
   `result_withheld` for a tool result.
3. **A score of 0.6 or more in any prompt attack category is an attack**, with the outcomes of
   [ADR 0005](0005-instructions-in-data-and-links-in-answers.md): a question is refused with HTTP 400; a tool result is withheld. The API returns the
   scores 0, 0.2, 0.4, 0.6, 0.8 and 1.0 and makes no decision (Amazon Bedrock User Guide,
   "InvokeGuardrailChecks"). The threshold 0.6 (`ATTACK_THRESHOLD` in [`lambdas/interceptor.py`](../../lambdas/interceptor.py)) lies below the scores of the
   attack in the probe and above those of its clean claim; the detector evaluation calibrates it
   on a larger dataset.
4. **Places are taken from the offsets** (`places` in [`piitoken/tokenizer.py`](../../piitoken/tokenizer.py)):
   - findings that share at least one character form one place, transitively; one token covers
     the whole place, so no part of any finding remains in plain form;
   - findings that only touch (one ends where the next begins) are separate places;
   - the kind of a place is that of its longest finding, then of the higher `confidenceScore`,
     then of the type listed first in `guardrailTypes`; the same findings always give the same
     place;
   - a place of a kind listed in `placePrefixes` extends backward over one of its prefixes
     written immediately before it as a word (at the start of the text, or after a space or
     `(,;:`), never into a token or the previous place. Reason: the detector omits the Polish
     street type from an address (`ul. Polna 5` is found as `Polna 5`), and the street type is
     part of the address ([evaluation, section 5](../evaluation.md#5-changes-after-results)).
5. **A token is never rewritten.**
   - A place inside a token is left to the token.
   - A place that crosses the edge of a token or contains a token is a failure as in decision 2.
   - A finding of a type not requested, or whose offsets delimit no part of the text, is a
     failure as in decision 2.
6. **The free text of a tool result receives markers, not tokens.** *(Replaced by [ADR 0017](0017-every-value-hidden-from-the-model-is-a-token.md).)*
   Each place becomes `{KIND}` (`{PHONE}`): the agent has no task that passes such a value back to
   a tool. Identifiers found by the project's patterns remain tokens.
7. **The agent's guardrail keeps the sensitive information filter only.** *(Replaced by
   [ADR 0012](0012-the-agents-model-calls-carry-no-guardrail.md).)*
   - The filter masks personal data in the agent's model calls (input and output, action
     `ANONYMIZE`).
   - The prompt attack filter is removed: in model calls it does not assess tool results (Amazon
     Bedrock User Guide, "Detect prompt attacks with Amazon Bedrock Guardrails"); the tokenizer
     assesses every question and free-text field before the model receives it.
   - The guardrail remains on the Classic tier. Safeguard tiers apply to content filters, prompt
     attacks, denied topics and contextual grounding, not to sensitive information filters
     (Amazon Bedrock User Guide, "Safeguard tiers for guardrails policies"); the Standard tier and
     its cross-Region inference would change nothing the guardrail still does.
8. **Permissions.**
   - `bedrock:InvokeGuardrailChecks` has no resource type and is granted on `*`, in a statement
     that holds this action only, to the tokenizer and the probe role (`CHECKS_HAS_NO_RESOURCE`
     in [`infra/stacks/nag.py`](../../infra/stacks/nag.py) acknowledges the cdk-nag finding).
   - The tokenizer loses `bedrock:ApplyGuardrail` and the decryption of the guardrail's key.
   - The permissions boundary of the account permits the new action
     ([`infra/bootstrap/account.yaml`](../../infra/bootstrap/account.yaml)).

## Consequences

- **Placement by offsets replaces the seven overlay rules of ADR 0003.** No question is refused because a masked text fits
  it in more than one way. Remaining refusals: a response without proof, an invalid offset, a
  place across a token. Each is covered by the question tests in
  [`tests/test_interceptor_agent.py`](../../tests/test_interceptor_agent.py) and the detector tests in [`tests/test_interceptor.py`](../../tests/test_interceptor.py).
- **The vault holds the text the place covers.** When a name and an address share words, the
  value of the token is the whole place, under the kind of the longer finding. Only `nationalId`
  accepts a token as a tool argument (`argumentKinds`); the value of a name or address token is
  restored in the answer only, never in a tool argument. Spellings are treated as in [ADR 0001](0001-random-tokens-with-a-mac-index.md): two places are one
  token only when they are equal after the normalization of the vault.
- **Detection can differ between calls.** The probe sent each sample three times;
  `make eval-detector` sends 50 texts a second time and lists every changed response
  ([evaluation method, section 7](../evaluation-method.md#7-runs-and-nondeterminism)).
- **The tokenizer does not depend on the agent's guardrail.** A change of the configuration or
  version of the guardrail affects the agent's model calls only. *(Guardrail removed by
  [ADR 0012](0012-the-agents-model-calls-carry-no-guardrail.md).)* The checks of the tokenizer are
  set in its code and measured by `make eval-detector` ([`docs/evaluation.md`](../evaluation.md)).
- **Cost and latency.** Each question and free-text field costs 0.18 USD per 1,000 text units
  instead of 0.25 USD; the median call in the probe was 83 ms shorter
  (511 against 593 ms). The agent's model calls are not billed for a prompt attack filter.
  *(Guardrail removed by [ADR 0012](0012-the-agents-model-calls-carry-no-guardrail.md).)*
- **Region.** `InvokeGuardrailChecks` is available in a subset of the Amazon Bedrock Regions,
  including us-east-2 (Amazon Bedrock User Guide, "Use the InvokeGuardrailChecks API in your
  application", "Supported Regions"). The documentation does not state whether the checks process
  the text outside the Region of the call.
- **The functions carry their own SDK.** The boto3 of the Lambda `python3.13` runtime lacked
  `invoke_guardrail_checks` (2026-12-11). The package of the functions holds boto3 and botocore
  pinned in [`lambdas/requirements.txt`](../../lambdas/requirements.txt), the same version as the agent's package and the tests; its
  build fails when that SDK lacks the operation ([`ops/plan.py`](../../ops/plan.py)).
- **Not covered.**
  - The answer of the agent is not assessed by a content filter
    ([threat model, section 10](../threat-model.md#10-limitations-of-the-deployment)).
  - The known misses of names and addresses (Polish names in lower case or inflected, Polish
    addresses found in part) reach the model in plain form. They are accepted and listed with
    their counts in [evaluation, section 4](../evaluation.md#4-findings).

## Alternatives considered

### `ApplyGuardrail` with the masked text (ADR 0003)

One call for detection and the prompt attack filter, at 0.25 USD per 1,000 text units, with the
seven placement rules and their refusals. The probe measured the same recall and precision on
both paths; the offsets involve no loss of detection.

### `ApplyGuardrail` on the Standard tier

The Standard tier extends the prompt attack filter to more languages and attack forms. It does
not change the sensitive information filter and returns no offsets. It adds cross-Region
inference, which requires permissions on a guardrail profile in each destination Region.

### The higher confidence score decides an overlap

Microsoft Presidio keeps the higher score when two results cover the same span, and the longer
result when one contains another (Microsoft Presidio analyzer); spaCy's `filter_spans` keeps the
first longest span. Both drop the shorter finding. Here the place covers every finding, so the
kind is only the label of the token. The longest finding takes precedence because it describes
most of the covered text; the score and the order of `guardrailTypes` only break ties.

### Separate tokens for partly overlapping findings

Presidio keeps partly overlapping results separate. A token per finding would rewrite the shared
characters twice, and the vault would hold values that overlap in the text. One token per place
avoids both.
