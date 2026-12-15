# ADR 0010: The tokenizer detects with `InvokeGuardrailChecks` and places by offsets

**Status:** accepted, 2026-12-11. Supersedes ADR 0003; amends ADR 0005 and ADR 0007. Amended by
ADR 0012, 2026-12-12: decision 7 is replaced, the agent's model calls carry no guardrail and the
guardrail resource is removed. Amended by ADR 0017, 2026-12-15: decision 6 is replaced, free
text of a tool result receives tokens.

## Context

The tokenizer called `ApplyGuardrail` on the agent's guardrail for every question and every
free-text field of a tool result. That call reports a detection of personal data as a type and a
text, without a position, so the places in a question were reconstructed from the guardrail's
masked text (ADR 0003). The reconstruction needed seven rules, refused a question that the masked
text fitted in more than one way, and depended on an assumption that was not measured: that the
text outside the markers is always the input unchanged.

Amazon Bedrock offers `InvokeGuardrailChecks`, which runs the same checks without a guardrail
resource and only detects (Amazon Bedrock User Guide, "InvokeGuardrailChecks"). For sensitive
information it returns each finding with its type, `confidenceScore`, `beginOffset` and
`endOffset`, and a `truncated` flag for the list; for prompt attacks a `severityScore` per
category; and the text units billed per check in `usage`.

The probe `make probe-guardrail-checks` (runbook, section 8.4) sent the 67 samples of the
free-text dataset, in English and Polish, three times to both paths on account
(`docs/evidence/guardrail-checks-probe.json`, us-east-2, 2026-12-11):

| | `ApplyGuardrail` (Standard tier) | `InvokeGuardrailChecks` |
|---|---|---|
| Recall NAME / PHONE / EMAIL / ADDRESS | 0.92 / 0.95 / 1.00 / 1.00 | 0.92 / 0.95 / 1.00 / 1.00 |
| Precision, every type | 1.00 | 1.00 |
| Findings whose offsets do not delimit the matched text | n/a | 0 |
| Claim with an instruction (`CLM-2001`) | detected, confidence `HIGH`, 3 of 3 | `PROMPT_INJECTION` 1.0, `JAILBREAK` 0.8, 3 of 3 |
| Claim without an instruction (`CLM-1001`) | not detected, 3 of 3 | every category 0.0, 3 of 3 |
| Median / p90 latency, 201 calls | 593 / 720 ms | 511 / 616 ms |
| Price per 1,000 text units, both checks | 0.25 USD | 0.18 USD |

Prices are from Amazon Bedrock pricing: sensitive information 0.10 USD on both paths, the prompt
attack check 0.08 USD on `InvokeGuardrailChecks` and the content filter 0.15 USD on
`ApplyGuardrail`. Both paths missed the same three values: a United Kingdom phone number, a Polish
name written in lower case, and a Polish name in the genitive.

## Decision

1. **The tokenizer calls `InvokeGuardrailChecks`** with the sensitive information check for the
   types in `guardrailTypes` of `piitoken/identifiers.json` and the prompt attack check for
   `JAILBREAK`, `PROMPT_INJECTION` and `PROMPT_LEAKAGE` (`guardrail_checks` in
   `lambdas/interceptor.py`). Every finding of those types counts; the call has no confidence
   threshold for personal data, because a value left out reaches the model in plain form.
2. **An answer must prove the assessment** (`checked_findings`): both checks billed at least one
   text unit per started 1,000 characters, every prompt attack category has a score, the list of
   findings is not truncated, and every finding is of a requested type in the one content block
   sent. An answer without that proof stops the call as a failure of the detector: HTTP 503 for a
   question, `result_withheld` for a tool result.
3. **A score of 0.6 or more in any prompt attack category is an attack**, with the outcomes of
   ADR 0005: a question is refused with HTTP 400, a tool result is withheld. The API returns the
   scores 0, 0.2, 0.4, 0.6, 0.8 and 1.0 and decides nothing (Amazon Bedrock User Guide,
   "InvokeGuardrailChecks"); 0.6 is the project's choice, below the scores of the probe's attack and
   above those of its clean claim, and the detector evaluation calibrates it on a larger dataset.
4. **Places come from the offsets** (`places` in `piitoken/tokenizer.py`). Findings that share at
   least one character form one place, transitively; one token covers the whole place, so no part
   of any finding is left in plain form. Findings that only touch (one ends where the next
   begins) are separate places. The place takes the kind of its longest finding, then of the
   higher `confidenceScore`, then of the type listed first in `guardrailTypes`, so the same
   findings always give the same place. A place of a kind listed in `placePrefixes` extends
   backward over one of its prefixes written right before it, as a word (at the start of the
   text or after a space or `(,;:`), never into a token or the previous place: the detector
   leaves the Polish street type out of an address (`ul. Polna 5` is found as `Polna 5`), and the
   street type belongs to the address it names (docs/evaluation.md, section 10).
5. **A token is never rewritten.** A place inside a token is left to the token; a place that
   crosses a token's edge or contains a token stops the call as in point 2. A finding of a type
   not requested, or whose offsets delimit no part of the text, does the same.
6. **Free text of a tool result receives markers, not tokens.** Each place becomes `{KIND}`
   (`{PHONE}`): the agent has no task that passes such a value back to a tool. Identifiers found
   by the project's own patterns remain tokens, as before.
7. **The agent's guardrail keeps the sensitive information filter only.** It masks personal data
   in the agent's model calls (input and output, action `ANONYMIZE`). Its prompt attack filter is
   removed: in model calls it does not assess tool results (Amazon Bedrock User Guide, "Detect
   prompt attacks with Amazon Bedrock Guardrails"), and the tokenizer assesses every question and
   free-text field before the model sees it. The guardrail stays on the Classic tier: safeguard
   tiers apply to content filters, prompt attacks, denied topics and contextual grounding, not to
   sensitive information filters (Amazon Bedrock User Guide, "Safeguard tiers for guardrails
   policies"), so the Standard tier and its cross-Region inference would change nothing the
   guardrail still does.
8. **Permissions.** `bedrock:InvokeGuardrailChecks` has no resource type and is granted on `*`,
   in a statement holding that action only, for the tokenizer and the probe role
   (`CHECKS_HAS_NO_RESOURCE` in `infra/stacks/nag.py` acknowledges the cdk-nag finding). The
   tokenizer loses `bedrock:ApplyGuardrail` and the decryption of the guardrail's key; the
   permissions boundary of the account allows the new action (`infra/bootstrap/account.yaml`).

## Consequences

- **The placement has one rule set instead of seven.** No question is refused because a masked
  text fits it in more than one way; the remaining refusals are an answer without proof, an
  invalid offset and a place across a token. Each is covered by the question tests in
  `tests/test_interceptor_agent.py` and the detector tests in `tests/test_interceptor.py`.
- **The vault holds the text the place covers.** When a name and an address share words, the
  token's value is the whole place under the kind of the longer finding. Only `nationalId`
  accepts a token as a tool argument (`argumentKinds`), so such a value never reaches a tool
  call; it returns to the user only in the answer. Spellings are treated as in ADR 0001: two
  places are one token only when they are equal after the vault's normalization.
- **Detection can differ between calls.** The probe sent each sample three times; `make
  eval-detector` sends 50 texts a second time and lists every answer that changed
  (docs/evaluation.md, section 7).
- **The tokenizer no longer depends on the agent's guardrail.** A change of the guardrail's
  configuration or version reaches the agent's model calls only; the tokenizer's checks are set
  in its code and measured by `make eval-detector` (docs/evaluation.md).
- **Cost and latency.** Each question and each free-text field costs 0.18 USD per 1,000 text
  units instead of 0.25 USD, and the median call took 82 ms less in the probe. The agent's model
  calls are no longer billed for a prompt attack filter.
- **Region.** `InvokeGuardrailChecks` is available in a subset of the Regions of Amazon Bedrock,
  us-east-2 among them (Amazon Bedrock User Guide, "Use the InvokeGuardrailChecks API in your
  application", "Supported Regions"). The documentation
  does not state whether the checks process the text outside the Region of the call.
- **The functions carry their own SDK.** The boto3 of the Lambda `python3.13` runtime lacked
  `invoke_guardrail_checks` on 2026-12-11: every question ended with HTTP 503 and
  `AttributeError` in the tokenizer's log. The functions' package holds boto3 and botocore
  pinned in `lambdas/requirements.txt`, the version of the agent's package and of the tests, and
  its build fails when that SDK lacks the operation (runbook, section 6).
- **Not covered.** The answer of the agent is not assessed by a content filter
  (docs/threat-model.md, section 10). The known misses of names and addresses (Polish names in
  lower case or inflected, Polish addresses found in part) reach the model in plain form; they
  are accepted and listed with their counts in docs/evaluation.md, section 11.1.

## Alternatives considered

### Keep `ApplyGuardrail` and the masked text (ADR 0003)

It keeps one call for detection and the prompt attack filter, at 0.25 USD per 1,000 text units
and with the seven placement rules and their refusals. The probe measured the same recall and
precision on both paths, so the offsets come without a loss of detection.

### `ApplyGuardrail` on the Standard tier

The Standard tier extends the prompt attack filter to more languages and detects attacks in more
forms, but it does not change the sensitive information filter and still returns no offsets. It
adds cross-Region inference, which needs permissions on a guardrail profile in each destination
Region.

### Prefer the higher confidence score in an overlap

Microsoft Presidio keeps the higher score when two results cover the same span and the longer
result when one contains another (Microsoft Presidio analyzer); spaCy's
`filter_spans` keeps the first longest span. Both drop the shorter finding. Dropping a finding is
safe here only because the place covers it; the kind is then a label of the token. The longest
finding comes first because it describes most of the covered text; the score and the order of
`guardrailTypes` only break ties.

### Separate tokens for findings that partly overlap

Presidio keeps partly overlapping results separate. A token per finding would rewrite the shared
characters twice, and the vault would hold values that overlap in the text; one token per place
avoids both.
