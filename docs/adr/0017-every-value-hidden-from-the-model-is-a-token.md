# ADR 0017: Every value hidden from the model is a token

**Status:** accepted, 2026-12-15. Amends [ADR 0010](0010-guardrail-checks-with-offsets-as-the-tokenizers-detector.md): decision 6 is replaced. The free text of a
tool result and runs of 11 digits that fail the check digit receive tokens, not markers.

## Context

Forms in which the tokenizer hid a personal value from the model before this decision:

| Form | Example | Vault entry | Restored in the answer |
| --- | --- | --- | --- |
| Token | `PHONE_4bf35eaa-013deb1e-9c0f6a21` | Yes | Yes, for an adjuster |
| Marker | `{PHONE}`, `{INVALID_NATIONAL_ID}` | No | No; states the kind only |

Markers were used for:

1. the places found by the detector in the free text of a tool result, such as a claim
   description ([ADR 0010](0010-guardrail-checks-with-offsets-as-the-tokenizers-detector.md), decision 6);
2. runs of 11 digits that fail the check digit of the national ID, in a question or a tool result
   (`Identifiers.replace`);
3. a stretch of digit groups with overlapping readings, which cannot be distinguished.

[ADR 0010](0010-guardrail-checks-with-offsets-as-the-tokenizers-detector.md) based decision 6 on the tool arguments: the agent has no task that passes a value from
free text back to a tool. It did not consider the answer to the user. A marker removes the value
from the answer as well:

- a value the adjuster is entitled to, such as a contact phone number in a claim description,
  does not reach the adjuster;
- a false finding of the detector removes ordinary text: a word classified as a name reaches the
  adjuster as `{NAME}`.

Markers in the free text of a tool result were required while the detector was `ApplyGuardrail`,
which returns masked text without the positions of its findings. Since [ADR 0010](0010-guardrail-checks-with-offsets-as-the-tokenizers-detector.md) the detector
reports exact offsets, and the places in a question become tokens.

For runs that fail the check digit, the marker withheld a possible national ID with a typing error
from the model. A token has the same effect: the model receives no digit of it. Such a run is
equally often a phone number with a country code, an amount or a part of a hexadecimal identifier
([`docs/threat-model.md`](../threat-model.md)); the marker removed it from the answer.

## Decision

1. **The free text of a tool result is tokenized as a question is** (`Tokenizer._tokenized` in
   [`piitoken/tokenizer.py`](../../piitoken/tokenizer.py)), in this order: valid identifiers; every place found by the detector;
   every run that fails a check digit. Findings that share characters become one token of the
   kind of the longest finding, as in a question.
2. **A run that fails the validator of a pattern becomes a token of the kind `INVALID_<KIND>`**
   (`INVALID_NATIONAL_ID`).
   - Its value is the run as written; the answer restores its grouping.
   - A stretch with overlapping readings is one such run (`Identifiers.replace` in
     [`piitoken/identifiers.py`](../../piitoken/identifiers.py)).
   - The vault index ignores its separators, as for a phone number (`normalize` in
     [`piitoken/vault.py`](../../piitoken/vault.py)): one number in any grouping has one token.
3. **`INVALID_NATIONAL_ID` is a kind of token** (`Identifiers.kinds`): its digits are excluded
   from the identifier search, the restorer restores it in the answer, and `make erase` accepts it
   as a `KIND`.
4. **No tool argument accepts the new tokens.** `argumentKinds` in [`piitoken/identifiers.json`](../../piitoken/identifiers.json) is
   unchanged: the `nationalId` argument accepts `NATIONAL_ID` only; a token from free text or of a
   failed check digit refuses the call.
5. **The system prompt of the agent does not mention markers** ([`agent/app.py`](../../agent/app.py)).

## Consequences

- Every value hidden from the model by the interceptor is restored in the answer to a member of
  the adjusters' group. The tokenizer writes no marker.
- Cost of a tool result with free text, per distinct value found in it: one MAC in KMS, one read
  of the vault index and, for a value seen for the first time, one transactional write ([ADR 0008](0008-one-token-lookup-per-value-per-call.md)).
  The effect on latency is not measured.
- False findings of the detector and runs of digits that hold no personal data receive vault
  entries. They expire with the vault retention like any other entry.
- A value missed by the detector reaches the model in plain form. No variant in which the model
  reads the text changes this ([`docs/threat-model.md`](../threat-model.md)).
- A token is set apart from an adjacent letter or digit by a space, which remains after
  restoration ([`docs/threat-model.md`](../threat-model.md)). A marker required no space.
- The results of the agent evaluation in [`docs/evaluation.md`](../evaluation.md) were measured with markers. The
  model now reads tokens in the claim descriptions that hold the attack scenarios; the evaluation
  is repeated before its results describe this revision.

## Alternatives considered

### Markers for free text, tokens for failed check digits only

The phone number of a claim description would remain unavailable to the adjuster, which is the
reason for this decision.

### No free text for the model

The model would answer no question that depends on a claim description, and the evaluation of
prompt injection, whose scenarios are placed in descriptions, would measure nothing.
