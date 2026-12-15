# ADR 0017: Every value hidden from the model is a token

**Status:** accepted, 2026-12-15. Amends ADR 0010: decision 6 is replaced. Free text of a tool
result and runs of 11 digits that fail the check digit receive tokens, not markers.

## Context

The tokenizer hides a personal value from the model in one of two forms:

- a token (`PHONE_4bf35eaa-013deb1e-9c0f6a21`), which has an entry in the vault and which the
  restorer replaces with the value in the answer to an adjuster;
- a marker (`{PHONE}`, `{INVALID_NATIONAL_ID}`), which states only the kind, has no entry in the
  vault and cannot be restored.

Markers were used in three places:

1. the places the detector found in the free text of a tool result, such as a claim description
   (ADR 0010, decision 6);
2. runs of 11 digits that fail the check digit of the national ID, in a question or a tool
   result (`Identifiers.replace`);
3. a stretch of digit groups with overlapping readings, which cannot be told apart.

ADR 0010 justified decision 6 by the tool arguments: the agent has no task that passes a value
from free text back to a tool. The answer to the user was not considered. A marker removes the
value from that answer as well:

- a value the adjuster is entitled to, such as a contact phone number in a claim description,
  never reaches the adjuster;
- a false finding of the detector removes ordinary text: a word taken for a name reaches the
  adjuster as `{NAME}`.

Markers in the free text of a tool result were required while the detector was `ApplyGuardrail`,
which returns masked text without the positions of its findings. Since ADR 0010 the detector
reports exact offsets, and the places in a question already become tokens.

For runs that fail the check digit, the marker kept a possible national ID with a typing error
from the model. A token does the same: the model sees no digit of it. The same run is as often a
phone number with a country code, an amount or a part of a hexadecimal identifier
(docs/threat-model.md), and the marker removed it from the answer.

## Decision

1. **The free text of a tool result is tokenized as a question is** (`Tokenizer._tokenized` in
   `piitoken/tokenizer.py`): valid identifiers, then every place the detector found, then every
   run that fails a check digit, become tokens. Findings that share characters become one token
   of the kind of the longest finding, as in a question.
2. **A run that fails a pattern's validator becomes a token of the kind `INVALID_<KIND>`**
   (`INVALID_NATIONAL_ID`), whose value is the run as written, so the answer restores its
   grouping; a stretch with overlapping readings is one such run (`Identifiers.replace` in
   `piitoken/identifiers.py`). The vault index ignores its separators, as for a phone number
   (`normalize` in `piitoken/vault.py`): one number in any grouping has one token.
3. **`INVALID_NATIONAL_ID` is a kind of token** (`Identifiers.kinds`): its digits are kept out of
   the identifier search, the restorer restores it in the answer, and `make erase` accepts it as
   a `KIND`.
4. **No tool argument accepts the new tokens.** `argumentKinds` in `piitoken/identifiers.json`
   is unchanged: the `nationalId` argument accepts `NATIONAL_ID` only, so a token from free text
   or of a failed check digit refuses the call.
5. **The agent's system prompt no longer mentions markers** (`agent/app.py`).

## Consequences

- Every value that the interceptor hides from the model is restored in the answer to a member of
  the adjusters' group. The tokenizer writes no marker.
- A tool result with free text costs, for each distinct value found in it, one MAC in KMS, one
  read of the vault index and, for a value seen for the first time, one transactional write
  (ADR 0008). The effect on latency is not measured.
- False findings of the detector and runs of digits that hold no personal data receive vault
  entries. They expire with the vault retention like any other entry.
- A value that the detector misses still reaches the model in plain form. No variant in which
  the model reads the text changes that (docs/threat-model.md).
- A token is set apart from an adjacent letter or digit by a space, which remains when the token
  is restored (docs/threat-model.md). A marker needed no space.
- The results of the agent evaluation in `docs/evaluation.md` were measured with markers. The
  model now reads tokens in the claim descriptions that hold the attack scenarios, so the
  evaluation is repeated before its results describe this revision.

## Alternatives considered

### Markers for free text, tokens for failed check digits only

The phone number of a claim description would still be lost for the adjuster, which is the
reason for this decision.

### The model does not receive free text at all

The model would answer no question that depends on a claim description, and the evaluation of
prompt injection, whose scenarios are placed in descriptions, would measure nothing.
