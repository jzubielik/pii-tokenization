# ADR 0001: Random tokens in a vault, found by a MAC of the value

**Status:** accepted, 2026-12-10. Amended by [ADR 0004](0004-vault-retention-and-erasure.md): a token is reissued before its vault entry
expires; requirement 1 holds until the token is reissued, and conversations more than one reissue cycle
apart (the vault retention minus the reissue window, ADR 0004) refer
to the same value by different tokens. Amended by [ADR 0017](0017-every-value-hidden-from-the-model-is-a-token.md), 2026-12-15: a run of digits that fails a check
digit receives a token of the kind `INVALID_<KIND>`; its value is normalized as a phone number.

## Context

The interceptor replaces personal data with tokens before the agent and its model receive it, and
replaces tokens with values in tool arguments and in the answer to the user.

Requirements:

| ID | Requirement | Definition |
| --- | --- | --- |
| 1 | Stable tokens | One value of one kind has one token within an environment, across sessions and in Memory; the model can relate two mentions of one person. |
| 2 | Reversible tokens | A token is restored to its value in a tool argument and in the answer. |
| 3 | Erasure | The data of one person is erasable without effect on other persons. |
| 4 | No key material outside KMS | No key that can reveal a value is held in the memory of a function. |
| 5 | Recognisable tokens | A token is found in any text by its shape (`KIND_` and hexadecimal groups) without context; no part of it reads as an identifier (no run of 11 digits). |

Previous format: `KIND_` followed by the first 64 bits of an HMAC-SHA256 computed with a KMS HMAC
key. It meets requirements 1–5 and has two defects:

| Defect | Effect |
| --- | --- |
| Silent collisions | The vault entry is written unconditionally. Two values whose MACs share the first 64 bits receive one token; the second write replaces the first value, and a later restore returns the data of another person without an error. |
| Tokens bound to the key | A token is a function of the key. A replacement of the HMAC key changes every token and requires a migration of every stored token, including those in Memory. |

## Decision

1. **Token format.** `KIND_` followed by 96 random bits from the secure random source of the
   operating system (`secrets.token_hex`), written as three groups of eight hexadecimal digits:
   `NAME_4bf35eaa-013deb1e-9c0f6a21`.
2. **Two vault entries per value:**

   | Key | Attributes | Purpose |
   | --- | --- | --- |
   | The token | `kind`, `value` | Restores a token to its value |
   | `mac:` and the hexadecimal HMAC-SHA256 of `KIND:value` | `ref` (the token) | Finds the token already issued for a value |

3. **MAC in KMS.** KMS computes the HMAC with the HMAC key (`GenerateMac`); the key material never
   leaves KMS. The MAC is the lookup key of the index entry only and is no part of the token.
4. **Tokenization procedure:**
   1. Compute the MAC; read the index entry with a strongly consistent read. If it exists, return
      its token.
   2. Otherwise draw a random token and write the token entry and the index entry in one
      `TransactWriteItems` call, each with the condition `attribute_not_exists` on the key. Both
      entries are written, or neither.
   3. If the index entry exists by then (another call bound the value concurrently), read it and
      return its token. If only the token entry exists (the drawn token is already issued), draw
      a new token. After three attempts without a token, the tokenization fails and the question
      or result is not passed on.
5. **Normalization.** The MAC is computed over the kind and the normalized value; spellings of one
   value find one token. Normalization applies only changes that cannot make two different values
   equal (`normalize` in [`piitoken/vault.py`](../../piitoken/vault.py)):

   | Kind | Normalization |
   | --- | --- |
   | Every kind | Unicode composition (NFC); leading and trailing white space removed, repeated white space collapsed; lower case (`str.lower`) |
   | `PHONE` and `INVALID_*` | In addition, spaces, parentheses, periods, hyphens and slashes removed; a leading `+` kept |
   | `NATIONAL_ID` | Separators already removed by the identifier pattern |

   Not applied, because each can make two different values equal: removal of diacritics (`Zoë`,
   `Zoe`), full Unicode case folding (`Strauß`, `Strauss`), the dots and `+` tags of an e-mail
   address, an assumed country code of a phone number, expansion of address abbreviations (`St.`,
   `Street`). The vault keeps the spelling seen first (for `NATIONAL_ID`, the digits without separators); a
   token restores that spelling.
6. **Token pattern.** The pattern that finds tokens in text matches only the token shape. An index
   entry key never matches it; no text can cause the interceptor to read an index entry.

## Consequences

- **No silent collision.** The conditional write prevents two values from sharing a token: a drawn
  token that is already issued is detected and replaced, independently of the probability of a
  collision.
- **Tokens independent of the key.** Restoring a token reads the token entry only and requires no
  MAC. A replacement of the HMAC key requires a rebuild of the index entries from the token
  entries; tokens already issued, including those in Memory, remain valid. No command for the
  rebuild is provided ([threat model, section 10](../threat-model.md#10-limitations-of-the-deployment)).
- **No derivation from the value.** A value and the token format do not give its token; a token is
  obtained only from the output of the interceptor.
- **Erasure.** The data of one person is erased by deleting its token entry and its index entry.
  Its tokens remain as unresolvable strings wherever they were stored.
- **Writes.** A value already in the vault costs one read (the previous format wrote the entry on
  every tokenization). A new value costs one read and a transaction of two writes.
- **Spellings.** `Jane Doe` in a tool result and `JANE DOE` in a question are one token; the model
  can relate them, and the answer shows the spelling seen first. Spellings that differ beyond
  normalization receive separate tokens. Only `nationalId` accepts a
  token as a tool argument (`argumentKinds`); normalization changes no tool call.
- **Permissions.** No new IAM action: DynamoDB authorizes each action of a transaction with the
  permission of that action (`dynamodb:PutItem`), already held by the tokenizer
  (https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/transaction-apis-iam.html).
- **Table size.** One additional entry per value; the index entry contains no value.
- **Unchanged.** The vault table, and therefore its recovery points, contains every value in plain
  form, encrypted with the vault key.

## Alternatives considered

### Deterministic encryption without a vault (AES-SIV, RFC 5297)

The token is the ciphertext of the value; restoration is decryption. No table, therefore no plain
values in backups, and no collisions. Rejected:

- KMS offers no deterministic encryption (`Encrypt` is randomised; `GenerateMac` is not
  reversible). The data key would be decrypted into the memory of the function, contrary to
  requirement 4.
- Every token stored in logs, Memory or traces is decryptable at any later time by a holder of
  the key; with a vault, the key alone reveals nothing.
- The data of one person cannot be erased (requirement 3); only destruction of the key, which
  erases the data of every person, makes the tokens unreadable.
- The token grows with the value and reveals its length; long tokens are more likely to be
  altered when the model copies them.

### Format-preserving encryption (FF1, NIST SP 800-38G)

The token has the shape of the value, such as eleven digits for a national ID. Rejected:

- the defects of deterministic encryption listed above;
- contrary to requirement 5: a token is indistinguishable from a real identifier without context;
  the interceptor cannot find the tokens to restore, and the identifier patterns treat tokens as
  identifiers;
- no managed implementation in AWS; a third-party library is required.

### MAC-derived tokens with a longer MAC and a conditional write

The token remains derived from the MAC, longer and written with a condition, so a collision is
detected. Rejected: a detected collision cannot be resolved, because the token of a value is fixed
by the key and the second value can never be tokenized. Tokens remain bound to the key.
