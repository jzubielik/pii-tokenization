# ADR 0001: Random tokens in a vault, found by a MAC of the value

**Status:** accepted, 2026-12-10; amended by ADR 0004: a token is reissued before its vault
entry expires, so requirement 1 holds until the reissue, and conversations more than one cycle
apart refer to the same value by different tokens.

## Context

The interceptor replaces personal data with tokens before the agent and its model see it, and
replaces tokens with values in tool arguments and in the answer to the user. The design has to
satisfy the following requirements:

1. **Stable tokens.** The same value of the same kind gives the same token within an environment,
   across sessions and in Memory, so the model can relate two mentions of one person.
2. **Reversible tokens.** A token can be turned back into its value for a tool argument and for
   the answer.
3. **Erasure.** The data of one person can be erased without affecting anyone else.
4. **No key material outside KMS.** No key that can reveal a value is held in the memory of a
   function.
5. **Recognisable tokens.** A token can be found in any text by its shape (`KIND_` and hexadecimal
   groups) without context, and no part of it can be read as an identifier (no run of 11 digits).

The previous format derived the token from the value: `KIND_` followed by the first 64 bits of an
HMAC-SHA256 computed by a KMS HMAC key. That format met requirements 1–5 but had two defects:

- **Silent collisions.** The vault entry was written unconditionally. Two values whose MACs share
  their first 64 bits would receive the same token, and the second write would replace the first
  value: a later restore would return another person's data without any error.
- **Tokens bound to the key.** A token was a function of the key. Replacing the HMAC key changed
  every token, which made a replacement a migration of every stored token, including those in
  Memory.

## Decision

A token is `KIND_` followed by 96 random bits from the operating system's secure random source
(`secrets.token_hex`), written as three groups of eight hexadecimal digits:
`NAME_4bf35eaa-013deb1e-9c0f6a21`.

The vault table holds two entries for each value:

| Key | Attributes | Purpose |
|---|---|---|
| the token | `kind`, `value` | restores a token to its value |
| `mac:` and the hexadecimal HMAC-SHA256 of `KIND:value` | `ref` (the token) | finds the token already issued for a value |

The HMAC is still computed by KMS with the HMAC key (`GenerateMac`); the key material never leaves
KMS. The MAC is used only as the lookup key of the index entry and is no part of the token.

To tokenize a value, the interceptor:

1. Computes the MAC and reads the index entry with a strongly consistent read. If it exists, its
   token is returned.
2. Otherwise draws a random token and writes the token entry and the index entry in one
   `TransactWriteItems` call, each with the condition `attribute_not_exists` on the key. Either
   both entries are written or neither is.
3. If the index entry exists by then (another call bound the value in the meantime), reads it
   and returns that token. If only the token entry exists (the drawn token is already issued),
   draws a new token. After three attempts without a token, the tokenization fails and the
   question or result is not passed on.

The MAC is computed over the kind and the normalized value, so that spellings of one value find
one token. Normalization applies only changes that cannot make two different values equal:

| Kind | Normalization |
|---|---|
| every kind | Unicode composition (NFC); leading, trailing and repeated white space; letter case (`str.lower`) |
| `PHONE` | in addition, spaces, parentheses, periods, hyphens and slashes are removed; a leading `+` is kept |
| `NATIONAL_ID` | separators are already removed by the identifier pattern |

Removal of diacritics (`Zoë`, `Zoe`), the full Unicode case folding (`Strauß`, `Strauss`), the
dots and `+` tags of an e-mail address, an assumed country code of a phone number and the
expansion of address abbreviations (`St.`, `Street`) are not applied: each can make two different
values equal. The vault keeps the spelling seen first, which is the one a token restores.

The pattern that finds tokens in text matches only the token shape; an index entry key never
matches it, so a text cannot cause the interceptor to read an index entry.

## Consequences

- **No silent collision.** The conditional write makes it impossible for two values to share a
  token: a drawn token that is already issued is detected and replaced, without depending on the
  probability of a collision.
- **Tokens independent of the key.** Restoring a token reads the token entry only and needs no MAC.
  A replacement of the HMAC key requires rebuilding the index entries from the token entries;
  tokens already issued, including those in Memory, remain valid. The repository provides no
  command for this rebuild (docs/threat-model.md, section 10).
- **A token cannot be derived from its value.** Knowing a value and the token format does not give
  its token; a token can be learnt only from the interceptor's output.
- **Erasure.** The data of one person is erased by deleting its token entry and its index entry.
  Its tokens then remain as unresolvable strings wherever they were stored.
- **Writes.** A value already in the vault costs one read; the previous format wrote the entry on
  every tokenization. A new value costs one read and a transaction of two writes.
- **Spellings.** `Jane Doe` in a tool result and `JANE DOE` in a question are one token, so the
  model can relate them. The answer to the user then shows the spelling seen first. Two values
  are never joined by normalization; spellings that differ beyond it receive separate tokens.
  Only `nationalId` accepts a token as a tool argument (`argumentKinds`), so normalization
  changes no tool call.
- **Permissions.** No new IAM action: DynamoDB authorizes each action of a transaction with the
  permission of that action (`dynamodb:PutItem`), which the interceptor already holds
  (https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/transaction-apis-iam.html).
- **Table size.** The table holds one more entry per value. The index entry contains no value.
- **Unchanged.** The vault table, and therefore its recovery points, still contains every value in
  plain form, encrypted by the vault key.

## Alternatives considered

### Deterministic encryption without a vault (AES-SIV, RFC 5297)

The token would be the ciphertext of the value, and restoring would be decryption. It removes the
table, and with it the plain values from backups, and it cannot produce collisions. It was
rejected because:

- KMS offers no deterministic encryption (`Encrypt` is randomised, `GenerateMac` is not
  reversible). The data key would have to be decrypted into the memory of the function, which
  breaks requirement 4.
- Every token stored in logs, Memory or traces could be decrypted at any later time by anyone who
  holds the key; with a vault, the key alone reveals nothing.
- The data of one person cannot be erased (requirement 3); only destroying the key, which erases
  everyone's data, makes the tokens unreadable.
- The token grows with the value and reveals its length. Long tokens are more likely to be
  altered when the model copies them.

### Format-preserving encryption (FF1, NIST SP 800-38G)

The token would have the shape of the value, for example eleven digits for a national ID. It has
the defects of deterministic encryption listed above, and it breaks requirement 5: a token cannot
be told apart from a real identifier without context, so the interceptor could not find the
tokens to restore and the identifier patterns would treat tokens as identifiers. AWS offers no
managed implementation; a third-party library would be required.

### MAC-derived tokens with a longer MAC and a conditional write

Keeping the token derived from the MAC, but longer and written with a condition, would detect a
collision. It was rejected because a detected collision could not be resolved: the token of a
value is fixed by the key, so the second value could never be tokenized. Tokens would also remain
bound to the key.
