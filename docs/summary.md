# Summary for the risk owner

Audience: the person accountable for the risk of processing personal data, who does not operate
the system. Operator's manual: [runbook](runbook.md).

## Function

The system answers questions of claims adjusters about insurance claims through an AI agent.

| Stage | Data |
| --- | --- |
| Question of the adjuster, claim data returned by the tools | Names, addresses, phone numbers, e-mail addresses and national IDs that are found are replaced by tokens before they reach the model. |
| Model, model invocation log, Memory (session history) | Tokens in place of the values found. |
| Answer to the adjuster | Values restored from the tokens. |

## Guarantees

The following replacements are deterministic (no detector, no language model):

- values of data fields classified as personal;
- national IDs with a valid check digit, written without separators or in groups joined by one
  separator; another spelling is not recognised ([threat model, section 10.4](threat-model.md#104-vault-and-tokens)).

## Exclusions

| Item | Consequence | Reference |
| --- | --- | --- |
| Names, addresses, phone numbers and e-mail addresses in free text are found by a probabilistic detector. Measured misses: 3 of 91 names, 4 of 80 addresses, none of 80 phone numbers and 81 e-mail addresses. | A missed value reaches the model and Memory in plain form. | [Evaluation, section 4](evaluation.md#4-findings); [threat model, section 10](threat-model.md#10-limitations-of-the-deployment) |
| The prompt attack check (detection of instructions in a question or in claim data) detected 79 of 100 instructions in synthetic texts and flagged 1 of 150 texts without an instruction. | A missed instruction reaches the model. The actions available to the model are bounded by deterministic controls. | [Threat model, section 5](threat-model.md#5-threats-and-controls) |
| The answer of the model is not assessed by a content filter. | Text written by the model reaches the adjuster unfiltered. | [Threat model, section 10](threat-model.md#10-limitations-of-the-deployment) |
| Free text is sent in plain form to the detector, a service of the cloud provider, before replacement. | The cloud provider processes the plain values. | [Threat model, section 10](threat-model.md#10-limitations-of-the-deployment) |
| Restoration is not limited to the adjuster's own claims. | An adjuster can receive the personal data behind any token of the environment, including tokens from claims of other adjusters. | [Threat model, section 10](threat-model.md#10-limitations-of-the-deployment) |

## Residual personal data

A token is a pseudonym. Equal tokens show that two conversations concern the same person.

## Audit and erasure

| Capability | Retention or procedure | Reference |
| --- | --- | --- |
| Record of which user received a claim or a policy, which user received its values in plain form, and when | 30 days by default (`LOG_RETENTION_DAYS`) | [Runbook, Find who received a record](runbook.md#find-who-received-a-record); [threat model, section 10](threat-model.md#10-limitations-of-the-deployment) |
| Erasure of a person's values on request | `make erase` on request of the data controller; backups and point-in-time recovery keep erased entries for 35 days, and the erasure is replayed after a restore | [Runbook, Erase a person's data](runbook.md#erase-a-persons-data) |

## Decisions required from the organisation

1. Acceptance of the measured miss rate for the data in scope.
2. Retention of logs, memory and the vault
   ([runbook, Retention](runbook.md#retention)).
3. Authority to erase a person's data, and ownership of the controller's register of erasure requests (kept outside the system, without the values).
4. The items of [operations, Production deployment](operations.md#production-deployment), before a production
   deployment.
5. Permission to send personal data in free text in plain form to the detector, a service of the
   cloud provider, before replacement by tokens.
6. Scope of access: personal data of every claim for every adjuster, or of the assigned claims
   only. The system does not restrict this scope.
