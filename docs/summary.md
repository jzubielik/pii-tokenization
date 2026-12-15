# Summary for a risk owner

This page describes the project for a reader who decides about the risk of processing personal
data and does not operate the system. The operator's manual is the [runbook](runbook.md).

## What the system does

A claims adjuster asks an AI agent about a claim. Names, addresses, phone numbers, e-mail
addresses and national IDs are replaced by tokens before the question or the claim data reaches
the model. The model, its logs and the conversation memory hold tokens in place of the values
that were found. The adjuster receives the answer with the real values restored.

## What is guaranteed

Values in the data fields classified as personal, and national IDs with a valid check digit,
are always replaced. This does not depend on a model.

## What is not guaranteed

Names and addresses inside free text are found by a detector that can miss. In the measurement
it missed 3 of 91 names and 4 of 80 addresses ([evaluation, section 11.1](evaluation.md#111-detector);
[threat model, section 10](threat-model.md#10-limitations-of-the-deployment)). A missed value reaches the model and the conversation memory in
plain form.

The check that looks for instructions hidden in a question or in claim data detected 79 of 100
in the measurement. An instruction it misses reaches the model; what the model can then do is
bounded by rules that do not depend on a model ([threat model](threat-model.md)).

The answer the model writes is not assessed by a content filter before the adjuster receives
it.

Before personal data in free text is replaced, the text is sent in plain form to the detector,
a service of the cloud provider.

An adjuster can receive the personal data behind any token of the system, also one that comes
from a claim of another adjuster.

## What remains personal data

A token is a pseudonym. Logs and memory show that two conversations concern the same person,
without showing who the person is.

## What can be answered afterwards

Which user received a claim or a policy, which user received its values in plain form, and
when ([runbook, section 18.3](runbook.md#183-audit-record)). The record is kept for 30 days
([threat model, section 10](threat-model.md#10-limitations-of-the-deployment)). A person's values are
deleted on request ([runbook, section 18.2](runbook.md#182-erasing-a-persons-data)).

## Decisions expected from the organisation

1. Whether the measured miss rate is acceptable for the data in scope.
2. The retention of logs, memory and the vault
   ([runbook, section 18.1](runbook.md#181-retention)).
3. Who may erase a person's data, and who keeps the register of requests.
4. The items of the [runbook, section 19](runbook.md#19-production-deployment), before a
   production deployment.
5. Whether personal data in free text may be sent in plain form to the detector, a service of
   the cloud provider, before it is replaced by tokens.
6. Whether every adjuster may see the personal data of any claim, or only of the claims
   assigned to them. The system does not restrict this today.
