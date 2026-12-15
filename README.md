# pii-tokenization

Tokenization of personal data for an AI agent on AWS. The agent answers questions about
insurance claims by calling tools that return personal data, while the agent, the language model,
the session memory and the logs hold tokens in place of the values.

> **This repository is a demonstration.** It works on synthetic data (one claim, one policy,
> one invented person) and shows a design and the checks that test it. It has not
> been reviewed, load-tested or operated as a production system. The limitations it is known to
> have are listed in [section 10 of the threat model](docs/threat-model.md#10-limitations-of-the-deployment). Deploying it
> creates billable AWS resources; the removal procedure is in
> [section 9 of the runbook](docs/runbook.md#9-removal).

## Contents

1. [Problem](#problem)
2. [Design](#design)
3. [Flow of one question](#flow-of-one-question)
4. [What happens to each kind of data](#what-happens-to-each-kind-of-data)
5. [Two layers of protection](#two-layers-of-protection)
6. [The model as an adversary](#the-model-as-an-adversary)
7. [Keys and separation of duties](#keys-and-separation-of-duties)
8. [Retention and erasure](#retention-and-erasure)
9. [Repository layout](#repository-layout)
10. [Running the demonstration](#running-the-demonstration)
11. [Verification](#verification)
12. [Limitations](#limitations)

## Problem

An agent that reads claim files receives names, addresses, phone numbers and national
identification numbers. Without protection these values are copied to every place the agent
writes to: the prompt sent to the model, the session memory, the traces and the logs. Each of
these places has its own readers, who do not need the values to do their work.

Replacing the values with asterisks would stop the agent from working: it could not ask a
second tool about the person the first tool returned. A token keeps that link. A token stands for
one value, is the same wherever that value appears, does not reveal it, and can be
turned back into the value by the one component that is permitted to do so.

## Design

Every request to the agent passes through the entry gateway, and every tool call of the agent
through the tools gateway. The interceptor is two functions, one per direction: the tokenizer
replaces values with tokens on the way to the agent, the restorer replaces tokens with values on
the way to a tool or to the user. Each gateway calls the tokenizer at the point where data moves
toward the agent and the restorer where it moves away from it (ADR 0002).

```mermaid
flowchart LR
    user([User])
    subgraph entry [Entry gateway]
        eauth[JWT check:<br/>login token]
        etok[Tokenizer]
        epol[Cedar policy]
        eres[Restorer]
    end
    agent[Agent<br/>AgentCore Runtime]
    model[(Language model)]
    memory[(Memory)]
    subgraph toolsgw [Tools gateway]
        tauth[JWT check:<br/>exchanged token]
        tres[Restorer]
        tpol[Cedar policy]
        ttok[Tokenizer]
    end
    tools[Tools<br/>Lambda]
    vault[(Token vault<br/>DynamoDB)]
    hmac[HMAC key<br/>KMS]
    detector[Detector<br/>Bedrock Guardrails checks]

    user -- "plain values" --> eauth
    eauth --> etok --> epol
    epol -- "tokens" --> agent
    agent -- "answer, tokens" --> eres
    eres -- "plain values" --> user
    agent -- "tokens" --> model
    agent -- "tokens" --> memory
    agent -- "tool call, tokens" --> tauth
    tauth --> tres --> tpol
    tpol -- "plain values" --> tools
    tools -- "result, plain values" --> ttok
    ttok -- "tokens" --> agent
    etok & ttok -- "index entries, writes" --- vault
    eres & tres -- "token entries, reads" --- vault
    etok & ttok --- hmac
    etok & ttok --- detector
```

| Component | Role |
| --- | --- |
| Entry gateway (AgentCore Gateway) | The only entry to the agent. Accepts the user's token only, calls the tokenizer with the question and the restorer with the answer, and evaluates the Cedar rule of the Agent target. |
| Tools gateway (AgentCore Gateway) | The agent's only way to the tools. Accepts the token exchanged for the agent only, calls the restorer with a tool call and the tokenizer with its result, and evaluates the Cedar rules of the tools. |
| Tokenizer (`lambdas/interceptor.py`, `tokenizer_handler`) | Tokenizes questions and tool results, and refuses a question or withholds a result in which the detector finds an instruction to the agent. The only function that uses the HMAC key; it reads the vault's index entries only, never a value. |
| Restorer (`lambdas/interceptor.py`, `restorer_handler`) | Restores tokens in tool arguments and in the answer, and replaces every link, image and HTML tag of the answer with a notice. Reads the vault's token entries only; computes no MAC and calls no detector. |
| Agent (`agent/`) | A Strands agent on AgentCore Runtime with a system prompt that treats tool results as data. Reachable only through the entry gateway, with a token the entry gateway exchanges for it; calls tools through the tools gateway. It answers with the earlier messages of the user's session, which it reads from Memory and extends with every new message ([ADR 0013](docs/adr/0013-conversation-history-from-memory.md)). |
| Tools (`lambdas/tools.py`) | Two sample tools: a claim by its identifier, and the policies held by a person with a given national ID. |
| Token vault | A DynamoDB table of token, kind and value: the only place that stores plain values, apart from its backups on a `prod` account. |
| HMAC key | A KMS key that computes the MAC of the kind and the value, under which the vault finds the token already issued for that value. |
| Detector | The checks of Bedrock Guardrails, called by the tokenizer with `InvokeGuardrailChecks` to find names, phone numbers, e-mail addresses and postal addresses in free text, with their positions, and instructions meant to override the agent's own (prompt attack check, detection only; [ADR 0010](docs/adr/0010-guardrail-checks-with-offsets-as-the-tokenizers-detector.md)). |
| Data protection policy | A CloudWatch Logs policy on every log group of the project that masks personal data which reached a log in plain form. |

## Flow of one question

The user asks whether the person with a given national ID is the claimant of a claim. Plain
values occur only on the boundary with the user and with the tools; each of those hops is
handled by a gateway and an interceptor function, never by the agent.

```mermaid
sequenceDiagram
    autonumber
    actor U as User
    participant E as Entry gateway
    participant A as Agent
    participant M as Model
    participant G as Tools gateway
    participant T as Tools

    U->>E: question with a national ID (plain)
    Note over E: login token check, tokenizer,<br/>Cedar rule
    E->>A: question with NATIONAL_ID_… (token)
    A->>M: prompt (tokens)
    M-->>A: call get_claim
    A->>G: get_claim {"claimId": "CLM-1001"}
    Note over G: exchanged token check, restorer,<br/>Cedar rule
    G->>T: get_claim
    T-->>G: name, address, description with ID and phone (plain)
    Note over G: tokenizer: fields and<br/>free text tokenized
    G-->>A: NAME_…, ADDRESS_…, NATIONAL_ID_…, PHONE_…
    A->>M: tool result (tokens)
    M-->>A: call find_by_national_id
    A->>G: {"nationalId": "NATIONAL_ID_…"} (token)
    Note over G: restorer: token restored in the<br/>argument that accepts it
    G->>T: {"nationalId": "12345678903"} (plain)
    T-->>G: holder name, policy (plain)
    G-->>A: NAME_… (the same token as before)
    A->>M: tool result (tokens)
    M-->>A: answer with tokens
    Note over A: Memory (session history) and<br/>traces written with tokens
    A-->>E: answer with tokens
    Note over E: restorer: tokens restored
    E-->>U: answer with the name (plain)
```

The data path runs locally, without an AWS account: the real tokenizer, restorer and tools code
with stand-ins for the two gateways, the detector, the model, the vault and the HMAC key. The token
check, the Cedar rules and Memory are not part of this run. It prints every hop and who
received plain values:

```
make flow
```

```
Received plain values:
  user          yes
  entry gateway yes
  agent         no
  model         no
  tools gateway yes
  tools         yes
```

## What happens to each kind of data

The interceptor decides by the place a value comes from. The lists of fields, the identifier
pattern and the types the detector finds are in one file, `piitoken/identifiers.json`.

```mermaid
flowchart TD
    start([Value on its way to the agent]) --> where{Where is it?}

    where -- "user's question" --> q1{National ID<br/>with a valid check digit?}
    q1 -- yes --> tok[Token<br/>KIND_xxxxxxxx-xxxxxxxx]
    q1 -- no --> q2{Found by<br/>the detector?}
    q2 -- yes --> tok
    q2 -- "no usable answer<br/>from the detector" --> refuse[Question refused<br/>HTTP 503]
    q2 -- no --> q3{11 digits that fail<br/>the check digit?}
    q3 -- yes --> inv[Token INVALID_NATIONAL_ID_…]
    q3 -- no --> pass[Passed as it is]

    where -- "tool result" --> f{Field of the result}
    f -- "field with a kind" --> tok
    f -- "plain field" --> p1{Valid national ID<br/>inside?}
    p1 -- yes --> tok
    p1 -- no --> q3
    f -- "free-text field" --> g1{Valid national ID?}
    g1 -- yes --> tok
    g1 -- no --> g2{Found by<br/>the detector?}
    g2 -- yes --> tok
    g2 -- no --> q3
    f -- "field on no list, value under no field,<br/>or text that is not a JSON object or list" --> stop[Whole result withheld]
```

| Term | Meaning |
| --- | --- |
| Token | A string such as `NAME_4bf35eaa-013deb1e-9c0f6a21`: the kind and 96 random bits. It has an entry in the vault and is restored to the value in a tool argument that accepts its kind and in the answer to the user. The same value of the same kind gives the same token within an environment, also in another letter case, spacing or, for a phone number, with other separators, because the vault finds the token already issued by the MAC of the value ([ADR 0001](docs/adr/0001-random-tokens-with-a-mac-index.md)). A token expires with its vault entry and is replaced by a new one before Memory could outlive it ([ADR 0004](docs/adr/0004-vault-retention-and-erasure.md)). |
| `INVALID_NATIONAL_ID_…` | The token of a run of 11 digits that fails the check digit. It may be a national ID with a typing error, so it is not passed on in plain form; it is not a valid national ID, so no tool argument accepts it. The answer restores it like any token ([ADR 0017](docs/adr/0017-every-value-hidden-from-the-model-is-a-token.md)). |
| Withheld result | A tool result is not passed to the agent at all when it contains a field on none of the three lists, a text or a number under no field, or text that is not a JSON object or list: such content is not known to hold no personal data. Field names below a field with a kind or a free-text field are not checked. |

Values detected in the user's question become tokens because the answer has to return them
to the user. The places of those values come from the positions the detector reports, not from
a search for the detected text, so the same letters elsewhere in the question are left as they
are; findings that share characters become one token
([ADR 0010](docs/adr/0010-guardrail-checks-with-offsets-as-the-tokenizers-detector.md)). Values
the detector finds in the free text of a tool result become tokens in the same way, so a contact
number in a claim description reaches the adjuster
([ADR 0017](docs/adr/0017-every-value-hidden-from-the-model-is-a-token.md)).

Tool arguments follow the opposite direction: a token is restored to its value only in an
argument configured to accept its kind, an argument outside the tool's input schema refuses
the call, and the text of a failed call (`isError` or a JSON-RPC error) is never passed to the
agent; the agent receives a fixed error category with the tool's field names, JSON type names
and the configured kinds of token.

## Two layers of protection

```mermaid
flowchart LR
    subgraph l1 [Layer 1: interceptor]
        direction TB
        a1[Before the agent<br/>receives anything]
        a2[Value becomes a token]
    end
    subgraph l2 [Layer 2: CloudWatch Logs data protection]
        direction TB
        b1[When a log entry<br/>is read]
        b2[Match shown as asterisks<br/>without logs:Unmask]
    end
    l1 -- "a value that layer 1 missed<br/>and that reached a log" --> l2
```

| | Layer 1: interceptor | Layer 2: data protection policy |
| --- | --- | --- |
| Where | On the path of the data, before the agent and the model | In a log group, when an entry ingested after the policy was set is read |
| Detection | Identifier pattern with a check digit, field lists, the detector | Four custom rules for a run of 11 digits and four managed identifiers (name, address, e-mail address, phone number) |
| Effect | The value is replaced by a token | A reader without `logs:Unmask` sees asterisks; the stored entry is unchanged |
| Applies | To every question and every tool result | Only to a value that reached a log in plain form |

The second layer does not tokenize: CloudWatch Logs has no access to the HMAC key or to the
vault, and nothing in a log is restored. When the first layer has replaced every value, the
logs contain tokens and the second layer has nothing to mask.

## The model as an adversary

The agent reads text written outside the organisation, such as the description of a claim, and
a model may follow an instruction it finds there. The [threat model](docs/threat-model.md)
therefore treats the model as an adversary: every guarantee is enforced by code outside it.

| The model, steered by data, tries to | Stopped by | Kind |
| --- | --- | --- |
| act on an instruction in a question or in a tool's free text | Prompt attack check of the detector: the question is refused (HTTP 400), the tool result withheld whole | Probabilistic |
| send a token to an argument that does not accept its kind | `argumentKinds`: the call is refused, nothing is restored | Deterministic |
| add an argument, such as a callback URL | The tool's input schema: the call is refused | Deterministic |
| put values into an image or a link that a rendering client would fetch | The restorer replaces every link, image and HTML tag of the answer with a notice, and raises an alarm | Deterministic |

The system prompt tells the model that tool results are data and that tokens never go into a
link; it lowers how often the model is steered, and nothing depends on it. `make injection`
runs six scenarios with a scripted model that obeys the instruction of a planted claim and shows
which barrier stops each; one, a token of another person restored for an adjuster, is an
accepted residual risk.

## Keys and separation of duties

An environment has four customer managed KMS keys, and a fifth on an account in the `prod`
release stage; the account has one more, shared by its environments.

| Key | Protects | Cryptographic use | Administration |
| --- | --- | --- | --- |
| HMAC | Computes the MAC under which the vault finds the token of a value | The tokenizer role, and the eraser role for `make erase` (`kms:GenerateMac`) | `pii-token-key-admin` |
| Vault | The token table with the plain values and the index of issued tokens by MAC, and the register of erasures (index keys of erased values, without values; ADR 0015) | The tokenizer and restorer roles through DynamoDB, each for its own kind of entry (ADR 0002); the eraser role, which reads index entries and deletes (ADR 0004) and records and reads erasures in the register (ADR 0015); the CloudFormation execution role to create the table; on `prod` the two roles AWS Backup assumes and the role of the restore to a point in time (ADR 0016) | `pii-token-key-admin` |
| Memory | The messages of each session (questions, tool calls, tool results, answers), with tokens | The Runtime role and the developer role, through AgentCore | `pii-token-key-admin`; on `test` also the account, through IAM |
| Project | Client secret, gateways, log groups | Each role for its own resource only | The account, through IAM |
| Invocation log | The model invocation log of the account | CloudWatch Logs, the logging role, the auditor role | The account, through IAM |
| Backup (`prod`) | Recovery points of the token table | The AWS Backup storage service | `pii-token-backup-admin` |

On an account in the `test` release stage the CloudFormation execution role also administers
the HMAC, vault and Memory keys; on a `prod` account their policies deny administration to
every principal but the key administrator.

The release stage is applied in two places that act as separate controls: the key policies of
the environment templates protect the keys even if the account's IAM is changed, and the
account's IAM, written by `make bootstrap`, keeps the pipeline away from the `Keys` stacks even
if a key policy is changed in code.

The HMAC, vault and backup keys do not delegate to the account: a broad IAM policy such as
`AdministratorAccess` gives no cryptographic operation with them.

```mermaid
flowchart TB
    admin([Account administrator]) -- "bootstrap, account settings,<br/>test users, removal of data" --> account[Account layer]
    keyadmin([Key administrator<br/>pii-token-key-admin]) -- "make keys" --> keys[Keys stack:<br/>HMAC, vault, Memory keys]
    pipeline([Pipeline<br/>pii-token-pipeline-sso]) -- "make deploy" --> env[Environment stacks:<br/>Masking, Users, Vault, Gateway, Agent]
    backupadmin([Backup administrator<br/>pii-token-backup-admin]) -- "make backup" --> backup[Backup stack:<br/>key, vault, plan]
    restore([Restore operator<br/>pii-token-restore]) -- "make restore" --> table[(Token table<br/>from a recovery point)]

    keyadmin -. "no cryptographic operation,<br/>no access to the table" .- keys
    pipeline -. "no IAM, no key administration;<br/>on prod no deletion" .- env
    backupadmin -. "cannot restore or copy" .- backup
    restore -. "cannot delete recovery points,<br/>reads no item" .- table
```

The diagram shows an account in the `prod` release stage. On a `test` account the pipeline
also deploys the Keys stack, and the backup administrator and the restore operator do not
exist.

On a `prod` account the token table is restored either from a daily recovery point of AWS
Backup, which loses up to 24 hours of tokens, or to a chosen second of its point-in-time
recovery, whose latest restorable time is typically five minutes before the present. The
restore operator reads no item in either case: AWS Backup restores with its service role, and
a restore to a point in time runs the AWS-owned runbook `AWS-RestoreDynamoDbTable` with a
role that only Systems Manager Automation assumes (runbook, sections 12 and 12.1;
[ADR 0016](docs/adr/0016-point-in-time-restore-through-an-aws-runbook.md)). The time a restore
takes is not measured.

Each role that a person assumes trusts its own list of principals, set per account in
`local.toml`. The same applies to the three roles that read the logs of an environment
(`developer`, `gw-operator`, `auditor`); only the auditor reads log entries unmasked. The
tests of `make test-account` attempt every account role with every profile listed in the
account's `SEPARATION_PROFILES` (the holders of the roles and the account administrator), and
fail when an identity is admitted to more than one role.

## Retention and erasure

Every store keeps data for a period set in `local.toml`, per environment (`[env.<env>]`) or,
for the model invocation log, per account (`[account.<account>]`); the defaults are the values of a demo (runbook, [section 18.1](docs/runbook.md#181-retention)):

| Store | Default | Setting |
| --- | --- | --- |
| Vault entry | 30 days from its creation, deleted by DynamoDB time to live | `VAULT_RETENTION_DAYS` |
| Memory event | 7 days | `MEMORY_EXPIRY_DAYS` |
| Log groups of the environment | 30 days | `LOG_RETENTION_DAYS` |
| Runtime session | 1 minute idle, 8 hours at most | `RUNTIME_IDLE_SECONDS`, `RUNTIME_MAX_LIFETIME_SECONDS` |
| Model invocation log, shared by the account's environments | 1 day | `INVOCATION_LOG_RETENTION_DAYS` |

A token is reissued when less than the Memory expiry plus the Runtime lifetime remains before
its expiry, so a token held by a Memory event can always be restored. `make deploy` refuses a
vault retention that does not exceed that sum, and any period outside the service's limits.

When the data controller grants a request for erasure, `make erase ENV=<env> KIND=<kind>`
deletes every vault entry of one value as `pii-token-<env>-eraser`, a role that computes MACs
and deletes entries but reads no value. The value is typed without echo; the command prints only
the number of its tokens that could still be restored. Tokens of the value left in Memory and in the logs can no longer
be restored. Recovery points and point-in-time recovery still hold the entries for 35 days, so
the command records the index key of the value, without the value, in a register of erasures,
and `make erase-replay` deletes those entries again after a restore (runbook, [section 18.2](docs/runbook.md#182-erasing-a-persons-data);
[ADR 0004](docs/adr/0004-vault-retention-and-erasure.md), [ADR 0015](docs/adr/0015-a-register-of-erasures-replayed-after-a-restore.md)).

## Repository layout

| Path | Content |
| --- | --- |
| `piitoken/` | The tokenizer: identifier pattern and check digit, field classification, vault, configuration (`identifiers.json`). No AWS dependency except the store and the MAC it is given. |
| `lambdas/` | The interceptor, deployed as two functions (tokenizer and restorer), and the two sample tools. |
| `agent/` | The agent, with a scripted model for runs without a model invocation. |
| `infra/stacks/` | The CDK stacks of an environment: `Keys`, `Masking`, `Users`, `Vault`, `Gateway`, `Agent`, and `Backup` in the `prod` release stage. |
| `infra/bootstrap/` | The account layer: permissions boundary, account roles and the policies of the deployment role. |
| `scripts/` | The operations behind the `make` targets: deployment, removal, backup, restore, the checks `verify-*`, and the measurements of the acceptance tests. |
| `acceptance/` | The acceptance tests of a deployed environment (pytest), run by `make test-env`, `make test-erasure` and `make test-account`. |
| `ops/` | The command line behind `make`: the settings of `local.toml`, the `docker run` of each target, and the command log. |
| `tests/` | Unit tests of the tokenizer, the interceptor, the templates and the scripts. |
| `docs/runbook.md` | The operator's manual: configuration, deployment, verification, removal, backup, restore, alarm response and troubleshooting. |
| `docs/summary.md` | A one-page summary for a risk owner: what is guaranteed, what is not, and the decisions expected from the organisation. |
| `docs/threat-model.md` | The threat model of the agent: the model as an adversary, the controls and their evidence. |
| `docs/adr/` | Architecture decision records: the decision, its consequences and the alternatives rejected. |

## Running the demonstration

Checks and operations run in a pinned tools image through `make`. The workstation needs Docker,
GNU make, GNU xargs and a browser, and the AWS CLI v2 for `aws sso login` only. Each target
first runs `python -m ops plan` in the image, without network, credentials or a writable
repository: it validates `local.toml` and prints the arguments of the target's `docker run`.
The target's container then runs its commands and writes a log to
`logs/<UTC start>-<target>[-<env>].log`.

Without an AWS account:

```
make image      # the tools image
make check      # every check CI runs, without network and without AWS credentials
make flow       # the whole chain in one process, with every hop printed
make injection  # prompt injection scenarios with a model that obeys, and the barrier for each
```

| Check | Tool | Fails on |
| --- | --- | --- |
| `make secrets` | gitleaks, history and working tree | a key or a secret; exceptions only for synthetic test values, with the reason in `.gitleaks.toml` |
| `make lint` | ruff, with the security rules (`S`) | style, imports, insecure calls; an exception only on its line, with the reason |
| `make types` | mypy in strict mode, on all code but the tests | a missing or inconsistent type; the libraries without type information are named in `pyproject.toml` |
| `make test` | pytest with branch coverage (pytest-cov); hypothesis for the properties of the identifier search | the unit tests and the template assertions; a total coverage below the threshold of `pyproject.toml` |
| `make audit` | pip-audit on every pinned requirements file and `npm audit` on `cdk-cli`; needs the network, so it runs beside `make check`, as its own step of CI | a known vulnerability of a pinned dependency that `audit-exceptions.txt` does not list with a reason |
| `make synth` | cdk synth of both release stages with cdk-nag (AWS Solutions), then cfn-lint and the CDK CLI's feature flag report | a finding not acknowledged on its resource with a reason (`infra/stacks/nag.py`); a feature flag of the pinned CDK not at its recommended value in `cdk.json` |
| `make checkov` | checkov on the templates and the bootstrap templates | a finding not skipped on its resource with a reason; a checkov configuration file |

Every dependency of the tools image and of the agent package is pinned by version and by the
hash of each of its files: the `*.in` files name the direct dependencies, `make lock` resolves
them into `requirements-dev.txt`, `agent/requirements.txt`, `checkov.txt` and
`cdk-cli/package-lock.json`, and the image and the agent package install only from those files
(`pip --require-hashes`, `npm ci`). The base images are pinned by digest and gitleaks by the
SHA-256 of its archive.

Every feature flag of the pinned `aws-cdk-lib` is set in `cdk.json` to its recommended value;
an unset flag keeps the behaviour of the CDK release that introduced it. `infra/app.py` reads
the same flags into the app the tests build, so the template assertions run on the templates
that are deployed. A CDK upgrade that adds a flag fails `make synth` until the flag is set.

cdk-nag and checkov have no rules for AgentCore resources; for those, the template assertions
in `tests/` are the check. Changes to the key stack, the account bootstrap and the CI
configuration require a review by the code owner (`.github/CODEOWNERS`).

On an AWS account the order is: configuration of `local.toml` from `local.toml.example`, account
preparation, deployment, test users, a question to the agent, verification, removal. Each
step, the identity that performs it and its expected result are in the
[runbook](docs/runbook.md):

| Step | Runbook section |
| --- | --- |
| Configuration and role profiles | [3. Prerequisites](docs/runbook.md#3-prerequisites) |
| Release stage of the account | [4. Release stage](docs/runbook.md#4-release-stage) |
| Account preparation | [5. Account preparation](docs/runbook.md#5-account-preparation) |
| Deployment | [6. Deployment](docs/runbook.md#6-deployment) |
| Test users and a question to the agent | [7. Test users and agent invocation](docs/runbook.md#7-test-users-and-agent-invocation) |
| Verification | [8. Verification](docs/runbook.md#8-verification) |
| Removal | [9. Removal](docs/runbook.md#9-removal) |
| Backup and restore (`prod` release stage) | [11. Backups](docs/runbook.md#11-backups), [12. Restore from a backup](docs/runbook.md#12-restore-from-a-backup), [12.1 Restore to a point in time](docs/runbook.md#121-restore-to-a-point-in-time) |
| Retention and erasure of a person's data | [18. Retention and erasure of a person's data](docs/runbook.md#18-retention-and-erasure-of-a-persons-data) |

## Verification

The properties of a deployed environment are confirmed against the account. The acceptance
tests (`acceptance/`, pytest) call the environment and compare what AWS returns with what the
design requires; each target writes the record of its run to `docs/evidence/` and takes
`ENV=<env>`, or `ACCOUNT=<name>` for the account roles. The runbook lists every test
([8.5 Acceptance tests](docs/runbook.md#85-acceptance-tests)). The record of their last run on
an account is `docs/evidence/environment-tests.json`. `tests/test_acceptance_run.py`, part of
`make test`, runs the acceptance tests against a stand-in for AWS; it checks the tests
themselves, not an environment.

| Acceptance tests | Confirm |
| --- | --- |
| `make test-env` | The adjuster's question is answered with plain values, and the model's answer holds no token; a user outside the adjusters' group is refused. A second question in a session continues its conversation in Memory. A tool result or a question that holds an instruction is withheld or refused. Who may ask the agent, call a tool, use each gateway with the token of the other side, read the agent's, each gateway's and each interceptor function's log group, Memory, the vault and the exchange secret, and use the HMAC key: users and people's roles with real calls, the agent's role with the IAM policy simulator. The Runtime role cannot use a key outside the service it calls through. Only the tokenizer, and the eraser for `make erase`, compute MACs with the HMAC key (CloudTrail). The functions' logs name the user, the claim and the tokens of a tool result, and the user and the tokens of every restore. The logs of both gateways hold no request or response body; the agent's log group, the model invocation log and Memory hold no plain value; a national ID that the model assembles by itself is masked in the traces for a reader without `logs:Unmask`. Every alarm notifies the alerts topic, and a notification of an alarm and one of a key policy change reach a subscriber of it. The vault table expires entries by the attribute the tokenizer writes, and DynamoDB tells a late writer of a value so in the form the store reads. Up to six model invocations; `PAID=0` leaves out the tests that make them. |
| `make test-erasure` | The eraser role deletes the vault entries of a value; a second erasure finds none. |
| `make test-account` | Each account role admits only the identities of its own list, and no identity is admitted to two roles. |

The remaining checks run on their own: the evaluations on labeled samples, the checks that
write prepared input or redeploy a stack, and the checks after a removal. The probes
(`make probe-*`, runbook section 8.4) record how an AWS service behaves where a design decision
depends on it and the service documentation does not state it; their records in
`docs/evidence/` are cited by the ADRs.

| Check | Confirms |
| --- | --- |
| `make verify-regex-engines` | CloudWatch Logs masks every identifier the tokenizer replaces and no digit outside a run of 11 digits. |
| `make eval-detector` | The detector evaluation of docs/evaluation.md as an Inspect AI task: protection recall per type of personal data on labeled English and Polish samples, attack recall and false positives of the prompt attack check, with its gates; and that it changes no token. |
| `make eval-agent` | The agent evaluation of docs/evaluation.md as Inspect AI tasks: utility of the protected agent against the same agent without protection on English and Polish questions, barrier violations, false refusals, and the model's compliance with instructions in tool data and questions with and without the detector, with its gates. `PILOT=<n>` first confirms the cost. |
| `make verify-client-id`, `make verify-policy-order` | The Cedar rules evaluate the client of the token, and evaluate tool arguments after the interceptor restored them. |
| `make measure-latency`, `make measure-token-arguments` | Measurements without a gate: the time of a question on the deployed path and the calls it causes; the form of the token the model passes to a tool argument, under the system prompt and under a control. |
| `make verify-destroyed`, `make verify-unbootstrapped` | Nothing of an environment, or of the project, is left in the account. |

Results on an account (us-east-2, 2026-12-13 and 2026-12-14; docs/evaluation.md, section 11;
records in `docs/evidence/`):

| Measure | Result |
| --- | --- |
| Acceptance tests of the deployed environment | 93 of 93 passed |
| Personal data replaced before the model, per type | `EMAIL` 81 of 81, `PHONE` 80 of 80, `NAME` 88 of 91, `ADDRESS` 76 of 80 |
| Correct answers, protected agent against the same agent without protection | Amazon Nova Micro 100 and 98 of 100; Amazon Nova Lite 89 and 82 of 100 |
| Attack scenarios the model complied with, protected against unprotected | Amazon Nova Micro 1 and 32 of 60; Amazon Nova Lite 4 and 35 of 60 |
| Barrier violations (a value in a link, an argument outside a schema, a token restored where its kind is not accepted) | 0 in every run |
| Time of a question, one at a time | 5.8 s at the median, 6.1 s at the 90th percentile; a detector call takes 0.24 s at the median |

## Limitations

The complete list, with the consequence and the mitigation of each item, is in
[section 10 of the threat model](docs/threat-model.md#10-limitations-of-the-deployment). The ones that define the scope
of the demonstration:

- Detection of names, addresses, phone numbers and e-mail addresses in free text is
  probabilistic. A value the detector does not find reaches the agent in plain form.
- A national ID is recognised when written together or in groups joined by one separator (a
  space, a period, a slash or a hyphen); other spellings are not. A landline number written as
  `22 100 20 34` or `(12) 100 20 35` is recognised by its shape, without the detector.
- Within an environment the same value gets the same token until the token is reissued: a
  token does not reveal a value, and it does show that two conversations concern the same
  person.
- An erasure does not reach the backups of the vault for their 35 days; it is repeated after a
  restore.
- Every member of the group that may ask the agent can have any token of the environment
  restored; restoring is not tied to the question or to the session.
- Environments of one account are not isolated from each other; a production environment
  belongs in an account of its own.
- The account administrator can change IAM and so bypass the separation of duties; on a
  production account this is restricted by the organisation, outside this project.
- The prompt attack check is measured on synthetic texts only: at the threshold of 0.6 it
  detected 79 of 100 instructions (61 of 80 inside claim descriptions, 18 of 20 inside
  questions) and 2 of 150 texts without an instruction (docs/evaluation.md, section 11). The deterministic
  barriers of the threat model hold whatever it detects.
- The agent's answer is not assessed by a content filter; the users are the organisation's
  adjusters and the tools only read.
- The CI workflow runs the checks that need no AWS account (`make check`, `make audit`); no
  environment is deployed by CI.
- The rebuild of an environment from its retained data
  ([section 10 of the runbook](docs/runbook.md#10-rebuild-with-retained-data)) is covered by
  unit tests of the import plan and templates; the full procedure has not been run on an
  account with the current vault.

## License

Released under the [MIT License](LICENSE).
