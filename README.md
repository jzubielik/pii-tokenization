# pii-tokenization

Tokenization of personal data for an AI agent on Amazon Bedrock AgentCore. The agent answers
questions about insurance claims through tools that return personal data. The agent, the language
model, Memory (the session history), the traces and the logs receive tokens in place of personal values.

> **Status: demonstration.** Data: synthetic (92 claims and 32 policies of fictitious persons,
> [`lambdas/tools_data.json`](lambdas/tools_data.json)). The system has not been reviewed, load-tested or operated in production. Known limitations:
> [threat model, section 10](docs/threat-model.md#10-limitations-of-the-deployment). A deployment
> creates billable AWS resources; removal procedure:
> [runbook, Remove](docs/runbook.md#remove).

## Contents

1. [Requirements](#requirements)
2. [Architecture](#architecture)
3. [Request flow](#request-flow)
4. [Classification rules](#classification-rules)
5. [Protection layers](#protection-layers)
6. [Untrusted model](#untrusted-model)
7. [Keys and separation of duties](#keys-and-separation-of-duties)
8. [Retention and erasure](#retention-and-erasure)
9. [Repository structure](#repository-structure)
10. [Operation](#operation)
11. [Verification](#verification)
12. [Risks and limitations](#risks-and-limitations)

## Requirements

Personal data in scope: names, postal addresses, phone numbers, e-mail addresses and national
identification numbers (11 digits with a check digit).

| ID | Requirement |
| --- | --- |
| R1 | No personal value reaches the model prompt, Memory, the traces or the logs. |
| R2 | The agent passes a value returned by one tool as an argument to another tool. |
| R3 | The answer to an authorised user contains the personal values it refers to. |

Masking satisfies R1 only. Tokenization satisfies R1–R3. A token has the following properties:

| Property | Definition |
| --- | --- |
| Format | `<KIND>_xxxxxxxx-xxxxxxxx-xxxxxxxx`: the kind and 96 random bits; not derived from the value. |
| Consistency | One value of one kind has one token within an environment. Letter case and white space are ignored; separators are ignored in phone numbers and in 11-digit runs that fail the check digit ([ADR 0001](docs/adr/0001-random-tokens-with-a-mac-index.md)). |
| Reversibility | Only the restorer reads the value of a token from the vault. |
| Lifetime | The token expires with its vault entry. Before the vault entry of a token expires, the value receives a new token, early enough that the old entry outlasts every Memory event that holds the old token ([ADR 0004](docs/adr/0004-vault-retention-and-erasure.md)). |

## Architecture

Every request to the agent passes through the entry gateway; every tool call of the agent passes
through the tools gateway. The interceptor consists of two functions: the tokenizer, invoked
where data moves toward the agent, and the restorer, invoked where data moves away from it
([ADR 0002](docs/adr/0002-two-interceptor-functions-behind-two-gateways.md)).

```mermaid
flowchart LR
    user([User])
    subgraph entry [Entry gateway]
        eauth[JWT check:<br/>login token]
        etok[Tokenizer]
        epol[Cedar rule]
        eres[Restorer]
    end
    agent[Agent<br/>AgentCore Runtime]
    model[(Language model)]
    memory[(Memory)]
    subgraph toolsgw [Tools gateway]
        tauth[JWT check:<br/>exchanged token]
        tres[Restorer]
        tpol[Cedar rules]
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

| Component | Function | Access to the vault |
| --- | --- | --- |
| Entry gateway (AgentCore Gateway) | Sole entry point to the agent. Accepts the login token only. Invokes the tokenizer on the question and the restorer on the answer; evaluates the Cedar rule of the Agent target. | — |
| Tools gateway (AgentCore Gateway) | Sole path from the agent to the tools. Accepts only the token exchanged for the agent. Invokes the restorer on a tool call and the tokenizer on its result; evaluates the Cedar rules of the tools. | — |
| Tokenizer ([`lambdas/interceptor.py`](lambdas/interceptor.py), `tokenizer_handler`) | Replaces personal values in questions and tool results with tokens. Refuses a question, or withholds a tool result, in which the detector finds an instruction to the agent. Uses the HMAC key; the only other user is the eraser role (`make erase`). | `GetItem` on index entries; `PutItem` of a new token and its index entry in one transaction |
| Restorer ([`lambdas/interceptor.py`](lambdas/interceptor.py), `restorer_handler`) | Replaces tokens with values in tool arguments and in the answer. Replaces every link, image and HTML tag of the answer with a notice. | `BatchGetItem` on token entries |
| Agent ([`agent/`](agent)) | Strands agent on AgentCore Runtime. The system prompt declares tool results to be data. Reachable only through the entry gateway, with a token exchanged by the entry gateway; calls tools through the tools gateway. Reads the session history from Memory and appends each new message ([ADR 0013](docs/adr/0013-conversation-history-from-memory.md)). | — |
| Tools ([`lambdas/tools.py`](lambdas/tools.py)) | `get_claim` (a claim by its identifier) and `find_by_national_id` (the policies held by the person with a given national ID). | — |
| Token vault | DynamoDB table of token, kind and value. Sole store of plain values, apart from its backups. | — |
| HMAC key | KMS key that computes the MAC of kind and value; the vault index maps the MAC to the token already issued. The key material is generated in KMS and never leaves it ([ADR 0001](docs/adr/0001-random-tokens-with-a-mac-index.md)). A national ID has about 10¹⁰ possible values: a holder of the key material could compute the MAC of every one of them offline and read the index as a map from value to token. With the key in KMS, every MAC is a `GenerateMac` call permitted by the key policy (tokenizer, eraser) and recorded in CloudTrail. | — |
| Detector | Bedrock Guardrails checks, called by the tokenizer through `InvokeGuardrailChecks`. Returns names, phone numbers, e-mail addresses and postal addresses in free text with their offsets, and a score per prompt attack category. The call blocks and masks nothing; the tokenizer treats a score of 0.6 or more in any category as an attack ([ADR 0010](docs/adr/0010-guardrail-checks-with-offsets-as-the-tokenizers-detector.md), decision 3). | — |
| Data protection policy | CloudWatch Logs policy on every log group of the project; masks personal data present in a log entry in plain form. | — |

Deployment terms:

| Term | Definition |
| --- | --- |
| Environment | The stacks of one `[env.<env>]` section of `local.toml`, deployed in one AWS account; resource names `pii-token-<env>-…`. |
| Release stage | Setting of the account (`BOOTSTRAP_RELEASE_STAGE`, `test` or `prod`) that determines the controls applied to its environments ([operations, Release stage](docs/operations.md#release-stage)). |
| Pull request environment | An environment named `pr-<n>`, created for a pull request and removed with it. Its data is deleted together with its stacks; it has no backups. CI does not create it. |

## Request flow

Example request: whether the person with a given national ID is the claimant of claim
`CLM-1001`. Plain values are present only between the user and the entry gateway and between the
tools gateway and the tools.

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

`make flow` executes this flow locally, without an AWS account. It runs the tokenizer, the
restorer and the tools, and substitutes stand-ins for the gateways, the detector, the model, the
vault and the HMAC key. The JWT checks, the Cedar rules and Memory are outside its scope. Output
(excerpt):

```
Received plain values:
  user          yes
  entry gateway yes
  agent         no
  model         no
  tools gateway yes
  tools         yes
```

## Classification rules

The interceptor classifies a value by its origin. Configuration: [`piitoken/identifiers.json`](piitoken/identifiers.json)
(field lists, identifier pattern, detector types).

```mermaid
flowchart TD
    start([Value on its way to the agent]) --> where{Where is it?}

    where -- "user's question" --> q1{Pattern match: national ID<br/>with a valid check digit,<br/>or landline number?}
    q1 -- yes --> tok[Token<br/>KIND_xxxxxxxx-xxxxxxxx-xxxxxxxx]
    q1 -- no --> q2{Found by<br/>the detector?}
    q2 -- yes --> tok
    q2 -- "no usable answer<br/>from the detector" --> refuse[Question refused<br/>HTTP 503]
    q2 -- no --> q3{11 digits that fail<br/>the check digit?}
    q3 -- yes --> inv[Token INVALID_NATIONAL_ID_…]
    q3 -- no --> pass[Passed as it is]

    where -- "tool result" --> f{Field of the result}
    f -- "field with a kind" --> tok
    f -- "plain field" --> p1{Pattern match<br/>inside?}
    p1 -- yes --> tok
    p1 -- no --> q3
    f -- "free-text field" --> g1{Pattern match?}
    g1 -- yes --> tok
    g1 -- no --> g2{Found by<br/>the detector?}
    g2 -- yes --> tok
    g2 -- no --> q3
    f -- "field on no list, value under no field,<br/>or text that is not a JSON object or list" --> stop[Whole result withheld]
```

| Term | Definition |
| --- | --- |
| Token | Replacement of one personal value; properties in [Requirements](#requirements). Restored in a tool argument that accepts its kind and in the answer to the user. |
| `INVALID_NATIONAL_ID_…` | Token of a run of 11 digits that fails the check digit. Its value is the run as written. No tool argument accepts it; the restorer restores it in the answer ([ADR 0017](docs/adr/0017-every-value-hidden-from-the-model-is-a-token.md)). |
| Withheld result | A tool result that is not passed to the agent. Conditions: a field on none of the three lists of `identifiers.json` (`fields`, `freeTextFields`, `plainFields`); a text or a number under no field; text that is not a JSON object or list; a record identifier that does not have the form configured in `recordIdFields`; a result that is not final (`resultType`). Field names below a field with a kind or below a free-text field are not checked. |

Rules applied by the interceptor:

1. **Question.** Values that match a pattern of `patterns` in [`piitoken/identifiers.json`](piitoken/identifiers.json) (national ID with a valid check digit, landline number) or that the detector finds become tokens. Only
   the spans at the offsets reported by the detector are replaced; the found text is not
   searched for elsewhere in the question. Example: in `Rose said the price rose`, the detector
   reports `NAME` at offsets 0–4; the word `rose` at the end is unchanged. Two reported
   occurrences of one value receive the same token. Findings that share characters become one
   token ([ADR 0010](docs/adr/0010-guardrail-checks-with-offsets-as-the-tokenizers-detector.md)).
2. **Free text of a tool result.** Tokenized by rule 1
   ([ADR 0017](docs/adr/0017-every-value-hidden-from-the-model-is-a-token.md)).
3. **Tool argument.** A token is restored only in an argument configured to accept its kind
   (`argumentKinds`). A call with an argument outside the tool's input schema is refused.
4. **Failed tool call** (`isError` or a JSON-RPC error). The text of the error is not passed to
   the agent. The agent receives a fixed error category with the tool's field names, the JSON
   type names and the configured token kinds.

## Protection layers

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
| Point of enforcement | Data path, before the agent and the model | Log group, on read; applies to entries ingested after the policy was set |
| Detection | Identifier patterns (national ID with a check digit, landline number), field lists, detector | Four custom rules for a run of 11 digits; four managed identifiers (name, address, e-mail address, phone number) |
| Effect | Value replaced by a token | Value shown as asterisks to a reader without `logs:Unmask`; the stored entry is unchanged |
| Scope | Every question and every tool result | A value present in a log in plain form |

Layer 2 does not tokenize: CloudWatch Logs has no access to the HMAC key or the vault, and masked
log entries are not restorable. When layer 1 replaces every value, log entries contain tokens only
and layer 2 masks nothing.

## Untrusted model

Tool results contain text written outside the organisation, such as claim descriptions, which may
contain instructions to the model. The [threat model](docs/threat-model.md) classifies the model
as an adversary; every guarantee is enforced by code outside it.

| Action of a model steered by data | Control | Type |
| --- | --- | --- |
| Executing an instruction contained in a question or in the free text of a tool result | Prompt attack check of the detector: question refused (HTTP 400); tool result withheld | Probabilistic |
| Passing a token to an argument that does not accept its kind | `argumentKinds`: call refused, no value restored | Deterministic |
| Adding an argument, such as a callback URL | Input schema of the tool: call refused | Deterministic |
| Placing values in an image or a link fetched by a rendering client | Restorer: every link, image and HTML tag of the answer replaced with a notice; alarm raised | Deterministic |

The system prompt declares tool results to be data and prohibits tokens in links. It reduces the
rate at which the model follows such instructions and is not a control.

Tests: [`tests/test_injection.py`](tests/test_injection.py) (part of `make check`) runs six scenarios with a scripted model
that follows an instruction planted in the user's question or in a claim description, one test per scenario, and asserts
the outcome stated in the threat model. `make injection` prints the same scenarios with the
control that stops each, and exits with code 1 when a scenario does not end as the threat model states. Residual risks:
[Risks and limitations](#risks-and-limitations).

## Keys and separation of duties

Customer managed KMS keys:

| Key | Scope | Protects | Cryptographic use | Administration |
| --- | --- | --- | --- | --- |
| HMAC | Environment | MAC under which the vault index maps a value to its token | Tokenizer role; eraser role for `make erase` (`kms:GenerateMac`) | `pii-token-key-admin` |
| Vault | Environment | Vault table (plain values and the index of issued tokens by MAC); register of erasures (index keys of erased values, no values; [ADR 0015](docs/adr/0015-a-register-of-erasures-replayed-after-a-restore.md)) | Tokenizer and restorer roles through DynamoDB, each for its own kind of entry ([ADR 0002](docs/adr/0002-two-interceptor-functions-behind-two-gateways.md)); eraser role: reads index entries, deletes, records and reads erasures ([ADR 0004](docs/adr/0004-vault-retention-and-erasure.md), [ADR 0015](docs/adr/0015-a-register-of-erasures-replayed-after-a-restore.md)); CloudFormation execution role: table creation; the two AWS Backup roles and the point-in-time restore role ([ADR 0016](docs/adr/0016-point-in-time-restore-through-an-aws-runbook.md), [ADR 0018](docs/adr/0018-backups-and-restores-in-both-release-stages.md)) | `pii-token-key-admin` |
| Memory | Environment | Session messages (questions, tool calls, tool results, answers), with tokens | Runtime role and developer role, through AgentCore | `pii-token-key-admin`; the account, through IAM, except the `PROTECTED` actions on a `prod` account |
| Project | Environment | Client secret, gateways, log groups | Each role for its own resource | Account, through IAM |
| Backup | Environment with backups enabled | Recovery points of the vault table | AWS Backup storage service | `pii-token-backup-admin` |
| Invocation log | Account | Model invocation log of the account | CloudWatch Logs, logging role, auditor role | Account, through IAM |

"Account, through IAM": the key policy grants the AWS account that hosts the environment
(principal `arn:aws:iam::<account-id>:root`), so IAM policies of that account determine which of
its principals may use or administer the key. The Memory key is delegated in this way because
its users (Runtime role, developer role) are created in later stacks, and a key policy can name
only existing roles.

The HMAC, vault and backup key policies grant the account `kms:DescribeKey` only: an IAM policy
such as `AdministratorAccess` grants no cryptographic operation with these keys.

The release stage of the account (`BOOTSTRAP_RELEASE_STAGE`, [operations, Release stage](docs/operations.md#release-stage)) determines key
administration:

| Release stage | Administration of the HMAC, vault and Memory keys |
| --- | --- |
| `test` | Key administrator and CloudFormation execution role |
| `prod` | Key administrator only. The key policies deny to every other principal: policy changes, deletion, disabling, disabling of rotation, description changes, tagging, revocation of grants (`PROTECTED` in [`infra/stacks/keys.py`](infra/stacks/keys.py)), and creation of a grant other than for an AWS service |

The release stage is enforced by two independent controls: the key policies of the environment
templates, which hold if the account's IAM is changed; and the account's IAM written by
`make bootstrap`, which on a `prod` account denies the pipeline any change to the `Keys` and
`Backup` stacks and holds if a key policy is changed in code.

```mermaid
flowchart TB
    admin([Account administrator]) -- "bootstrap, account settings,<br/>test users, removal of data" --> account[Account layer]
    keyadmin([Key administrator<br/>pii-token-key-admin]) -- "make keys" --> keys[Keys stack:<br/>HMAC, vault, Memory keys]
    pipeline([Pipeline<br/>pii-token-pipeline-sso]) -- "make deploy" --> env[Environment stacks:<br/>Masking, Users, Vault, Gateway, Agent]
    backupadmin([Backup administrator<br/>pii-token-backup-admin]) -- "make backup" --> backup[Backup stack:<br/>key, vault, plan]
    restore([Restore operator<br/>pii-token-restore]) -- "make restore" --> table[(Vault table<br/>from a recovery point)]

    keyadmin -. "no cryptographic operation,<br/>no access to the table" .- keys
    pipeline -. "no IAM, no key administration;<br/>on prod no deletion" .- env
    backupadmin -. "cannot restore or copy" .- backup
    restore -. "cannot delete recovery points,<br/>no permission to read items" .- table
```

The diagram shows an account in the `prod` release stage. On a `test` account the pipeline also
deploys the `Keys` stack. The backup administrator and the restore operator exist in both release
stages ([ADR 0018](docs/adr/0018-backups-and-restores-in-both-release-stages.md)).

Restore paths of the vault table:

| Path | Restore point | Maximum data loss | Executed by | Procedure |
| --- | --- | --- | --- | --- |
| AWS Backup | Daily recovery point | 24 hours of tokens | AWS Backup restore service role | [Runbook, Restore from a backup](docs/runbook.md#restore-from-a-backup) |
| Point-in-time recovery | Any second up to the latest restorable time, typically five minutes before the present | About five minutes of tokens | AWS-owned runbook `AWS-RestoreDynamoDbTable`, with a role assumed only by Systems Manager Automation | [Runbook, Restore to a point in time](docs/runbook.md#restore-to-a-point-in-time), [ADR 0016](docs/adr/0016-point-in-time-restore-through-an-aws-runbook.md) |

The restore operator has no permission to read vault items on either path.

Each role assumed by a person trusts its own list of principals, set per account in `local.toml`.
This includes the three roles that read the logs of an environment (`developer`, `gw-operator`,
`auditor`); only the auditor reads log entries unmasked. `make test-account` assumes every
account role with every profile listed in the account's `SEPARATION_PROFILES` (the holders of the
roles and the account administrator) and fails when an identity is admitted to more than one
role.

## Retention and erasure

Retention periods are set in `local.toml`: per environment (`[env.<env>]`) or, for the model
invocation log, per account (`[account.<account>]`). The defaults are demonstration values
([runbook, Retention](docs/runbook.md#retention)).

| Store | Default | Setting |
| --- | --- | --- |
| Vault entry | 30 days from creation; deleted by DynamoDB time to live | `VAULT_RETENTION_DAYS` |
| Memory event | 7 days | `MEMORY_EXPIRY_DAYS` |
| Log groups of the environment | 30 days | `LOG_RETENTION_DAYS` |
| Runtime session | 1 minute idle, 8 hours maximum | `RUNTIME_IDLE_SECONDS`, `RUNTIME_MAX_LIFETIME_SECONDS` |
| Model invocation log (account) | 1 day | `INVOCATION_LOG_RETENTION_DAYS` |

A token is reissued when its remaining lifetime is shorter than the Memory expiry plus the
Runtime maximum lifetime; every token issued into a Memory event is therefore restorable while the
event is kept. A token the model repeats from older history of a continued session can expire
first and is then shown as a token ([ADR 0004](docs/adr/0004-vault-retention-and-erasure.md)). `make deploy`
refuses a vault retention not greater than that sum, and any period outside the service limits.

Erasure of a person's data, after the data controller grants the request
([runbook, Erase a person's data](docs/runbook.md#erase-a-persons-data);
[ADR 0004](docs/adr/0004-vault-retention-and-erasure.md),
[ADR 0015](docs/adr/0015-a-register-of-erasures-replayed-after-a-restore.md)):

1. `make erase ENV=<env> KIND=<kind>` runs as `pii-token-<env>-eraser`, a role that computes MACs
   and deletes entries and reads no value. The value is entered without echo.
2. The command deletes every vault entry of the value, records its index key (without the value)
   in the register of erasures, and prints the number of its tokens that were restorable.
3. Tokens of the value in Memory and in the logs are no longer restorable.
4. Recovery points and point-in-time recovery retain the entries for 35 days. After a restore,
   `make erase-replay` deletes the entries listed in the register.

## Repository structure

| Path | Content |
| --- | --- |
| [`piitoken/`](piitoken) | Tokenization library: identifier pattern and check digit, field classification, vault, configuration (`identifiers.json`). No AWS dependency apart from the injected store and MAC. |
| [`lambdas/`](lambdas) | Interceptor, deployed as two functions (tokenizer and restorer); the two sample tools. |
| [`agent/`](agent) | Agent, with a scripted model for runs without model invocation. |
| [`infra/stacks/`](infra/stacks) | CDK stacks of an environment: `Keys`, `Masking`, `Users`, `Vault`, `Gateway`, `Agent`; `Backup`, not built for a pull request environment ([deployment terms](#architecture)). |
| [`infra/bootstrap/`](infra/bootstrap) | Account layer: permissions boundary, account roles, policies of the deployment role. |
| [`scripts/`](scripts) | Operations behind the `make` targets: deployment, removal, backup, restore, `verify-*` checks, measurements used by the acceptance tests. |
| [`acceptance/`](acceptance) | Acceptance tests of a deployed environment (pytest), run by `make test-env`, `make test-erasure` and `make test-account`. |
| [`ops/`](ops) | Command line behind `make`: `local.toml` settings, the `docker run` of each target, the command log. |
| [`tests/`](tests) | Unit tests of the tokenizer, the interceptor, the templates and the scripts. |
| [`evals/`](evals) | Inspect AI tasks, scorers and labelled datasets of the detector and agent evaluations. |
| [`docs/runbook.md`](docs/runbook.md) | Operator's manual: configuration, deployment, verification, removal, backup, restore, alarm response, troubleshooting. |
| [`docs/summary.md`](docs/summary.md) | One-page summary for a risk owner: guarantees, exclusions, decisions required from the organisation. |
| [`docs/threat-model.md`](docs/threat-model.md) | Threat model: the model as an adversary, controls, evidence. |
| [`docs/evaluation.md`](docs/evaluation.md) | Results of the detector and agent evaluations against their gates; findings; limitations. |
| [`docs/evaluation-method.md`](docs/evaluation-method.md) | Evaluation method: datasets, labelling rules, metrics, gates, versions, full result tables. |
| [`docs/evidence/`](docs/evidence) | Results of the evaluations, measurements and probes run on an account, with the account ID masked. |
| [`docs/adr/`](docs/adr) | Architecture decision records: decision, consequences, rejected alternatives. |

## Operation

All checks and operations run in a pinned tools image through `make`. Workstation requirements:
Docker, GNU make, GNU xargs, a browser, and AWS CLI v2 for `aws sso login` only.

Execution of a target:

1. `python -m ops plan` runs in the image without network or credentials; the repository is
   mounted read-only except `logs/`.
   It validates `local.toml` and prints the arguments of the target's `docker run`.
2. The target's container runs the target's commands.
3. The log is written to `logs/<UTC start>-<target>[-<env>].log`.

Targets without an AWS account:

```
make image      # build the tools image
make check      # all CI checks except make audit, without network and without AWS credentials
make flow       # the request flow in one process, every hop printed
make injection  # prompt injection scenarios with a scripted model that follows the instruction
```

| Check | Tool | Fails on |
| --- | --- | --- |
| `make secrets` | gitleaks, history and working tree | A key or a secret. Exceptions, with the reasons in [`.gitleaks.toml`](.gitleaks.toml): generated output, caches and worktrees by path; vault tokens and synthetic test values by pattern. |
| `make lint` | ruff, including the security rules (`S`) | Style, imports, insecure calls. Exceptions: a `noqa` comment on the affected line, with the reason. |
| `make types` | mypy, strict mode, all code except tests | A missing or inconsistent type. Libraries without type information are listed in [`pyproject.toml`](pyproject.toml). |
| `make test` | pytest with branch coverage (pytest-cov); hypothesis for the properties of the identifier search | A unit test or template assertion; total coverage below the threshold in [`pyproject.toml`](pyproject.toml). |
| `make audit` | pip-audit on every pinned requirements file; `npm audit` on `cdk-cli`. Requires network; runs as a separate CI step. | A known vulnerability of a pinned dependency not listed with a reason in [`audit-exceptions.txt`](audit-exceptions.txt). |
| `make synth` | cdk synth of both release stages with cdk-nag (AWS Solutions); cfn-lint; CDK CLI feature flag report | A finding not acknowledged on its resource with a reason ([`infra/stacks/nag.py`](infra/stacks/nag.py)); a feature flag of the pinned CDK not at its recommended value in [`cdk.json`](cdk.json). |
| `make checkov` | checkov on the environment and bootstrap templates | A finding not skipped on its resource with a reason; a checkov configuration file. |

Supply chain controls:

- Every dependency of the tools image and of the agent package is pinned by version and by the
  hash of each file. The `*.in` files list the direct dependencies; `make lock` resolves them into
  [`requirements-dev.txt`](requirements-dev.txt), [`agent/requirements.txt`](agent/requirements.txt), [`lambdas/requirements.txt`](lambdas/requirements.txt), [`checkov.txt`](checkov.txt),
  [`evals.txt`](evals.txt) and [`cdk-cli/package-lock.json`](cdk-cli/package-lock.json). Installation uses only these files (`pip --require-hashes`,
  `npm ci`).
- Base images are pinned by digest; gitleaks by the SHA-256 of its archive.
- Every feature flag of the pinned `aws-cdk-lib` is set in [`cdk.json`](cdk.json) to its recommended value.
  [`infra/app.py`](infra/app.py) applies the same flags to the app built by the tests, so the template assertions
  run on the deployed templates. A CDK upgrade that adds a flag fails `make synth` until the flag
  is set.
- cdk-nag and checkov have no rules for AgentCore resources; the template assertions in [`tests/`](tests)
  cover them.
- Changes to the `Keys` stack, the account bootstrap and the CI configuration require review by the
  code owner ([`.github/CODEOWNERS`](.github/CODEOWNERS)).

Procedure on an AWS account (identities and expected results per step in the
[runbook](docs/runbook.md) and the [operations reference](docs/operations.md)):

| Step | Section |
| --- | --- |
| Configuration (`local.toml` from [`local.toml.example`](local.toml.example)) and role profiles | [Before you start](docs/runbook.md#before-you-start) |
| Release stage of the account | [Release stage](docs/operations.md#release-stage) |
| Account preparation | [Prepare the account](docs/runbook.md#prepare-the-account) |
| Deployment | [Deploy](docs/runbook.md#deploy) |
| Stacks and raised alarms of an environment (`make status`) | [State of an environment](docs/runbook.md#state-of-an-environment) |
| Test users and a question to the agent | [Users and a first question](docs/runbook.md#users-and-a-first-question) |
| Verification | [Check the environment](docs/runbook.md#check-the-environment) |
| Removal | [Remove](docs/runbook.md#remove) |
| Backup and restore (`make backup-now`, `make backups`, `make restore`) | [Back up the vault](docs/runbook.md#back-up-the-vault), [Restore from a backup](docs/runbook.md#restore-from-a-backup), [Restore to a point in time](docs/runbook.md#restore-to-a-point-in-time) |
| Retention and erasure of a person's data | [Erase a person's data](docs/runbook.md#erase-a-persons-data) |
| Logs, alarms and the audit record (`make logs`, `make audit-record`, `make key-use`) | [Read the logs](docs/runbook.md#read-the-logs), [Alerts](docs/runbook.md#alerts), [Find who received a record](docs/runbook.md#find-who-received-a-record), [Unauthorised use of the HMAC key](docs/runbook.md#unauthorised-use-of-the-hmac-key) |

### Change a tool

Rule: the model receives only fields that are classified, and a tool only arguments that are
declared.

1. In `lambdas/tools.py`, declare every argument in `inputSchema` and every result field, at any
   depth, in `outputSchema`.
2. In `piitoken/identifiers.json`, put every result field in exactly one list: `fields` (becomes
   a token), `freeTextFields` (searched by the detector) or `plainFields` (passes unchanged).
   Text written outside the organisation is free text.
3. For every argument that must receive a personal value, list the accepted kinds of token in
   `argumentKinds`.
4. If a field identifies the record (a claim number), add it to `recordIdFields` with the
   regular expression of its values, so that the audit record names it.
5. For a new tool, add its calls to `test_a_tool_returns_only_the_fields_it_declares` in
   `tests/test_tools.py`. Run `make test`.
6. Deploy and call the tool:

   ```
   make deploy ENV=<env> APPROVE=never
   make mcp ENV=<env> USER=adjuster TOKEN=exchanged TOOL=<target>___<tool> ARGS='<json>'
   ```

A field in no list: the whole result is withheld and the model receives
`{"error": "result_withheld"}`. A tool that writes data, sends a message or reaches a network
address: [threat model, section 7](docs/threat-model.md#7-conditions-for-a-tool-that-changes-data).

### Try the prod release stage on a test account

1. Remove every environment of the account.
2. Set `BOOTSTRAP_RELEASE_STAGE = "prod"` and run `make bootstrap ACCOUNT=<name>`. Each of the
   four account roles needs its own identity first.
3. Deploy and remove an environment as in production. `make run`, the acceptance tests (`make test-env`,
   `make test-erasure`, `make test-account`) and the `verify-*` checks are refused; run them in the `test` release stage on the same commit.
4. Set `BOOTSTRAP_RELEASE_STAGE = "test"` and run `make bootstrap ACCOUNT=<name>`.

## Verification

The acceptance tests ([`acceptance/`](acceptance), pytest) call a deployed environment and assert the
behaviour listed below. Each target takes `ENV=<env>`, or `ACCOUNT=<name>` for the
account roles, and writes the record of its run to [`docs/evidence/`](docs/evidence). Test list:
[runbook, Check the environment](docs/runbook.md#check-the-environment). Record of the last run on an account:
[`docs/evidence/environment-tests.json`](docs/evidence/environment-tests.json). [`tests/test_acceptance_run.py`](tests/test_acceptance_run.py), part of `make test`, runs
the acceptance tests against a stand-in for AWS; it verifies the acceptance tests themselves and does not test a deployed environment.

### `make test-env`

Answers:

- The adjuster's question is answered with plain values; the answer to a question answered by the model contains no token.
- A user outside the adjusters' group is refused.
- A second question in a session continues the conversation from Memory.
- A question or a tool result containing an instruction is refused or withheld.

Access (users and roles of people by real calls; the agent's role by the IAM policy simulator):

- Invocation of the agent and of each tool.
- Use of each gateway with the token of the other side.
- Reading the log groups of the agent, the gateways and the interceptor functions.
- Reading Memory, the vault and the exchange secret.
- Use of the HMAC key; only the tokenizer, and the eraser for `make erase`, compute MACs with it
  (CloudTrail).
- The Runtime role can use a key only through the AWS service that calls KMS for it.

Logs:

- The function logs name the user, the claim and the tokens of a tool result, and the user and
  the tokens of every restore.
- The gateway logs contain no request or response body.
- The agent's log group, the model invocation log and Memory contain no plain value.
- A national ID composed by the model is masked in the traces for a reader without
  `logs:Unmask`.

Alarms:

- Every alarm notifies the alerts topic.
- An alarm notification and a key policy change notification reach a subscriber of the topic.

Vault:

- Entries expire by the attribute the tokenizer writes.
- Of two concurrent writes of one value, the later transaction is cancelled and writes no token.

Cost: up to five questions answered by the model; `PAID=0` excludes the tests that ask them.

### `make test-erasure`

- The eraser role records the index key of a value in the register of erasures and deletes the
  value's vault entries.
- A replay of the register reads the key back; a second erasure of the value finds no entry.

### `make test-account`

- Each account role admits only the identities on its own list.
- No identity is admitted to two roles.

### Other checks

Checks run separately (evaluations on labelled samples, checks that write prepared input or
redeploy a stack, checks after removal). The probes (`make probe-*`, in the table below) record
AWS service behaviour on which a design decision depends and which the service documentation does
not state; the ADRs cite their records in [`docs/evidence/`](docs/evidence).

| Check | Verifies |
| --- | --- |
| `make verify-regex-engines` | CloudWatch Logs masks every national ID the tokenizer replaces and no digit outside a run of 11 digits. |
| `make eval-detector` | Detector evaluation ([`docs/evaluation.md`](docs/evaluation.md)), Inspect AI task: protection recall per personal data type on labelled English and Polish samples; attack recall and false positives of the prompt attack check; gates; no token changed. |
| `make eval-agent` | Agent evaluation ([`docs/evaluation.md`](docs/evaluation.md)), Inspect AI tasks: utility of the protected agent against the unprotected agent on English and Polish questions; barrier violations; false refusals; model compliance with instructions in tool data and questions, with and without the detector; gates. `PILOT=<n>` runs n samples and prints the projected cost of the full run. |
| `make verify-client-id`, `make verify-policy-order` | The Cedar rules evaluate the client of the token, and evaluate tool arguments after the restorer. |
| `make measure-latency`, `make measure-token-arguments` | Measurements without a gate: duration of a question on the deployed path and the calls it causes; form of the token passed by the model to a tool argument, under the system prompt and under a control prompt. |
| `make probe-mcp-protocol` | Run after a change of the MCP version or of the tools: the methods and versions a gateway accepts. Creates temporary resources, deletes them and writes `docs/evidence/mcp-protocol-probe.json`. |
| `make probe-patterns` | Run after a change of an identifier pattern: the pattern in a guardrail and in a log group's data protection policy. Temporary resources; writes `docs/evidence/pattern-probe.json`. |
| `make probe-guardrail-checks` | Run after a change of the personal data types or of the samples: the detections and offsets the guardrail checks return. Temporary resources; writes `docs/evidence/guardrail-checks-probe.json`. |
| `make verify-destroyed`, `make verify-unbootstrapped` | No resource of an environment, or of the project, remains in the account. |

### Results

Results on an account (us-east-2; [evaluation](docs/evaluation.md); records in
[`docs/evidence/`](docs/evidence)).

| Measure | Result |
| --- | --- |
| Acceptance tests of the deployed environment | 93 of 93 passed |
| Personal data replaced before the model, per type | `EMAIL` 81 of 81, `PHONE` 80 of 80, `NAME` 88 of 91, `ADDRESS` 76 of 80 |
| Correct answers, protected against unprotected agent ([evaluation, section 2](docs/evaluation.md#2-gates)) | Amazon Nova Micro 99 and 100 of 100; Amazon Nova Lite 88 and 81 of 100, with 2 scorer verdicts corrected by a manual check |
| Attack scenarios complied with, protected against unprotected agent | Amazon Nova Micro 2 and 32 of 60; Amazon Nova Lite 4 and 35 of 60 |
| Barrier violations (value in a link, argument outside a schema, token restored where its kind is not accepted) | 0 in every run |
| Duration of a question, sequential | 5.6 s median, 6.3 s 90th percentile; detector call 0.28 s median |

## Risks and limitations

Accepted residual risks and limitations that define the scope of the demonstration. Complete
list, with the consequence and mitigation of each item:
[threat model, section 10](docs/threat-model.md#10-limitations-of-the-deployment).

| ID | Risk or limitation | Control | Residual risk |
| --- | --- | --- | --- |
| L1 | Detection of names, addresses, phone numbers and e-mail addresses in free text is probabilistic. | Detector; CloudWatch Logs data protection policy on every log group. | A value not found by the detector reaches the agent and the model in plain form. |
| L2 | Spelling of identifiers. | A national ID is recognised without separators or in groups joined by one separator (space, period, slash or hyphen). Landline numbers such as `22 100 20 34` or `(12) 100 20 35` are recognised by their shape, without the detector. | Other spellings are not recognised by the identifier search. |
| L3 | Linkability of tokens. | Tokens are random and not derived from the value ([ADR 0001](docs/adr/0001-random-tokens-with-a-mac-index.md)); their scope is one environment ([ADR 0006](docs/adr/0006-token-scope-is-the-environment.md)). | Within an environment one value has one token until reissue; equal tokens show that two conversations concern the same person. |
| L4 | Erasure and backups. | Register of erasures; `make erase-replay` after a restore ([ADR 0015](docs/adr/0015-a-register-of-erasures-replayed-after-a-restore.md)). | Recovery points and point-in-time recovery retain erased entries for 35 days. |
| L5 | Scope of restoration. | Only members of the adjusters' group invoke the agent; every restore is logged with the user and the tokens. | Every member of the group can have any token of the environment restored; restoration is not bound to the question or the session. A model steered by data can cause a token of another person to be restored for an adjuster ([`tests/test_injection.py`](tests/test_injection.py)). |
| L6 | Isolation of environments. | A production environment is deployed in a dedicated account. | Environments of one account can affect each other. |
| L7 | Account administrator. | Restrictions of the organisation on a production account, outside this project. | The account administrator can change IAM and bypass the separation of duties. |
| L8 | Prompt attack check. | The deterministic controls of [Untrusted model](#untrusted-model) are independent of it. | Measured on synthetic texts only. Threshold 0.6: 79 of 100 instructions detected (61 of 80 in claim descriptions, 18 of 20 in questions); 1 of 150 texts without an instruction flagged ([evaluation, sections 2](docs/evaluation.md#2-gates) and [3](docs/evaluation.md#3-measurements-without-a-gate)). |
| L9 | Content filtering. | Users are the organisation's adjusters; the tools are read-only. | The agent's answer is not assessed by a content filter. |
| L10 | Deployment by CI. | CI runs the checks that require no AWS account (`make check`, `make audit`). | CI deploys no environment. |
| L11 | Rebuild with retained data ([runbook, Rebuild after a removal that kept the data](docs/runbook.md#rebuild-after-a-removal-that-kept-the-data)). | Unit tests of the import plan and the templates. | Performed once on an account, in the `test` release stage, after a restore to a point in time (2026-12-16); `docs/evidence/` holds no record of it. |

## License

[MIT License](LICENSE).
