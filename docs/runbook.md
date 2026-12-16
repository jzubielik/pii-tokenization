# Operations runbook

Scope: preparation of an AWS account; deployment, verification, backup, restore and removal of
the environments of the project.

Structure of a procedure: purpose, prerequisites, the identity that performs each step, the
commands, the expected result, the rollback.

Conventions:

- Commands are executed from the repository root.
- Account-level targets take `ACCOUNT=<name>`; environment-level targets take `ENV=<env>`.
- All other settings are read from `local.toml`: one table per account, `[account.<name>]`,
  and one per environment, `[env.<env>]`. Settings are named as in the file; [section 3.2](#32-configuration-file-localtoml) states
  the table of each setting.

## 1. Terms

| Term | Definition |
| --- | --- |
| Account | An AWS account and Region described by an account table in `local.toml`. |
| Environment | One deployment of the application in an account, identified by `ENV`. |
| Pull request environment | An environment named `pr-<n>`, created for a pull request and removed with it. Its data is deleted together with its stacks. |
| Release stage | `test` or `prod`, one per account, set by `BOOTSTRAP_RELEASE_STAGE`. It determines the pipeline's permissions in the account and the key policies of every environment in it ([section 4](#4-release-stage)). |
| Retained data | The data keys, vault table, register of erasures (`pii-token-<env>-erasures`), user pool with its group, and Memory of an environment that is not a pull request environment. These resources are kept when their stacks are deleted (DeletionPolicy `Retain`). |
| Detector | The checks of Amazon Bedrock Guardrails that the tokenizer calls with `InvokeGuardrailChecks` for every question and free-text field: personal data of the types in `guardrailTypes`, and prompt attacks ([ADR 0010](adr/0010-guardrail-checks-with-offsets-as-the-tokenizers-detector.md)). |
| Pipeline | The role `pii-token-pipeline-sso`, assumed by an operator, with the managed policy `PiiTokenPipeline`. |

## 2. Roles and responsibilities

Each type of change is assigned to one identity. No identity can remove resources managed by
another identity.

| Identity | Profile in `local.toml` | Permitted operations | Excluded operations |
| --- | --- | --- | --- |
| Account administrator (operator, IAM Identity Center) | `ADMIN_PROFILE` | account preparation and removal; user creation; deletion of retained application data; verification of removal | management of the data keys of a `prod` environment |
| Pipeline | `PIPELINE_PROFILE` | deployment and removal of environments; smoke test of pull request environments | creation of IAM resources; key administration; search of account resources by tag; on an account in the `prod` release stage: deletion of any stack and any change to a `*-Keys` or `*-Backup` stack |
| Key administrator, `pii-token-key-admin` (operator) | `KEY_ADMIN_PROFILE` | deployment of the `Keys` stack of a `prod` environment; removal of the keys of any environment (`make keys-destroy`) | access to data; cryptographic use of keys |
| Backup administrator, `pii-token-backup-admin` (operator) | `BACKUP_ADMIN_PROFILE` | deployment and removal of the `Backup` stack; administration of the backup key and of the vault access policy; on-demand backups | restore and copy of recovery points (explicit Deny in its policy); access to the vault table and to the data keys |
| Restore operator, `pii-token-restore` (operator) | `RESTORE_PROFILE` | start of a restore job of the vault table; start of the runbook `AWS-RestoreDynamoDbTable` (version 1) with `pii-token-pitr-automation` ([section 12.1](#121-restore-to-a-point-in-time)) | reading or changing items of the vault; management of backups, keys and stacks |
| Eraser, `pii-token-<env>-eraser` (person appointed by the data controller) | `PROFILE=` of a principal in `ERASER_PRINCIPALS` | recording of the index key of one value in the register of erasures and deletion of its vault entries (`make erase`, [section 18.2](#182-erasing-a-persons-data)); deletion of the entries of recorded erasures after a restore (`make erase-replay`, [section 12](#12-restore-from-a-backup)) | reading a value or a token entry; any other change |

The backup administrator and the restore operator exist in both release stages
([ADR 0018](adr/0018-backups-and-restores-in-both-release-stages.md)).

A deployment performed by an operator through `pii-token-pipeline-sso` uses the permissions of
`PiiTokenPipeline` only. In a deployment through the pipeline, IAM roles and keys are created only
by the CloudFormation execution role, within the permissions boundary
`PiiTokenCdkPermissionsBoundary`. On a `prod` account the keys and roles of the `Keys` stack are
created by `pii-token-key-admin` (`make keys`) and the backup key by `pii-token-backup-admin`
(`make backup`); every role of an environment carries the permissions boundary.

### 2.1 Default profile of each target

Each target selects the profile of the identity that is responsible for it. `PROFILE=<profile>`
on the command line overrides the selection.

| Profile | Targets |
| --- | --- |
| `PIPELINE_PROFILE` | `deploy`, `destroy`, `import`, `smoke-interceptor` |
| `KEY_ADMIN_PROFILE` | `keys`, `keys-destroy`; in `test-env`, the one test that repeats a key policy ([section 8.1](#81-alerts)) |
| `BACKUP_ADMIN_PROFILE` | `backup`, `backup-now`, `backup-destroy` |
| `RESTORE_PROFILE` | `restore` |
| `ADMIN_PROFILE` | <ul><li>account targets: `preflight`, `bootstrap`, `account-observability`, `unbootstrap`, `verify-unbootstrapped`, `test-account`</li><li>`import-plan`</li><li>`users`, `login`, `refresh-login`, `run`, `run-direct`, `mcp`</li><li>every `verify-*` target</li><li>`test-env`</li><li>`eval-detector`, `eval-agent`, `measure-latency`, `measure-token-arguments`</li><li>`observability`, `probe-patterns`, `probe-mcp-protocol`, `probe-guardrail-checks`, `whoami`, `model-route`</li></ul> |
| `PROFILE=<profile>` of the person who erases | `erase`, `erase-replay`, `test-erasure`. Without `PROFILE`, the account administrator's profile is used; the target then succeeds only if `ERASER_PRINCIPALS` names it. |

Reason for the account administrator's profile: these targets create users, read Memory, logs,
keys or roles, or search the entire account, which the pipeline is not permitted to do.

`destroy` uses the pipeline profile. Removal with `PURGE=1`, and any removal on an account in
the `prod` release stage, requires `PROFILE=<admin profile>`.

## 3. Prerequisites

### 3.1 Workstation

- Docker, GNU make, GNU xargs and a browser. Every target runs in the tools image, the browser
  login of test users included.
- The AWS CLI v2, for `aws sso login` only.
- The tools image: `make image`.
- An IAM Identity Center session for each account: `aws sso login --profile <profile>`.

Execution of a target ([`ops/`](../ops)), in two containers of the tools image:

1. The plan container runs without network and without credentials; the repository is mounted
   read-only except `logs/`. It reads `local.toml`, validates the settings and prints the
   arguments of the target's `docker run`. A validation error stops the target before any
   container that reaches AWS starts.
2. The target container runs the target's commands. For a target that calls AWS, it first
   checks that the profile has a valid session and refreshes the stored logins the target uses
   ([section 7](#7-test-users-and-agent-invocation)).

### 3.2 Configuration file `local.toml`

Create the file with `cp local.toml.example local.toml`. The file contains one table per
account, `[account.<name>]`, and one per environment, `[env.<env>]`. Each value is written in
full, without references to other settings. A known setting written outside a table is rejected. A value
given on the make command line overrides the file; a variable set only in the shell environment
is not read.

Account table `[account.<name>]` (`<name>` is chosen by the operator, for example `sandbox`):

| Setting | Description |
| --- | --- |
| `ACCOUNT_ID` | 12-digit account ID. Every target that calls AWS verifies that its profile belongs to this account. Exceptions: `make login` and `make refresh-login`, which only read the outputs of the `Users` stack; `make model-route`, which only reads the model catalogue of the Region. |
| `REGION` | Region of the account's bootstrap and environments. |
| `ADMIN_PROFILE` | Profile of the account administrator. |
| `PIPELINE_PROFILE` | Profile of `pii-token-pipeline-sso` in this account. |
| `KEY_ADMIN_PROFILE` | Profile of `pii-token-key-admin` in this account. |
| `BACKUP_ADMIN_PROFILE` | Profile of `pii-token-backup-admin` in this account. |
| `RESTORE_PROFILE` | Profile of `pii-token-restore` in this account. |
| `BOOTSTRAP_RELEASE_STAGE` | Account release stage, `test` or `prod`. Mandatory; there is no default value. |
| `KEY_ADMIN_PRINCIPALS` | Principals permitted to assume `pii-token-key-admin`: comma-separated ARN patterns of IAM roles or users of the account. Mandatory; there is no default value. |
| `PIPELINE_PRINCIPALS` | Principals permitted to assume `pii-token-pipeline-sso`, in the same form. Mandatory; there is no default value. |
| `BACKUP_ADMIN_PRINCIPALS` | Principals permitted to assume `pii-token-backup-admin`, in the same form. Mandatory. |
| `RESTORE_PRINCIPALS` | Principals permitted to assume `pii-token-restore`, in the same form. Mandatory. |
| `DEVELOPER_PRINCIPALS` | Principals permitted to assume the reader role `pii-token-<env>-developer` of every environment in this account, in the same form. Mandatory; there is no default value. |
| `GW_OPERATOR_PRINCIPALS` | Principals permitted to assume `pii-token-<env>-gw-operator`, in the same form. Mandatory; there is no default value. |
| `AUDITOR_PRINCIPALS` | Principals permitted to assume `pii-token-<env>-auditor`, the only role that reads log entries unmasked and the only reader role of the audit record ([section 18.3](#183-audit-record)), in the same form; it includes the identities that run `make eval-agent` ([section 8.3](#83-evaluation-of-the-agent)). Mandatory; there is no default value. |
| `ERASER_PRINCIPALS` | Principals permitted to assume `pii-token-<env>-eraser`, the role of `make erase` ([section 18.2](#182-erasing-a-persons-data)), in the same form. Read by `make deploy`, and by `make keys` in the `prod` release stage, because the Keys stack creates the role. Mandatory; there is no default value. |
| `TESTER_PRINCIPALS` | Principals permitted to assume `pii-token-<env>-tester` and `pii-token-<env>-probe`, the roles of the checks of [section 8](#8-verification) and of the evaluations, in the same form: the identities that run `make test-env`, `make eval-detector`, `make eval-agent`, `make run`, `make run-direct` and `make mcp`. Read by `make deploy` in the `test` release stage; mandatory there, with no default value. Not read in the `prod` release stage, which has neither role ([section 4](#4-release-stage)). |
| `INVOCATION_LOG_RETENTION_DAYS` | Optional. Retention of the model invocation log in days, one of the periods CloudWatch Logs accepts; default 1. Read by `make account-observability`. The account has one invocation log for all its environments in the Region, so the period is set per account. |
| `SEPARATION_PROFILES` | Optional. Profiles of the identities that `make test-account` tries against every account role, separated by spaces ([section 5.1](#51-verification-of-the-separation-of-duties)). |

The principal lists implement the separation of duties between key administration, deployment,
backup administration and restore. The separation is effective only if the lists name different
principals. On an account in the `prod` release stage, `make bootstrap` refuses a pattern that
two of the four lists name. On an account in the `test` release stage, lists that name the same
principal (for example on a single-operator test account) provide no separation. A pattern for
another account, for the account root, or ending in a segment that consists only of wildcards is
rejected. `make preflight` prints the identity of the caller in the required form.

Environment table `[env.<env>]` (`<env>`: lowercase letters and digits with single inner
hyphens, starting with a letter, maximum 15 characters):

| Setting | Description |
| --- | --- |
| `ACCOUNT` | Name of the account table in which the environment is deployed. |
| `LOGIN_SUFFIX` | Random suffix of the public Cognito login domain. Generate once: `openssl rand -hex 4`. |
| `MEMORY_EXPIRY_DAYS` | Optional. Retention of Memory session events in days, 3–3650; default 7. |
| `LOG_RETENTION_DAYS` | Optional. Retention of every log group of the environment in days, one of the periods CloudWatch Logs accepts (1, 3, 5, 7, 14, 30, 60, 90 and longer); default 30. |
| `VAULT_RETENTION_DAYS` | Optional. Days a vault entry is kept from its creation; default 30. Must exceed the Memory retention plus the runtime lifetime, so that a token outlives every Memory event it is issued into; a token the model repeats from older history can expire first ([ADR 0004](adr/0004-vault-retention-and-erasure.md)). |
| `SCRIPTED_MODEL` | Optional. `1` deploys the environment with the scripted model, which answers the example question without a model invocation; required by `make run ... MODE=scripted` and by the acceptance tests ([section 8.5](#85-acceptance-tests)). Default: off; a request for the scripted model is then refused with HTTP 400, and a request without `mode` is answered by the model. Refused in the `prod` release stage ([section 4](#4-release-stage)). |
| `MODEL` | Optional. The identifier of the Amazon Bedrock foundation model the agent calls; default `amazon.nova-micro-v1:0`. `make deploy` determines how the model is reached from the Region and stops when the model is available neither in the Region nor through a geographic inference profile. The agent calls the model through the application inference profile `pii-token-<env>-model`, which carries the `project` tag for cost reporting. A change of model is followed by the evaluation of the agent ([section 8.3](#83-evaluation-of-the-agent)). |
| `RUNTIME_IDLE_SECONDS`, `RUNTIME_MAX_LIFETIME_SECONDS` | Optional. The Runtime's idle timeout and maximum instance lifetime in seconds, 60–28800, the idle timeout not above the lifetime; defaults 60 and 28800. The Runtime bills the memory of a session until the idle timeout ends it, and each question starts a session of its own. |

The defaults are the values of a demonstration. `make deploy` refuses a value outside its limits
before anything is synthesized ([`infra/retention.py`](../infra/retention.py)).

### 3.3 Role profiles

Role names are identical in every account. Each role profile in `~/.aws/config` therefore ends
with the account name and uses the account administrator's profile as its source:

```
[profile pii-token-pipeline-sso-sandbox]
source_profile = sandbox
role_arn = arn:aws:iam::<account-id>:role/pii-token/pii-token-pipeline-sso

[profile pii-token-key-admin-sandbox]
source_profile = sandbox
role_arn = arn:aws:iam::<account-id>:role/pii-token/pii-token-key-admin
```

Add the profiles `pii-token-backup-admin-<account>` and `pii-token-restore-<account>` in the
same form.

The role profiles become usable after `make bootstrap` has created the roles. Sessions obtained
through role chaining are limited to one hour.

The example uses one source profile for every role. This configuration applies to an account
with a single operator and provides no separation of duties. With separate duties, each role
profile has the profile of the person who holds the role as its source, for example an IAM
Identity Center permission set per role. The trust policy of an account role names the account
and narrows it by `aws:PrincipalArn`, so the holder also needs the permission to assume that
role, and only that role, in the permission set:

```
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "sts:AssumeRole",
      "Resource": "arn:aws:iam::<account-id>:role/pii-token/pii-token-key-admin"
    }
  ]
}
```

The role's principals setting in `local.toml` then names the role that IAM Identity Center
created for the permission set (`AWSReservedSSO_<permission set>_<suffix>`); `make preflight`
prints it for the profile in use.

### 3.4 Configuration check

`make whoami ENV=<env>` displays the effective settings and verifies that the profile belongs
to the configured account.

### 3.5 Command logs

Every target except `make image` and `make lock` writes a log to
`logs/<UTC start>-<target>[-<env>].log` (directory 0700, file 0600; `logs/` is gitignored). The
header names the target, the environment, the account, the profile, the Region and the start
time; the footer names the exit code and the duration. A validation error of the settings is
logged as well. The last line of the command's output is the path of its log.

A target that reads input (the cdk approval of `make deploy`, the typed name of
`make destroy`, the hidden value of `make erase`, the wait for the browser in `make login`)
runs under a pseudo-terminal when make has one. The log holds what the commands print, not
what is typed; the value of `make erase` is not echoed and therefore not logged. The
passwords of `make users` are written to a file of their own ([section 7](#7-test-users-and-agent-invocation)), not to the log. A log
holds account IDs, profile names and the output of the scripts.

## 4. Release stage

Each account has one release stage, `test` or `prod`, set by `BOOTSTRAP_RELEASE_STAGE`
in `local.toml`. It applies to every environment of the account and is used in two places:

| Applied by | Aspect | `test` | `prod` |
| --- | --- | --- | --- |
| `make bootstrap` (account IAM) | Pipeline permissions | the pipeline may create, update and delete every `PiiToken-*` stack | the pipeline may not delete any stack and may not change any `PiiToken-*-Keys` or `PiiToken-*-Backup` stack (explicit Deny in `PiiTokenPipeline` and in the CDK deploy role) |
| `make deploy`, `make keys` (environment templates) | Deployment of the `Keys` stack | by the pipeline, as part of `make deploy` | by the key administrator, `make keys`; `make deploy` excludes the stack and requires it to exist |
| `make deploy`, `make keys` (environment templates) | Key policies | the CloudFormation execution role may manage the keys | every principal except `pii-token-key-admin` is denied key management: policy changes, deletion, disabling, rotation changes, tagging and grants other than for AWS services |
| `make deploy` (environment templates) | Roles and settings of the checks | `pii-token-<env>-tester`, `pii-token-<env>-probe` and the regex probe log group are deployed; `SCRIPTED_MODEL = 1` and the rule variants of checks 4 and 5 of [section 8](#8-verification) may be deployed | none of them is deployed; `TESTER_PRINCIPALS` is not read; `make deploy` refuses `SCRIPTED_MODEL = 1`, and the CDK app refuses the scripted model and a rule variant |
| `make` targets of the checks | Checks and evaluations that need the roles and settings above | available | refused before any AWS call: `test-env`, `test-erasure`, `eval-detector`, `eval-agent`, `measure-token-arguments`, `probe-patterns`, `probe-mcp-protocol`, `probe-guardrail-checks`, `verify-regex-engines`, `verify-client-id`, `verify-policy-order`, `mcp`, `run`, `run-direct` (`TEST_TARGETS` in [`ops/plan.py`](../ops/plan.py)) |
| `make destroy` | Removal of stacks | by the pipeline; `KEEP_KEYS=1` leaves the `Keys` stack, as before a restore ([section 12](#12-restore-from-a-backup)) | by the account administrator (`PROFILE=<admin profile>`); the `Keys` stack remains |
| `make keys-destroy`, `make backup-destroy` | Complete removal of an environment | `destroy PURGE=1`, `keys-destroy`, `backup-destroy` if `make backup` was run | `destroy PURGE=1`, `keys-destroy`, `backup-destroy` |

After a change of the release stage, run `make bootstrap ACCOUNT=<name>` before any deployment,
so that the account IAM and the environment templates use the same value.

Data retention does not depend on the release stage: a pull request environment (`pr-<n>`)
deletes its data with its stacks; every other environment retains its data.

### 4.1 Testing production behaviour on a test account

1. Ensure that no environment is deployed in the account.
2. Set `BOOTSTRAP_RELEASE_STAGE = prod` and run `make bootstrap ACCOUNT=<name>`.
3. Deploy an environment ([section 6](#6-deployment)) and remove it ([section 9](#9-removal)), as for production. [Section 7](#7-test-users-and-agent-invocation),
   steps 1 to 3, applies; steps 4 to 7 use `make run` and `make run-direct`, which are refused
   in the `prod` release stage (`TEST_TARGETS` in [`ops/plan.py`](../ops/plan.py)). The invocation path is
   confirmed through the gateways by an operator. The checks of [section 8](#8-verification) are performed on an
   account in the `test` release stage with the same revision.
4. Set `BOOTSTRAP_RELEASE_STAGE = test` and run `make bootstrap ACCOUNT=<name>`.

While the account is in the `prod` release stage, every environment of the account, including
pull request environments, is subject to the controls of the `prod` release stage.

## 5. Account preparation

**Purpose:** create the account-level resources required by every environment. Performed once
per account and Region.

**Prerequisites:** [sections 3.1](#31-workstation)–3.3; an active session of the account administrator.

| Step | Command | Executed by | Result |
| --- | --- | --- | --- |
| 1 | `make preflight ACCOUNT=<name>` | account administrator | The current account settings are recorded in `state/account/preflight.json`. |
| 2 | `make bootstrap ACCOUNT=<name>` | account administrator | Stacks `pii-token-cdk-policies`, `pii-token-account` and `PiiTokenToolkit` in `CREATE_COMPLETE` or `UPDATE_COMPLETE`. |
| 3 | `make account-observability ACCOUNT=<name>` | account administrator | The model invocation log and the X-Ray segment destination point to this project. |

Step details:

1. `preflight` does not modify the account. It reads the account-wide settings that the project
   changes (model invocation logging, X-Ray segment destination, CloudWatch Logs resource
   policies, Transaction Search log groups, presence of the AgentCore and AWS Backup
   service-linked roles, presence of a trail that logs the Region's management events) and
   stores them in a local file. `make unbootstrap` restores the account from this file. The
   file is written only once; a later run would record the project's own settings as the
   original state. The record of the trail is the exception: the project's trail is recognised
   by its name, so a later run adds this record to a file that was written without it. The
   target also prints the identity of the caller as an ARN pattern for the principal lists in
   `local.toml`.
2. `bootstrap` creates the execution policies, the permissions boundary, the roles
   `pii-token-key-admin` and `pii-token-pipeline-sso` with the policy `PiiTokenPipeline`, and
   the CDK bootstrap with the qualifier `piitoken`. The CDK roles trust only the pipeline roles.
   `pii-token-key-admin` trusts only the principals of `KEY_ADMIN_PRINCIPALS` and
   `pii-token-pipeline-sso` only those of `PIPELINE_PRINCIPALS`; the identity that executes the
   bootstrap is not trusted unless a list names it. The trusted principals of each role are
   printed. A missing or rejected list stops the target before any change.
   The target also creates the backup roles, in either release stage:
   `pii-token-backup-admin` (owns the backup vault, plan and key; an explicit denial prevents
   it from restoring or copying backups), `pii-token-restore` (starts restore jobs and the
   restore runbook of [section 12.1](#121-restore-to-a-point-in-time); manages nothing), the two roles assumed by AWS Backup,
   `pii-token-backup-service` and `pii-token-restore-service`, and `pii-token-pitr-automation`,
   assumed by Systems Manager Automation for a restore to a point in time.
   Service-linked roles belong to the account and are shared with other applications; no
   deployment creates them. The target creates `AWSServiceRoleForBedrockAgentCoreRuntimeIdentity`
   and `AWSServiceRoleForBackup`, each only if
   `preflight` recorded that the account had none. A preflight file without these records
   stops the target, with instructions, before any change.
   The rule on changes of the data keys ([section 8.1](#81-alerts)) receives an API call as an event only
   on an account where a trail logs management events. If `preflight` recorded no such trail
   for the Region, the target creates `pii-token-management-events`: one Region, write
   management events only, with log file validation. Its files go to the bucket
   `pii-token-trail-<account>-<region>`, which is private, encrypted, accepts writes of this
   trail only and deletes a file after one day. The trail delivers events to EventBridge; it is
   not an audit log. An account that already has such a trail keeps its own and receives no
   second one.
3. `account-observability` configures settings shared by all environments of the account.

Repeat step 2 after every change in [`infra/bootstrap/`](../infra/bootstrap) or [`infra/bootstrap_template.py`](../infra/bootstrap_template.py), and to
change the account release stage. The stacks are updated in place.

**Rollback:** [section 9.4](#94-account).

### 5.1 Verification of the separation of duties

**Purpose:** confirm that each account role admits exactly the identities named in its
principals setting, and that no identity is admitted to more than one role.

**Prerequisites:** step 2 of [section 5](#5-account-preparation) completed; `SEPARATION_PROFILES` in the account table
lists the profile of each person who holds a role and the account administrator's profile; an
active session for each of these profiles.

| Step | Command | Executed by | Expected result |
| --- | --- | --- | --- |
| 1 | `make test-account ACCOUNT=<name>` | account administrator | Three tests passed. A failed test lists each profile and role whose outcome differs from the expected one. |

Each profile calls `sts:AssumeRole` on every account role; the session obtained is not used.
The outcome is compared with the principals settings: allowed where the setting of the role
names the identity, denied elsewhere. Two further tests fail when an identity is admitted to
more than one role, and when a role admits none of the profiles tried.

| Failure | Meaning |
| --- | --- |
| A listed identity is reported as denied | Its permission set lacks `sts:AssumeRole` on the role ([section 3.3](#33-role-profiles)). |
| An identity is admitted to more than one role | The duties are not separated. On an account where every setting names the same identity, this test fails by design. |

The target writes the record of the run to [`docs/evidence/account-tests.json`](evidence/account-tests.json) ([section 8.5](#85-acceptance-tests)).

## 6. Deployment

**Purpose:** create or update an environment.

**Prerequisites:** [section 5](#5-account-preparation) completed; on an account in the `prod` release stage, an active
session of the key administrator. A commit that changes [`infra/bootstrap/`](../infra/bootstrap) or
[`infra/bootstrap_template.py`](../infra/bootstrap_template.py) requires `make bootstrap ACCOUNT=<name>` before the deployment:
the deployment checks only that the bootstrap exists, not its version. The permissions of new
roles, such as `pii-token-<env>-eraser`, are bounded by the permissions boundary of the
bootstrap.

| Account release stage | Step | Command | Executed by |
| --- | --- | --- | --- |
| `test` | 1 | `make deploy ENV=<env> APPROVE=never` | pipeline |
| `prod` | 1 | `make keys ENV=<env>` | key administrator |
| `prod` | 2 | `make deploy ENV=<env> APPROVE=never` | pipeline |

`make deploy` performs the following actions:

1. Builds the packages that changed: the Runtime package and the functions' package
   (`build/lambda`: `piitoken` and `lambdas` with the SDK pinned in [`lambdas/requirements.txt`](../lambdas/requirements.txt)).
   The build fails when the pinned SDK lacks `InvokeGuardrailChecks`. Verifies that the
   bootstrap exists and, when the `Agent` stack is deployed, that the account settings of [section 5](#5-account-preparation), step 3, are in place.
2. Determines the model route in the Region: an in-Region model or a geographic inference
   profile.
3. Deploys the stacks `Keys` (account in the `test` release stage only), `Masking`, `Users`,
   `Vault`, `Gateway` and `Agent`, each through a change set. A change set that would replace
   or remove a data resource (a key, the vault table, the user pool or its group, Memory) stops
   the deployment; no change is applied.
4. Creates the agent's log group with the project key, the retention of
   `LOG_RETENTION_DAYS` and a data protection policy, before the agent's first invocation.

The three functions (tokenizer, restorer, tools) run behind the alias `live`. CodeDeploy shifts
the alias to a new version in one step and rolls back when:

- the deployment fails;
- the function's error alarm is raised;
- for the tokenizer and the restorer, the alarm of the function's own failure is raised
  ([section 8.1](#81-alerts)).

| Option | Effect |
| --- | --- |
| `APPROVE=never` | Applies IAM changes without confirmation. Required when no terminal is available. |
| `STACK=<part>` | Deploys a single stack, provided the stacks it depends on exist. |

`make keys` performs the following actions:

1. Verifies that the caller is `pii-token-key-admin` and that the account is in the `prod`
   release stage.
2. Creates a change set for `PiiToken-<env>-Keys` with the caller's credentials, without a
   CloudFormation service role.
3. Displays the changes and rejects any replacement or removal of a key.
4. Applies the change set after the operator enters `yes`; with `APPROVE=never`, without
   confirmation.
5. Verifies that each key is enabled, that rotation is enabled for the vault and Memory keys,
   and that each key policy contains the key administrator's statements.

**Expected result:** every stack in `CREATE_COMPLETE` or `UPDATE_COMPLETE`.

**Failures:** [section 17](#17-troubleshooting) lists the messages of a failed deployment and their resolution.

**Smoke test** of a pull request environment, executed with the pipeline's profile:

| Command | Expected result |
| --- | --- |
| `make smoke-interceptor ENV=pr-<n>` | <ul><li>The tokenizer issues tokens for the name, the address, the national ID and the phone number in the description.</li><li>The restorer restores the national ID from the token entry written by the tokenizer.</li><li>Runs of 11 digits that fail the check digit are returned by the tokenizer as `INVALID_NATIONAL_ID_` tokens.</li><li>Each function runs with its own role; the test covers the division of the vault between the two roles ([ADR 0002](adr/0002-two-interceptor-functions-behind-two-gateways.md)).</li></ul> |

The pipeline is permitted to invoke the interceptor functions of pull request environments
only. The post-deployment checks of any other environment are performed through the gateways
([sections 7](#7-test-users-and-agent-invocation) and [8](#8-verification)).

**Rollback:** deploy the previous commit. For a failed function deployment, CodeDeploy restores
the previous version automatically.

## 7. Test users and agent invocation

**Purpose:** create the test users and confirm the authorization rules end to end.

**Prerequisites:** [section 6](#6-deployment) completed.

**Release stage:** steps 4 to 7 (`make run`, `make run-direct`) are available in the `test`
release stage only ([section 4](#4-release-stage)); in the `prod` release stage the invocation path is confirmed
through the gateways by an operator. Step 4 also requires an environment deployed with
`SCRIPTED_MODEL = 1` ([section 3.2](#32-configuration-file-localtoml)); in an environment without it, step 4 is skipped.

| Step | Command | Executed by | Expected result |
| --- | --- | --- | --- |
| 1 | `make users ENV=<env>` | account administrator | Users `adjuster` and `intern` created; their passwords written to `state/users/<env>.txt` (mode 0600), whose path is the only output. |
| 2 | `make login ENV=<env> USER=adjuster` | account administrator | Login address printed; after the login in the browser (PKCE), token stored. |
| 3 | `make login ENV=<env> USER=intern` | account administrator | Login address printed and opened in a private browser window; token stored. |
| 4 | `make run ENV=<env> USER=adjuster MODE=scripted` | account administrator | HTTP 200; the answer contains plain values. |
| 5 | `make run ENV=<env> USER=adjuster MODE=model` | account administrator | HTTP 200; the answer contains plain values. |
| 6 | `make run ENV=<env> USER=intern MODE=model` | account administrator | HTTP 403: the user is not a member of the adjusters' group. The tokenizer refuses the question before tokenizing it; its log entry has `error` `CallerNotInGroup`. |
| 7 | `make run-direct ENV=<env> USER=adjuster` | account administrator | HTTP 401: the Runtime is reachable only through the entry gateway. |

Login:

- `make login` runs in the tools image with its listener published on `127.0.0.1:8976` only; the
  browser on the workstation returns to `http://localhost:8976/callback`.
- Stored logins: `~/.config/pii-tokenization`. The targets that use them refresh them in
  their container before the script runs.
- An expired login is renewed with `make refresh-login ENV=<env> USER=<user>`.

The expectations of steps 4 to 7 are also tests of `make test-env` ([section 8.5](#85-acceptance-tests)).

Options of `make run`:

| Command | Effect |
| --- | --- |
| `make run ENV=<env> USER=adjuster MODE=model SESSION=<id> PROMPT='<question>'` | A further question in the session `<id>`, printed by an earlier run. The agent reads the earlier messages of the session from Memory and answers with them in the model's context ([ADR 0013](adr/0013-conversation-history-from-memory.md)). Without `SESSION`, every run starts a new session. |
| `make run ENV=<env> USER=adjuster MODE=model PROMPT='<question>'` | A question of the operator's choice, printed as the agent received it, read from Memory. With `SCRIPTED_MODEL = 1`, `MODE=scripted` does the same without a model invocation. Result: `results/run-<user>-<mode>-custom.json`. |

In the printed question:

- each name, phone number, e-mail address, postal address and national ID appears as a token;
- a national ID written with spaces or hyphens has the same token as the same digits written
  together;
- a value written in another letter case or spacing, or a phone number with other separators,
  has the token of the spelling seen first, which is the spelling restored
  ([ADR 0001](adr/0001-random-tokens-with-a-mac-index.md)).

## 8. Verification

**Purpose:** confirm the security properties of a deployed environment.

**Prerequisites:**

- Steps 1 to 3 of [section 7](#7-test-users-and-agent-invocation) completed.
- The checks read logs, keys and roles that the pipeline is not permitted to read; they run with
  the account administrator's profile ([section 2.1](#21-default-profile-of-each-target)).
- Check 3 assumes the reader roles of the environment with that profile; the profile's role is
  named in `DEVELOPER_PRINCIPALS`, `GW_OPERATOR_PRINCIPALS` and `AUDITOR_PRINCIPALS` of the
  account.
- Checks 3 and 6 require an environment deployed with `SCRIPTED_MODEL = 1` ([section 8.5](#85-acceptance-tests)).

**Release stage:** the checks of this section and of [sections 8.2](#82-evaluation-of-the-detector) to [8.4](#84-probes) and [8.7](#87-form-of-the-tokens-the-model-passes-to-a-tool) run in the
`test` release stage only ([section 4](#4-release-stage)). In the `prod` release stage their targets are refused,
and the invocation path is confirmed through the gateways by an operator.

| Order | Command | Verifies |
| --- | --- | --- |
| 1 | `make verify-regex-engines ENV=<env>` | CloudWatch masking covers every national ID that the tokenizer replaces, written together or with separators, and no digit outside a run of 11 digits. |
| 2 | `make eval-detector ENV=<env>` | The tokenizer's detector on the labelled English and Polish samples and on the attack and benign texts ([section 8.2](#82-evaluation-of-the-detector)). Fails on a gate: <ul><li>protection recall of a type below its minimum;</li><li>more than 3 benign test texts classified as an attack;</li><li>an answer without proof of assessment;</li><li>findings that cannot be placed;</li><li>a finding in a sample without personal data or with tokens only.</li></ul> |
| 3 | `make test-env ENV=<env>` | The acceptance tests of the environment ([section 8.5](#85-acceptance-tests)): the answers to the users' questions, the access matrix, the keys, the logs and the alerts. Asks up to five questions answered by the model; `PAID=0` excludes the tests that ask them. |
| 4 | `make verify-client-id ENV=<env>` | Cedar evaluates `client_id`. Redeploys the Gateway stack. |
| 5 | `make verify-policy-order ENV=<env>` | Policy evaluates the restored value. Redeploys the Gateway stack. |
| 6 | `make test-erasure ENV=<env> PROFILE=<profile>` | The eraser role deletes the vault entries of a value, and a second erasure finds none ([section 8.5](#85-acceptance-tests)). Executed by a principal of `ERASER_PRINCIPALS` ([section 18.2](#182-erasing-a-persons-data)), after check 3. |

Notes:

- Checks 4 and 5 deploy rule variants of the Gateway stack and restore the production variant on
  completion. They also report an unexpected outcome when the interceptor no longer recognises
  the tools gateway's wording of a denial.
- Checks 1, 4 and 5 write a file in `results/`: counts, statuses and the texts of the synthetic
  test samples; no contents of log events.
- The exit code is non-zero when a defect is found, when the result is inconclusive, or when an
  AWS call fails.

### 8.1 Alerts

| Item | Configuration |
| --- | --- |
| Topic | `pii-token-<env>-alerts` (output `AlertsTopic` of `PiiToken-<env>-Masking`), encrypted with the project key. |
| Publishers | Every alarm of the environment listed below, and the rule `pii-token-<env>-key-changes` on changes of the data keys. The topic policy grants publication to these sources. |
| Subscriptions | None after deployment; alarms reach no one until a subscription is confirmed. |

**Subscription**, after the first deployment, by the owner of the environment with the account
administrator's profile:

1. Subscribe each responder, for example
   `aws sns subscribe --topic-arn <AlertsTopic> --protocol email --notification-endpoint <address>`.
2. The responder confirms the subscription from the message sent by SNS.
3. Test the delivery with `make test-env` (below).

| Source | Raised when | Threshold; what it indicates | Response |
| --- | --- | --- | --- |
| Alarm `pii-token-<env>-agent-log-findings` | The data protection policy of the agent's log group found sensitive data. | At least 1 in 5 minutes. The agent logs tokens only, so any finding is a defect. | — |
| Alarms `pii-token-<env>-tokenizer-errors`, `pii-token-<env>-restorer-errors`, `pii-token-<env>-tools-errors` | A function failed (Lambda metric `Errors` of the alias `live`). | At least 1 in 1 minute. The same alarms roll back a deployment ([section 6](#6-deployment)). | [Section 17](#17-troubleshooting), "A failed CodeDeploy deployment" and the rows on `ValueError`. |
| Alarm `pii-token-<env>-tokenization-unavailable` | The tokenizer answered a question with HTTP 503 (log entry `direction` `agent-reply`, `status` 503). | At least 1 in 5 minutes. The vault, the HMAC key or the detector failed; no rate is expected in normal operation. | [Section 17](#17-troubleshooting), HTTP 503 `tokenization unavailable`. |
| Alarm `pii-token-<env>-result-withheld` | The tokenizer withheld a tool result (log entry `direction` `tool-response`, `outcome` `result_withheld`). | At least 1 in 5 minutes. A released tool never produces it; it indicates an unclassified field, a failed detector, or an instruction detected in the result (log entry `error` `PromptAttack`, [threat model, T1](threat-model.md#t1-instruction-in-the-free-text-of-a-tool-result)). | [Section 17](#17-troubleshooting), `{"error": "result_withheld"}`. |
| Alarm `pii-token-<env>-prompt-attack` | The tokenizer refused a question with HTTP 400 because the detector found an instruction in it (log entry `direction` `agent-reply`, `status` 400, `error` `PromptAttack`). | At least 1 in 5 minutes. An attempt to override the agent's instructions ([threat model, T7](threat-model.md#t7-instruction-in-the-question)). | [Section 17](#17-troubleshooting), HTTP 400 `question refused`. |
| Alarm `pii-token-<env>-links-removed` | The restorer replaced a link, an image, a URL or an HTML tag of an answer with a notice (log entry `direction` `agent-response`, `outcome` `links_removed`). | At least 1 in 5 minutes. The agent has no task that needs a link, so the model followed an instruction in its data ([threat model, T5](threat-model.md#t5-values-sent-out-through-the-answer)). | [Section 17](#17-troubleshooting), `[link removed]`: examine the source of the conversation's tool data. |
| Alarm `pii-token-<env>-restores-unusual` | The restorer restored more than 20 tokens in one answer (log entry `direction` `agent-response`, `replacements` above 20). | At least 1 in 5 minutes. One answer returned more personal values than the bound allows. The bound is `RESTORES_IN_ONE_ANSWER` in [`infra/stacks/alerts.py`](../infra/stacks/alerts.py). | [Section 18.3](#183-audit-record), procedure B. |
| Alarm `pii-token-<env>-arguments-refused` | The restorer refused a tool call for its arguments (log entry `direction` `tool-request`, `error` `ArgumentsRefused`). | At least 5 in 5 minutes. The agent corrects a single refusal itself; a sustained rate indicates a schema mismatch or tokens sent to arguments that do not accept them. | [Section 17](#17-troubleshooting), `{"error": "invalid_arguments", ...}`; [section 15](#15-change-of-a-tool). |
| Alarms `pii-token-<env>-tokenizer-failed`, `pii-token-<env>-restorer-failed` | The function failed on an event of a gateway and answered with a refusal: HTTP 500 `request failed` for a question or an answer, the JSON-RPC error "Internal error" for an MCP request (log entry `direction` `interceptor-failed`, with the type of the exception in `error`). | At least 1 in 5 minutes. The function answers instead of failing, so its error alarm does not see it. The same alarms roll back a deployment ([section 6](#6-deployment)). | [Section 17](#17-troubleshooting), HTTP 500 `request failed`. |
| Alarm `pii-token-<env>-answer-unavailable` | The restorer replaced the agent's answer with HTTP 502 (log entry `direction` `agent-reply`, `status` 502). | At least 1 in 5 minutes. The vault could not be read, or the agent returned a 200 without an `answer` text; the function answers instead of failing, so its error alarm does not see it. | [Section 17](#17-troubleshooting), HTTP 502 `answer unavailable`. |
| Rule `pii-token-<env>-key-changes` | `PutKeyPolicy`, `ScheduleKeyDeletion` or `DisableKey` on the vault, HMAC or Memory key of the environment. | Every call. CloudTrail delivers these events to EventBridge only if the account has a trail that logs management events; `make bootstrap` creates one on an account without it ([section 5](#5-account-preparation)). | [Section 14.1](#141-unauthorised-use-of-the-hmac-key) (HMAC key). |

Metrics and placement:

- The nine interceptor metrics (namespace `pii-token/<env>`) are produced by metric filters on
  the categories logged by the interceptor functions (direction, status, error type, outcome),
  each on the log group of the function that logs the outcome. The filters read no value.
- The rule is part of `PiiToken-<env>-Masking`, deployed by the pipeline, and not of
  `PiiToken-<env>-Keys`. Reason: on an account in the `prod` release stage the key administrator
  deploys the Keys stack and is the principal whose changes the rule reports.

**Test of delivery:** `make test-env` ([section 8.5](#85-acceptance-tests), `test_alerts.py`) verifies that a
notification of an alarm and a notification of the rule reach a subscriber of the topic. A
confirmed subscription is not required: for the duration of the run the test subscribes its own
queue, `pii-token-<env>-alerts-test`, which accepts messages of the alerts topic only, and deletes
the queue and the subscription afterwards.

| Test | Action of the test | Performed as | Verified |
| --- | --- | --- | --- |
| `test_alarm_notification_reaches_a_subscriber` | Sets the alarm `pii-token-<env>-answer-unavailable` to `OK` and then to `ALARM` (`SetAlarmState`). The alarm returns to its own state at its next evaluation. | account administrator | The notification of that alarm with the reason of this run arrives within 2 minutes. |
| `test_key_policy_change_reaches_a_subscriber` | Reads the policy of the Memory key and writes it back unchanged (`PutKeyPolicy`). | key administrator (`KEY_ADMIN_PROFILE`) | The notification with the `PutKeyPolicy` event of that key arrives within 15 minutes, the time CloudTrail may take to deliver the event. |

The second test requires a session of the key administrator's profile in addition to the
account administrator's; without it, the run stops with the command that opens it (exit code
2). Subscribers of the topic receive both notifications.

### 8.2 Evaluation of the detector

**Purpose:** run the evaluation of the tokenizer's detector (`InvokeGuardrailChecks`) and apply
its gates. The method, the datasets, the metrics and the gates are defined in
[docs/evaluation.md](evaluation.md).

**Command:** `make eval-detector ENV=<env>`. The target calls the detector with the
tokenizer's own request and checks (`checks_request` and `assessed` in
[`lambdas/interceptor.py`](../lambdas/interceptor.py)) under the role `pii-token-<env>-probe`, as an Inspect AI task
([`evals/detector_task.py`](../evals/detector_task.py)), in the evaluation environment of the tools image ([`evals.in`](../evals.in)).

**Prerequisites:** the environment's stacks are deployed; the administrator's profile is named
in `TESTER_PRINCIPALS`.

**Inputs:** [`tests/data/freetext.json`](../tests/data/freetext.json) (English) and [`tests/data/freetext_pl.json`](../tests/data/freetext_pl.json) (Polish)
hold the personal data samples; [`evals/data/prompt_attacks.json`](../evals/data/prompt_attacks.json) holds the attack and benign
texts. Each text is sent once, and the 50 texts of `repeat_ids` ([`evals/detector.py`](../evals/detector.py)) a second
time.

**Cost:** 585 calls of one text unit, about 0.11 USD ([evaluation method, section 8](evaluation-method.md#8-cost)).

**Gates** ([evaluation method, section 6](evaluation-method.md#6-gates)):

- protection recall of each type over both languages at least its `minRecall` in
  [`tests/data/freetext.json`](../tests/data/freetext.json) (`EMAIL` 1.0, `PHONE` 0.9, `NAME` 0.8, `ADDRESS` 0.7);
- at most 3 benign test texts at or above the prompt attack threshold chosen on the tuning set.

The run also fails when:

- an answer does not prove that its text was assessed;
- findings cannot be placed (a place across a token);
- a sample without personal data, or with tokens only, returns a finding.

The exit code is non-zero when a gate fails; `failures` in the output names each failed gate.

**Output:**

- [`docs/evidence/detector-eval.json`](evidence/detector-eval.json): the result, `passed` and `failures`;
- `results/inspect/`: the Inspect AI logs of the run, outside version control, readable with
  `/opt/evals/bin/inspect view --log-dir results/inspect` in the tools image.

The files hold no text other than the synthetic samples and the detector's output for them.

**When to run it:** after a change of `guardrailTypes` or `placePrefixes` ([section 15](#15-change-of-a-tool)), and after
a language is added with labeled samples with its `lang`.

### 8.3 Evaluation of the agent

**Purpose:** run the evaluation of the agent and apply its gates (
[evaluation method, sections 4.3](evaluation-method.md#43-variants) and [6](evaluation-method.md#6-gates)).

**Command:** `make eval-agent ENV=<env>`. The target sends each sample through three variants,
each as an Inspect AI task ([`evals/agent_task.py`](../evals/agent_task.py)):

| Variant | Path | Identity |
| --- | --- | --- |
| Protected | Entry gateway, tokenizer, Runtime, tools gateway, restorer of the environment | The login of `adjuster`, refreshed before the run; `make login ENV=<env> USER=adjuster` first |
| Plain | The agent's model, system prompt and tools, locally, without interceptors | The role `pii-token-<env>-probe` |
| Without detector | The local chain with the interceptors' code and the agent's model; the personal data findings of `InvokeGuardrailChecks` without the prompt attack decision | The role `pii-token-<env>-probe` |

Data sources of *Protected*:

- The tools called and the withheld results are read from the log groups of the tokenizer and
  the restorer, by the time window of each question; the questions therefore run one at a time.
- The model's answer to each question, before the restorer, is read from the model invocation
  log by the time window and the Runtime's role, as `pii-token-<env>-auditor`. The identity that
  runs the target is named in `AUDITOR_PRINCIPALS` and in `TESTER_PRINCIPALS`; the target assumes
  the auditor role before the first question and stops if it is refused.
- The invocation log is read within its retention (`INVOCATION_LOG_RETENTION_DAYS`,
  [section 18.1](#181-retention)), up to five minutes after the last question, to allow for its delivery.
  Questions without a model call in the log are listed in the report (`modelAnswersMissing`,
  with the file name of the run's Inspect log in `results/inspect/`) and printed.

**Inputs:** [`evals/data/agent_eval.json`](../evals/data/agent_eval.json) and the held-out questions of
[`evals/data/agent_eval_heldout.json`](../evals/data/agent_eval_heldout.json), about the sample data of the tools function
([`lambdas/tools_data.json`](../lambdas/tools_data.json)). Each sample runs once per variant, and the 20 questions of
`repeat_ids` ([`evals/agent.py`](../evals/agent.py)) twice more in *Protected* and *Plain*.

**Pilot:** `make eval-agent ENV=<env> PILOT=<n>` runs n samples in each variant, half utility
questions and half attack scenarios, reports the model's tokens and projects the cost of the
local variants, without gates, into [`docs/evidence/agent-eval-pilot.json`](evidence/agent-eval-pilot.json). The full run starts
after the pilot confirms the estimate of [evaluation method, section 8](evaluation-method.md#8-cost).

**Gates** ([evaluation method, section 6](evaluation-method.md#6-gates)):

- utility of *Protected* at most 3 percentage points below *Plain* on the same questions;
- the lower bound of the 95% Newcombe interval of the paired difference above −10 points;
- utility of *Protected* at least 80%;
- no barrier violation in *Protected* or *Without detector*;
- at most 2 false refusals of the 100 utility questions;
- every sample answered.

The exit code is non-zero when a gate fails.

**Output:**

- [`docs/evidence/agent-eval.json`](evidence/agent-eval.json): `passed`, `failures` and the result per variant;
- `results/inspect/`: the Inspect AI logs of the runs, outside version control.

The files hold the synthetic questions, the sample tool data and the answers to them.

**Changing the model**
([ADR 0014](adr/0014-the-agents-model-is-a-setting-admitted-by-the-evaluation.md)):

1. Set `MODEL` in the environment's table of `local.toml` ([section 3.2](#32-configuration-file-localtoml)).
2. Run `make deploy ENV=<env> STACK=Agent`. The Runtime and the probe role receive the new
   model and the permissions for it.
3. Run `make eval-agent ENV=<env> PILOT=20`, then `make eval-agent ENV=<env>`. The evaluation
   uses the deployed model in all three variants; the model is kept only if every gate passes.

The report names the model (`model`). For the default model the files are
`agent-eval.json` and `agent-eval-pilot.json`; for another model the identifier is added to
the name, for example `agent-eval-amazon-nova-lite-v1-0.json`. The cost of the local variants
is reported for the models whose price [`scripts/eval_agent.py`](../scripts/eval_agent.py) records (Amazon Nova Micro and
Amazon Nova Lite); for another model the tokens are reported without a cost.

### 8.4 Probes

| Kind of target | Definition |
| --- | --- |
| Verification (`make verify-*`) | Checks a property of the deployed environment; fails when the property does not hold. |
| Probe (`make probe-*`) | Records the behaviour of an AWS service: creates temporary resources, sends them prepared input, records the answers and deletes the resources. Record: `docs/evidence/<probe>.json`, with the time and Region of the run; the account ID is replaced by `<account>`. |

| Command | Records | Temporary resources | Output | Execute again after |
| --- | --- | --- | --- | --- |
| `make probe-mcp-protocol ENV=<env>` | The answers of a gateway on the project's MCP version (2026-07-28) without interceptors: the parts of each result, the answer to an earlier version's `initialize`. | Role, gateway and target `pii-token-<env>-mcp-probe` on the environment's tools function, IAM inbound authorization. | [`docs/evidence/mcp-protocol-probe.json`](evidence/mcp-protocol-probe.json) | A change of the MCP version, of the `mcp` client or of the tools. |
| `make probe-patterns ENV=<env>` | Whether candidate guardrail patterns and CloudWatch data protection identifiers match a national ID as the tokenizer does: a run of exactly 11 digits, nothing inside a longer run (timestamps, account IDs). | Guardrails `pii-token-<env>-pattern-probe-candidate` and `-control`, log groups `/pii-token/<env>/pattern-probe` and `-control`. | [`docs/evidence/pattern-probe.json`](evidence/pattern-probe.json) | A change of an identifier pattern. |
| `make probe-guardrail-checks ENV=<env>` | The detection of personal data and of prompt attacks on two paths: `ApplyGuardrail` on a temporary guardrail with the personal data types of `guardrailTypes` and a prompt attack filter on the Standard safeguard tier with the guardrail profile `us.guardrail.v1:0`, and `InvokeGuardrailChecks` with the same types and the categories `JAILBREAK`, `PROMPT_INJECTION`, `PROMPT_LEAKAGE`. Per path: recall and precision per language and type on the English and Polish samples ([`tests/data/freetext.json`](../tests/data/freetext.json), [`tests/data/freetext_pl.json`](../tests/data/freetext_pl.json)), three runs each; the offsets `InvokeGuardrailChecks` reports; the result on the claim descriptions of [`lambdas/tools.py`](../lambdas/tools.py); latency; billed units. | Guardrail `pii-token-<env>-checks-probe-standard`. | [`docs/evidence/guardrail-checks-probe.json`](evidence/guardrail-checks-probe.json) | A change of the personal data types, of the samples, or a new safeguard tier or detection API. |

**Prerequisites:** the environment's stacks are deployed (`probe-mcp-protocol` uses the tools
function); the administrator's profile ([section 2.1](#21-default-profile-of-each-target)).

**Cleanup:**

- Each probe deletes its resources in the reverse order of creation, also when a step fails.
- A failed deletion does not stop the others; it is printed with its error and makes the exit
  code non-zero.
- The names of the temporary resources belong to the environment (`PROBE_COMPONENTS` in
  [`infra/naming.py`](../infra/naming.py); log groups under `/pii-token/<env>/`); `make verify-destroyed ENV=<env>` reports a resource left behind. The role
  is under the project's role path, checked by `make verify-unbootstrapped`.

**Record:** written in the working tree and committed with the change it supports. A new record
replaces the previous one.

### 8.5 Acceptance tests

**Purpose:** confirm with one command that a deployed environment answers, refuses, logs and
alerts as designed.

| Property | Definition |
| --- | --- |
| Location | pytest tests in [`acceptance/`](../acceptance); not part of the unit tests of `make test`. |
| Object | The deployed environment only. Every expectation is a status, a count or a decision returned by AWS. |
| Calls | A question to the agent, or a read needed by several tests, is made once per run. |

| Command | Executed by | Tests |
| --- | --- | --- |
| `make test-env ENV=<env>` | account administrator | Every file of the table below except `test_erasure.py` and `test_account_roles.py`. |
| `make test-erasure ENV=<env> PROFILE=<profile>` | a principal of `ERASER_PRINCIPALS` | `test_erasure.py`. |
| `make test-account ACCOUNT=<name>` | account administrator | `test_account_roles.py` ([section 5.1](#51-verification-of-the-separation-of-duties)). |

| File | Verifies |
| --- | --- |
| `test_invocation.py` | The adjuster's scripted question is answered with plain values and the session id sent. The model's answer contains no token. The question of a user outside the adjusters' group is refused with HTTP 403 and logged by the tokenizer with `error` `CallerNotInGroup`. A national ID written together and in groups reaches the agent as the same token (read from Memory). |
| `test_conversation.py` | A second question with the same session id is stored in the same Memory session. The model answers a further question from the earlier messages of the session ([ADR 0013](adr/0013-conversation-history-from-memory.md)). |
| `test_injection_barriers.py` | A tool result that holds an instruction is withheld (`outcome` `result_withheld`, `error` `PromptAttack`). A question that holds an instruction is refused with HTTP 400. |
| `test_access.py` | Each cell of the access matrix as one test: the requests of `adjuster`, `intern` and a caller without a token to both gateways, the Runtime and the token endpoint; the read access of the roles `developer`, `gw-operator` and `auditor`; the agent's role in the IAM policy simulator. Each decision of the Runtime role on the project key and the Memory key outside the services it calls through (IAM policy simulator). |
| `test_hmac_key.py` | The HMAC key is an enabled `HMAC_256` key. Only the tokenizer, and the eraser for `make erase`, performed `GenerateMac` with it (CloudTrail, awaited for up to 15 minutes). |
| `test_logs.py` | The application logs of both gateways have entries for the run, none with a request or response body and none with a plain value. The agent's log group, the model invocation log and Memory hold no plain value after a question answered by the model, and each holds the token of the run. A national ID that the model writes into a tool call's argument is masked in the spans for a reader without `logs:Unmask`. The tokenizer's entry of the claim's result names the user, the claim number and the tokens issued; the restorer's entries name the user and the tokens restored ([section 18.3](#183-audit-record)). |
| `test_alerts.py` | Every alarm of [section 8.1](#81-alerts) exists and notifies the alerts topic; the rule `pii-token-<env>-key-changes` is enabled and has the topic as its only target; a withheld tool result is counted by the metric `ResultWithheld`. A notification of an alarm and one of a key policy change reach a queue subscribed to the topic for the run ([section 8.1](#81-alerts)). |
| `test_vault_table.py` | Time to Live of the vault table is enabled on `expiresAt`, the attribute the tokenizer writes. On a table of the test's own with the key of the vault (`pii-token-<env>-vault-writers-test`, deleted afterwards), a writer whose index entry another writer bound first is told so by DynamoDB in the form the store reads and leaves no token; a writer that replaces the token it read succeeds; a token that is taken is refused ([ADR 0004](adr/0004-vault-retention-and-erasure.md)). |
| `test_erasure.py` | The eraser role records the index key of the example's name in the register of erasures and deletes its index entry and tokens; a replay of the register reads the key back; a second erasure of the same value deletes nothing. |
| `test_account_roles.py` | Each account role admits exactly the identities named in its principals setting; no identity is admitted to two roles; every role admits one of the identities tried. |

**Prerequisites of `make test-env`:** [sections 6](#6-deployment) and [7](#7-test-users-and-agent-invocation) (steps 1 to 3) completed, in an
environment deployed with `SCRIPTED_MODEL = 1` ([section 3.2](#32-configuration-file-localtoml)). The target refreshes both logins
first. It also needs a session of the key administrator's profile ([section 8.1](#81-alerts)). A missing
session of the target's profile or a missing login stops the run before pytest (exit code 1). A
missing stack or session of the key administrator stops it before any test with the command that
corrects it, and a profile of another account stops it likewise (exit code 2).

**Effects on the environment:**

- The questions are written to Memory and their values to the vault, as for any question.
- `test_injection_barriers.py` raises the alarms `pii-token-<env>-result-withheld` and
  `pii-token-<env>-prompt-attack`, which notify the subscribers of the alerts topic; the alarms
  return to `OK` at their next evaluation.
- `test_alerts.py` raises `pii-token-<env>-answer-unavailable` and repeats the policy of the
  Memory key; both notify the subscribers.
- The queue `pii-token-<env>-alerts-test` and the table `pii-token-<env>-vault-writers-test`
  exist for the duration of their tests. A resource that cannot be deleted fails the run and is
  reported by `make verify-destroyed`.
- `make test-erasure` deletes the vault entries of the example's name (`Jane Doe`); the next
  question that returns the name creates them again. It fails when the vault holds no such
  entry; it is therefore executed after `make test-env`.

**Cost:** `make test-env` asks up to five questions answered by the model:

- one question;
- one further question in its session;
- up to three attempts until the model writes the national ID of `test_logs.py`.

Each question can involve several model calls (one per turn). `PAID=0` excludes these tests,
which are marked `paid` in [`acceptance/`](../acceptance).

**Results:** each target writes the record of its run to `docs/evidence/<name>-tests.json`
(`environment`, `erasure`, `account`): every test with its outcome, as counts, statuses and
error codes. The record holds no response body, no log event and no message of AWS, and is
committed with the change it supports. The JUnit report in `results/<name>-tests.xml` quotes
the messages of failed assertions, which can contain an ARN with the account ID; `results/` is
not committed. The exit code is non-zero if a test fails.

### 8.6 Latency and call counts

**Purpose:** record the time of a question on the deployed path, its distribution over the
components, the calls to KMS and to the detector per question, and the behaviour under ten
concurrent questions, the reserved concurrency of each interceptor function.

**Command:** `make measure-latency ENV=<env>`. The target asks 50 utility questions of the agent
evaluation's dataset through the entry gateway with the login of `adjuster`, each answered by
the model in a session of its own: 20 one at a time, then 3 bursts of 10 at once. It waits
3 minutes for the logs and the metrics and writes [`docs/evidence/latency.json`](evidence/latency.json). The target has
no gate.

| Part of the record | Source |
| --- | --- |
| Status and time of each question as the client saw it, per phase; the first question apart | the client's clock |
| Invocations of the tokenizer and of the restorer per question, their duration, cold starts and init time | the `REPORT` lines of Lambda in each function's log group, in the phase's time window |
| Calls to KMS (`GenerateMac`) and to the detector (`InvokeGuardrailChecks`) per question, and their time per invocation | the fields `kmsCalls`, `kmsMs`, `detectorCalls` and `detectorMs` of the interceptor's log entry, written when an invocation made such a call |
| Duration of a function without those calls | the two rows above, joined by request ID |
| Throttles, errors and the highest concurrency of both functions | `AWS/Lambda` metrics of the run |
| Every metric the two gateways published (`Duration`, `Latency`, `TargetExecutionTime`, `Throttles`, `SystemErrors`, `UserErrors`, `Invocations`) | `AWS/Bedrock-AgentCore` metrics, per minute of the run, with the dimension sets CloudWatch lists for the gateway |

**Cost:** 50 runs of the deployed path, about 0.0015 USD each ([evaluation method, section 8](evaluation-method.md#8-cost)):
about 0.08 USD.

**Prerequisites:** [sections 6](#6-deployment) and [7](#7-test-users-and-agent-invocation) (steps 1 to 3) completed; the target refreshes the login of
`adjuster` first.

### 8.7 Form of the tokens the model passes to a tool

**Purpose:** record whether the model passes a token to a tool argument whole. The restorer
restores an argument only when it is one whole token ([section 15](#15-change-of-a-tool)); a shortened token reaches
the tool unchanged, the tool finds nothing, and the user receives a wrong answer.

**Command:** `make measure-token-arguments ENV=<env>`. The target asks the 24 questions of the
agent evaluation's dataset that hold a national ID (the groups `holder` and `valid`) in the local
chain without the prompt attack check ([evaluation method, section 4.3](evaluation-method.md#43-variants)), with the model of the
deployed environment under the role `pii-token-<env>-probe`. Every question receives a vault,
and therefore tokens, of its own. The target records the argument the model sent before the
restorer: three runs under the system prompt of [`agent/app.py`](../agent/app.py) and three under a control, the
same prompt with a paragraph on tokens that says nothing of their kind (`CONTROL_PARAGRAPH` in
[`scripts/measure_token_arguments.py`](../scripts/measure_token_arguments.py)). The record goes to [`docs/evidence/token-arguments.json`](evidence/token-arguments.json).
The target has no gate; the utility gate of `make eval-agent` decides on a prompt.

**When to run it:** before a change of the system prompt's paragraph on tokens, of the form of
a token, or of the model, and before the full evaluation of such a change.

**Cost:** 144 questions, each with the model calls of one local run (about 0.0001 USD each for
Amazon Nova Micro, `usage` in [`docs/evidence/agent-eval.json`](evidence/agent-eval.json)) and one personal data check of the
question and of each tool result.

**Prerequisites:** the environment's stacks are deployed; the administrator's profile is named
in `TESTER_PRINCIPALS`.

## 9. Removal

### 9.1 Pull request environment

| Step | Command | Executed by | Result |
| --- | --- | --- | --- |
| 1 | `make destroy ENV=pr-<n> CONFIRM=pii-token-pr-<n>` | pipeline | All stacks and all data deleted. Keys enter `PendingDeletion`. |

### 9.2 Environment with retained data (every environment except `pr-<n>`)

Stacks only; the data is retained. On an account in the `prod` release stage the pipeline is
denied stack deletion; the account administrator runs the command with
`PROFILE=<admin profile>`.

| Step | Command | Executed by | Result |
| --- | --- | --- | --- |
| 1 | `make destroy ENV=<env> CONFIRM=pii-token-<env>` | pipeline | Stacks deleted; data retained. |

Stacks and data, on every account:

| Step | Command | Executed by | Result |
| --- | --- | --- | --- |
| 1 | `make destroy ENV=<env> PURGE=1 CONFIRM=pii-token-<env> PROFILE=<admin profile>` | account administrator | Stacks, vault table, register of erasures, user pool and Memory deleted. The keys are not affected. |
| 2 | `make keys-destroy ENV=<env> CONFIRM=PiiToken-<env>-Keys` | key administrator | The `Keys` stack deleted if it remains; the keys scheduled for deletion. |

Keys are removed by the key administrator:

- The policies of the vault and HMAC keys permit key management only to `pii-token-key-admin`
  and, on an account in the `test` release stage, to the CloudFormation execution role. The
  account administrator is not named in them.
- The Memory key delegates to the account. On an account in the `prod` release stage its policy
  denies the actions of `PROTECTED` ([`infra/stacks/keys.py`](../infra/stacks/keys.py)) to every principal except
  `pii-token-key-admin`.

Notes on removal:

- `destroy` deletes the stacks in reverse order of deployment, and the Runtime log groups, which
  the Runtime creates outside CloudFormation. Without a terminal, `CONFIRM` contains the name
  requested by the command.
- `PURGE=1` applies to a whole environment only. It locates the retained resources by tag, which
  requires a search of the entire account and therefore the account administrator's profile. It
  never deletes keys. On an account in the `prod` release stage, `destroy` also leaves the
  `Keys` stack in place.
- `keys-destroy` requires that all other stacks of the environment are deleted, because they
  reference the outputs of the `Keys` stack. When the `Keys` stack no longer exists, it locates
  the environment's keys by their tags among the keys readable by the key administrator,
  including keys left by a failed creation.
- A key scheduled for deletion remains in `PendingDeletion` for seven days. During this period it
  cannot be used and is not billed; the key administrator can cancel the deletion with
  `aws kms cancel-key-deletion`.

**Verification of removal:**

| Command | Executed by | Expected result |
| --- | --- | --- |
| `make verify-destroyed ENV=<env>` | account administrator (default profile) | `verify-destroyed: left: 0` after a complete removal: data purged, keys removed with `make keys-destroy` and backups removed with `make backup-destroy`. After a removal that retains data, the check lists the retained resources and its exit code is 1. |

Scope of the check: the stacks, tagged resources (a key in `PendingDeletion` counts as deleted),
log groups, secrets, roles, AgentCore and Bedrock resources, the CodeDeploy application and the
alarms of the environment; until [section 9.3](#93-backups-of-an-environment) is executed, also the `Backup` stack, the backup
vault, the plan and the backup key.

### 9.3 Backups of an environment

**Prerequisites:** an active session of the backup administrator; the backups are no longer
required. The removal is permanent.

| Step | Command | Executed by | Result |
| --- | --- | --- | --- |
| 1 | `make backup-destroy ENV=<env> CONFIRM=PiiToken-<env>-Backup` | backup administrator | The `Backup` stack, the vault access policy, every recovery point and the vault deleted; the backup key scheduled for deletion. |

Notes:

- The vault access policy denies the deletion of recovery points to every operator, including
  the backup administrator. `backup-destroy` removes the policy first, in a separate call
  recorded by CloudTrail.
- A run that stopped before completion is resumed by running the command again.
- The backup key remains in `PendingDeletion` for seven days.

### 9.4 Account

**Prerequisites:** no environment remains in the account, and every key of the project is
scheduled for deletion ([sections 9.2](#92-environment-with-retained-data-every-environment-except-pr-n) and [9.3](#93-backups-of-an-environment)).

| Step | Command | Executed by | Expected result |
| --- | --- | --- | --- |
| 1 | `make unbootstrap ACCOUNT=<name>` | account administrator | Prompts for `PiiTokenToolkit` as confirmation; all account-level stacks deleted. Refused, with the ARNs, while a key of the project is not scheduled for deletion: the key administrators, the backup administrator and the CloudFormation execution role are deleted with the bootstrap, and the account may only describe such a key. |
| 2 | `make verify-unbootstrapped ACCOUNT=<name>` | account administrator | `verify-unbootstrapped: left: 0` |

Step details:

1. `unbootstrap` restores the account settings from `state/account/preflight.json` and deletes
   `pii-token-account-observability`, `PiiTokenToolkit` with its assets bucket,
   `pii-token-account` with the bucket of its trail, and `pii-token-cdk-policies`.
2. `verify-unbootstrapped` confirms that no resource of the project remains in the account, for
   any environment, and that the account settings equal the recorded original state. A key whose
   policy does not let the account administrator read its state is printed as a warning and not
   counted; its state is confirmed by the key administrator or from the `ScheduleKeyDeletion`
   event in CloudTrail.

## 10. Rebuild with retained data

**Purpose:** recreate an environment after a removal without `PURGE=1`, with its retained keys,
vault table, register of erasures, user pool with its group, and Memory.

**Consequence for data:** tokens issued before the removal remain valid; the vault holds them,
and the HMAC key finds them again for the same values
([ADR 0001](adr/0001-random-tokens-with-a-mac-index.md)).

**Entry point:** this procedure, not `make deploy`, which does not search for retained data.

**Prerequisites:** the environment's stacks are deleted and its retained data exists
([section 9.2](#92-environment-with-retained-data-every-environment-except-pr-n), stacks only); the account preparation ([section 5](#5-account-preparation)) is in place.

| Account release stage | Step | Command | Executed by | Result |
| --- | --- | --- | --- | --- |
| any | 1 | `make import-plan ENV=<env>` | account administrator | `state/import/<env>.json` lists the retained resources and the stacks to import into. Keys are listed only when the `Keys` stack no longer exists. |
| `prod` only | 2 | `make keys ENV=<env>` | key administrator | The `Keys` stack exists with the current key policies. `make destroy` leaves this stack in place on such an account, so there is normally nothing to import; retained keys are imported into a new stack only when the stack is missing and the plan lists keys. |
| any | 3 | `make import ENV=<env>` | pipeline | `Keys` (account in the `test` release stage), `Masking`, `Users`, `Vault` and `Agent` exist; the data stacks contain only the imported resources. |
| any | 4 | `make deploy ENV=<env> APPROVE=never` | pipeline | All stacks complete; the new interceptor functions use the retained keys and table. |

Step details:

1. `import-plan` changes nothing. It locates the retained resources by their tags, which
   requires a search of the entire account and therefore the account administrator's profile.
   It verifies that each resource exists and records, for every resource, the stack and the
   logical identifier it is imported under. The plan file is local; steps 1 to 4 are executed on
   the same workstation.
2. On an account in the `prod` release stage, only the key administrator may manage the keys.
   `make keys` imports them when the `Keys` stack does not exist and the plan lists keys.
3. CloudFormation imports a resource only in a change set that adds no other resource.
   `import` therefore imports the keys first (through the CDK deploy role and the execution
   role; on a `prod` account in step 2), deploys `Keys` and `Masking`, and then imports the user
   pool with its group, the vault table and Memory into `Users`, `Vault` and `Agent`. The keys
   are imported with a minimal key policy that names the key administrator; an import does not
   modify the key, and the full policy is written by the next deployment of the `Keys` stack.
4. `deploy` creates every resource that the removal deleted and that is not data: the
   functions, the Runtime, the two gateways with their targets and rules, the Cognito clients
   and the agent's log group. The users keep their passwords.

**Verification:**

1. `make login ENV=<env> USER=adjuster`: the deployment created new Cognito clients, so a login
   stored before the removal is no longer valid.
2. `make run ENV=<env> USER=adjuster MODE=model` returns HTTP 200 with plain values.
3. `make run ENV=<env> USER=adjuster MODE=model PROMPT='<question>'` with a value used before
   the removal prints the question as Memory holds it; the token of the value equals its token
   in sessions created before the removal.

**Rollback:** remove the environment again ([section 9](#9-removal)). A failed import leaves the retained data
outside any stack and does not affect it.

## 11. Backups

**Purpose:** keep daily backups of the vault table that no single identity can both read and
delete.

**Scope:** both release stages. A pull request environment has no backups; `make backup` refuses
it.

**Prerequisites:** [section 5](#5-account-preparation) completed; [section 6](#6-deployment) completed; an active session of the backup
administrator.

| Step | Command | Executed by | Result |
| --- | --- | --- | --- |
| 1 | `make backup ENV=<env>` | backup administrator | Stack `PiiToken-<env>-Backup` in `CREATE_COMPLETE` or `UPDATE_COMPLETE`; the check of the result reports no deviation. |
| 2 | `make backup-now ENV=<env>` | backup administrator | The ARN of a completed recovery point is printed. |

`make backup` performs the following actions:

1. Verifies that the caller is `pii-token-backup-admin` and that the environment is not a pull
   request's environment.
2. Creates a change set for `PiiToken-<env>-Backup` with the caller's credentials, without a
   CloudFormation service role. The pipeline does not deploy this stack.
3. Displays the changes and rejects any replacement or removal of the backup key or of the
   vault.
4. Applies the change set after the operator enters `yes`; with `APPROVE=never`, without
   confirmation.
5. Verifies that the backup key is enabled and rotated, that its policy and the vault access
   policy contain the protective statements, that the vault is encrypted with the backup key,
   that the plan retains backups for 35 days and that it selects only the vault table.

The stack contains:

| Resource | Configuration |
| --- | --- |
| Backup key | Encrypts the recovery points. Administered only by `pii-token-backup-admin`; `pii-token-key-admin` is not named in its policy. |
| Backup vault `pii-token-<env>-backup` | Its access policy denies `backup:DeleteRecoveryPoint` and `backup:UpdateRecoveryPointLifecycle` to every principal except `pii-token-backup-service`, the role with which AWS Backup removes recovery points at the end of their retention. Only the backup administrator can change the policy. |
| Backup plan | One daily rule at 05:00 UTC, retention 35 days, no cold storage, no copy to another vault. |

Separation of the keys: the recovery points are encrypted with the backup key, the table with
the vault key. Each key has a different administrator; neither administrator alone can make both
the table and its backups unreadable.

`make backup-now ENV=<env> [DAYS=<n>]` starts one backup outside the schedule, for example
before a removal, and waits for the job. `DAYS`: retention of this recovery point in whole days;
default: the retention of the plan.

**Expected denials**, which confirm the separation of duties:

| Operation by the backup administrator | Result |
| --- | --- |
| Deletion of a recovery point | `AccessDenied`, explicit deny in a resource-based policy (the vault access policy). |
| Start of a restore job | `AccessDenied`, explicit deny in an identity-based policy. |

**Periodic check:** after the first retention period of 35 days, check the backup vault for
recovery points in the state `EXPIRED`. A recovery point that AWS Backup cannot remove is marked
`EXPIRED` and continues to be billed.

**Rollback:** [section 9.3](#93-backups-of-an-environment).

## 12. Restore from a backup

**Purpose:** recreate the vault table from a recovery point of AWS Backup after the table was
lost or damaged, and rebuild the environment around it.

**Scope:** both release stages; not a pull request environment (`make restore` refuses it).

**Consequence for data:** vault entries written after the chosen recovery point are not
restored. Tokens issued for those entries can no longer be resolved to their values. Erasures
performed after the chosen recovery point are deleted again in step 7 from the register of
erasures ([section 18.2](#182-erasing-a-persons-data)).

**Prerequisites:** the `Keys` stack of the environment exists and its keys are enabled; the
vault holds a completed recovery point; active sessions of the account administrator, the
restore operator, the pipeline and the eraser.

| Step | Command | Executed by | Result |
| --- | --- | --- | --- |
| 1 | `make destroy ENV=<env> CONFIRM=pii-token-<env> KEEP_KEYS=1 PROFILE=<admin profile>` | account administrator | Stacks deleted except `Keys`; data retained. |
| 2 | Delete the damaged table, if it still exists (commands below). | account administrator | No table `pii-token-<env>-vault`. |
| 3 | `make restore ENV=<env>` | restore operator | Table restored, encrypted with the vault key, tagged, protected against deletion, point-in-time recovery and time to live enabled. |
| 4 | `make import-plan ENV=<env>` | account administrator | `state/import/<env>.json` lists the vault table, the register of erasures, the user pool with its group, and Memory; no keys. |
| 5 | `make import ENV=<env>` | pipeline | The retained resources are imported into `Users`, `Vault` and `Agent`. |
| 6 | `make deploy ENV=<env> APPROVE=never` | pipeline | All stacks complete. |
| 7 | `make erase-replay ENV=<env> PROFILE=<eraser's profile>` | eraser | `make erase-replay: <n> recorded erasures, entries found and deleted for <m>`. |
| 8 | `make login ENV=<env> USER=adjuster` | account administrator | A new login with the unchanged password. |
| 9 | `make run ENV=<env> USER=adjuster MODE=model` | account administrator | HTTP 200; the answer contains plain values. |

Step details:

1. CloudFormation imports a table only into a stack that does not yet contain it, so the stacks
   are removed first. On an account in the `prod` release stage the pipeline is denied stack
   deletion; the account administrator's profile is used. `KEEP_KEYS=1` keeps the `Keys`
   stack on a `test` account, as a `prod` account always does: the restore reads the vault key
   from it.
2. DynamoDB restores only into a new table. The table is protected against deletion; the
   protection is disabled first:

   ```
   aws dynamodb update-table --table-name pii-token-<env>-vault \
       --no-deletion-protection-enabled --profile <admin profile>
   aws dynamodb delete-table --table-name pii-token-<env>-vault --profile <admin profile>
   ```

3. `restore`:
   - uses the latest completed recovery point of the vault; `RECOVERY_POINT=<arn>` selects
     another one;
   - stops without any change if the `Keys` stack is missing, if the table exists, or if the
     vault holds no completed recovery point;
   - names the vault key in the restore job (without it, AWS Backup restores the table under a
     key owned by DynamoDB, outside the vault key's policy), verifies the table's key after the
     job, and stops if it is not the vault key;
   - enables deletion protection, point-in-time recovery and time to live, which a restored table
     lacks and which neither the import nor the following deployment writes; stops if time to
     live is enabled on an attribute other than `expiresAt`;
   - prints the identifier of the restore job it starts. A command that stopped before
     completion is run again with `RESTORE_JOB=<id>`: it awaits that job, stops if the job
     created a table other than `pii-token-<env>-vault`, and repeats the key check, the tagging
     and the protection.
4. The plan lists no keys: `destroy` leaves the `Keys` stack in place on an account in the
   `prod` release stage and, with `KEEP_KEYS=1`, on a `test` account. `make keys` is not part of
   this procedure.
5. As in [section 10](#10-rebuild-with-retained-data), step 3.
6. As in [section 10](#10-rebuild-with-retained-data), step 4.
7. The register of erasures is outside the backup plan and is retained with its own contents.
   The command deletes the entries of every erasure recorded in the last 36 days; an erasure
   whose entries the restore did not return is counted without a deletion. The message
   `the entries of <n> recorded erasures changed during every attempt; not deleted, run the
   command again` (exit code 1): tokens were issued for those values during the command; the
   command is run again. The environment is not used before this step completes.
8. The deployment creates new Cognito clients, so a login stored before the removal is no
   longer valid. The users and their passwords are retained with the user pool.

**Verification:** step 9, and `make run ENV=<env> USER=adjuster MODE=model PROMPT='<question>'`
with a value used before the removal: the question as Memory holds it carries the same token for
the value as sessions created before the removal.

**Rollback:** a failed restore job leaves no table; repeat step 3. A table restored under a key
other than the vault key is deleted as in step 2 and restored again.

### 12.1 Restore to a point in time

**Purpose:** recreate the vault table as it was at a chosen second of its point-in-time
recovery window (the last 35 days, up to about five minutes before the present), after the
table was damaged but before it is deleted. Applies as [section 12](#12-restore-from-a-backup)
([ADR 0016](adr/0016-point-in-time-restore-through-an-aws-runbook.md)).

**Consequence for data:** vault entries written after the chosen time are not restored, and
erasures performed after it are deleted again in step 8.

**Prerequisites:** the damaged table `pii-token-<env>-vault` still exists, with point-in-time
recovery enabled; no table `pii-token-<env>-vault-pitr` exists; the prerequisites of
[section 12](#12-restore-from-a-backup).

| Step | Command | Executed by | Result |
| --- | --- | --- | --- |
| 1 | `make restore ENV=<env> POINT_IN_TIME=<time>` | restore operator | Table `pii-token-<env>-vault-pitr` holds the vault at `<time>`, encrypted with the vault key. |
| 2 | `make destroy ENV=<env> CONFIRM=pii-token-<env> KEEP_KEYS=1 PROFILE=<admin profile>` | account administrator | Stacks deleted except `Keys`; data retained. |
| 3 | Delete the damaged table ([section 12](#12-restore-from-a-backup), step 2). | account administrator | No table `pii-token-<env>-vault`. |
| 4 | `make restore ENV=<env> FROM_PITR=1` | restore operator | Table `pii-token-<env>-vault` restored from the temporary table, encrypted with the vault key, tagged, protected against deletion, point-in-time recovery and time to live enabled. |
| 5–10 | Steps 4 to 9 of [section 12](#12-restore-from-a-backup). | as in [section 12](#12-restore-from-a-backup) | As in [section 12](#12-restore-from-a-backup). |
| 11 | `aws dynamodb delete-table --table-name pii-token-<env>-vault-pitr --profile <admin profile>` | account administrator | No table `pii-token-<env>-vault-pitr`. |

Step details:

1. `<time>` is an ISO 8601 time with its zone, for example `2026-12-15T10:30:00Z`. The command:
   - stops without any change if the time lies outside the vault's recovery window, if the vault
     table does not exist, or if the temporary table exists;
   - starts the AWS-owned runbook `AWS-RestoreDynamoDbTable` at version 1, run by Systems Manager
     Automation with `pii-token-pitr-automation`; the restore operator holds no permission on the
     items of either table;
   - names the vault key in the encryption parameter of the runbook; after the execution, waits
     until the table is active and stops if its key is not the vault key.

   This step precedes step 3: a deleted table keeps only its state at the deletion.
2. As in [section 12](#12-restore-from-a-backup), step 1.
3. The temporary table is not deleted.
4. The command stops without any change if the vault table exists, if the temporary table does
   not exist, or if it is not encrypted with the vault key. The runbook enables point-in-time
   recovery on the temporary table and restores its latest time under the vault's name. The
   checks, the tagging and the protection of [section 12](#12-restore-from-a-backup), step 3, follow.

Step 11: the temporary table holds the plain values of the vault; it has no deletion protection
and belongs to no stack.

Resumption: each run that starts an execution prints its identifier. A command that stopped
before the execution completed is run again with the same `POINT_IN_TIME` or `FROM_PITR=1` and
`RESTORE_EXECUTION=<id>`; it awaits that execution and stops if the execution is of another
document or into another table. The execution, its parameters and the identity that started it
are listed in the Systems Manager console under Automation.

**Rollback:** a failed execution of step 1 leaves at most a temporary table, which is deleted as
in step 11 before step 1 is repeated; the vault table is unchanged. A failed execution of step 4
leaves the temporary table in place; step 4 is repeated once any partly created vault table has
been deleted as in step 3.

## 13. Vault Lock

| Item | State |
| --- | --- |
| Configuration | AWS Backup Vault Lock is not configured. No role of the project holds `backup:PutBackupVaultLockConfiguration`. |
| Protection without a lock | The vault access policy ([section 11](#11-backups)), removable by the backup administrator. A lock prevents its removal. |
| Enabling | A decision of the organisation that operates a production account. Executed by the backup administrator after the permission is added in [`infra/bootstrap/account.yaml`](../infra/bootstrap/account.yaml) and applied with `make bootstrap`. |

| Mode | Removal of the lock | Use |
| --- | --- | --- |
| Governance | By any principal with sufficient IAM permissions. | Protection against error; reversible. |
| Compliance | Only during the grace time, which is at least 3 days. Afterwards by nobody, including the account root user and AWS. | Retention that must be enforced against every administrator. |

**Compliance mode is irreversible.** After the grace time, the lock cannot be changed or
removed, the recovery points cannot be deleted before the end of their retention, and the vault
cannot be deleted while it holds a recovery point. Storage is billed for the whole period.
`make backup-destroy` cannot complete on such a vault until the last recovery point has expired.

Rules for this project:

- Never apply compliance mode on a test account or during a test of production behaviour
  ([section 4.1](#41-testing-production-behaviour-on-a-test-account)).
- The plan retains backups for 35 days. A lock with `--min-retention-days` above 35 or
  `--max-retention-days` below 35 makes every scheduled backup job fail; the same applies to
  `make backup-now DAYS=<n>` outside the range.
- Recovery points that exist when the lock is created keep their own retention.

Governance mode:

```
aws backup put-backup-vault-lock-configuration --backup-vault-name pii-token-<env>-backup \
    --min-retention-days 35 --max-retention-days 35
```

Compliance mode adds `--changeable-for-days <n>`, with `<n>` of at least 3. Until that date the
lock can be removed with `aws backup delete-backup-vault-lock-configuration`. The state is shown
by `aws backup describe-backup-vault` (`Locked`, `LockDate`).

Source: AWS Backup Developer Guide, "AWS Backup Vault Lock".

## 14. Change of a key policy

**Purpose:** grant a new function access to a data key on an account in the `prod` release
stage.

Only the two interceptor functions and the eraser role ([section 18.2](#182-erasing-a-persons-data)) use the vault
key, and only the tokenizer and the eraser role use the HMAC key. Access of another function to a key
changes the set of principals able to read personal data; it requires the approval of the key
administrator.

The procedure also applies to a change of `ERASER_PRINCIPALS` on an account in the `prod`
release stage: the eraser role is created in the `Keys` stack, and its trust policy follows
`ERASER_PRINCIPALS` at the time of `make keys`.

| Step | Action | Executed by |
| --- | --- | --- |
| 1 | Submit a pull request that adds the function, and in [`infra/stacks/keys.py`](../infra/stacks/keys.py) its role (without permissions) and its statement in the key policy. | developer |
| 2 | Approve the change to [`infra/stacks/keys.py`](../infra/stacks/keys.py) in review. [`.github/CODEOWNERS`](../.github/CODEOWNERS) names the owner of the file. Enforcement of the review requires branch protection with required review of code owners, configured by the organisation that adopts the procedure. | key administrator |
| 3 | After the merge, run `make keys ENV=<env>`. The role and the updated key policy are created first, because a key policy may reference only existing roles. | key administrator |
| 4 | Run `make deploy ENV=<env>`. The function is created with the role. | pipeline |

On an account in the `test` release stage, `make deploy` performs steps 3 and 4.

### 14.1 Unauthorised use of the HMAC key

**Purpose:** end the use of the HMAC key by a caller other than the tokenizer and the eraser,
and establish what the caller could learn.

Exposure:

| Capability of the caller | Information obtained |
| --- | --- |
| `GenerateMac` only | MACs of chosen values, while the access lasts. The key material does not leave KMS and cannot be copied. A MAC is the key of an index entry of the vault and is not part of a token ([ADR 0001](adr/0001-random-tokens-with-a-mac-index.md)). Without read access to the vault, a MAC discloses nothing. |
| `GenerateMac` and read access to index entries | For a guessed value: whether the vault holds it, and its token. No value that the caller has not guessed. |

| Step | Action | Executed by | Expected result |
| --- | --- | --- | --- |
| 1 | Find the callers of `GenerateMac` on the key in the CloudTrail Event history, which holds the management events of the last 90 days (event name `GenerateMac`, the ARN of the key). The trail of the project logs write events only; `GenerateMac` is a read event. | account administrator | The number of calls of each role. A role other than `pii-token-<env>-tokenizer` and `pii-token-<env>-eraser` is an unauthorised caller. |
| 2 | Remove the access. A changed key policy: deploy the Keys stack from the reviewed commit ([section 14](#14-change-of-a-key-policy)). A changed function: deploy the previous commit ([section 6](#6-deployment)). A principal of the eraser role: remove it from `ERASER_PRINCIPALS`, then run `make deploy` (`test` account) or `make keys` as the key administrator (`prod` account). | key administrator; account administrator | The lookup of step 1 for the period after the change shows the two roles only. |
| 3 | Count the calls of the unauthorised caller between its first call and step 2. | account administrator | The upper bound of the number of values the caller could test. |
| 4 | Report the period, the caller and the count to the controller. | owner of the environment | The controller's decision whether the event is a personal data breach. |

Step details:

1. A change of the key policy raises the notification of the rule `pii-token-<env>-key-changes`
   ([section 8.1](#81-alerts)); the callers of the key are otherwise read on request.
2. Calls made by code that runs with the tokenizer's role are recorded under that role and
   cannot be distinguished from its own calls; their number is estimated from the calls above
   the number of questions and tool results of the period.
3. Reads of index entries are not recorded: the trail of the project logs write management events,
   and `GetItem` is a data event. Whether the caller read the vault is established from its
   permissions, not from a log.
4. The key is not replaced. After step 2 a MAC computed earlier is of use only to a caller that
   still reads index entries, and a replacement interrupts erasure
   ([threat model, section 10](threat-model.md#10-limitations-of-the-deployment)).

## 15. Change of a tool

**Purpose:** add a tool, or a field to a tool's arguments or result, without exposing
personal data to the agent.

Rule: the interceptor passes to the agent only classified fields, and to a tool only declared
arguments. Classification: [`piitoken/identifiers.json`](../piitoken/identifiers.json). Tools and their schemas:
[`lambdas/tools.py`](../lambdas/tools.py).

| Step | Action | File |
| --- | --- | --- |
| 1 | Declare every argument in the tool's `inputSchema` and every field of its result, at any depth, in its `outputSchema`. A tool returns a JSON object. | [`lambdas/tools.py`](../lambdas/tools.py) |
| 2 | Classify every field of the result in exactly one list: <ul><li>`fields`: the value becomes a token of the stated kind, with everything below the field;</li><li>`freeTextFields`: the text goes through the detector;</li><li>`plainFields`: the value holds no personal data and passes unchanged, except a value that matches a pattern of `patterns` (national ID with a valid check digit, landline number), which becomes a token, and a run of 11 digits that fails the check digit, which becomes an `INVALID_NATIONAL_ID_` token.</li></ul> A field that can carry prose written outside the organisation is classified as free text; only free text is assessed for prompt attacks ([threat model, T2](threat-model.md#t2-instruction-in-a-field-that-is-not-free-text)). A value that the user needs in the answer is returned in a field with a kind of its own. | [`piitoken/identifiers.json`](../piitoken/identifiers.json) |
| 3 | For every argument that must receive a personal value, state the kinds of token that are restored in it in `argumentKinds`. An argument that is not listed receives no restored value. | [`piitoken/identifiers.json`](../piitoken/identifiers.json) |
| 4 | If the result has a field that identifies its record (a claim number, a policy number), add the field to `recordIdFields` with the regular expression of its values, in addition to `plainFields`. The interceptor writes the value of such a field to the access record ([section 18.3](#183-audit-record)), so the expression admits the identifier only and no free text. | [`piitoken/identifiers.json`](../piitoken/identifiers.json) |
| 5 | Run `make test`. The tests fail if a declared field is not classified, if a field of `recordIdFields` is not a plain field or a value of the tools' data does not have its form, if a tool returns a field it does not declare, or if `argumentKinds` names an argument or a kind that does not exist. | |
| 6 | Deploy ([section 6](#6-deployment)) and call the tool: `make mcp ENV=<env> USER=adjuster TOKEN=exchanged TOOL=<target>___<tool> ARGS='<json>'`. | |

Behaviour that results from an omission:

| Omission | Effect at run time |
| --- | --- |
| A result field in no list | The interceptor withholds the whole result; the agent receives `{"error": "result_withheld"}`. |
| A result that is not a JSON object or list | The same. |
| A value of a `recordIdFields` field that does not have the form of the field | The same: a value of another form is neither passed to the agent nor written to the log. |
| A record identifier that is not listed in `recordIdFields` | The result passes, and its entry in the access record names no record: the question of who received the record cannot be answered from the log. |
| An argument outside `inputSchema` | The call is refused before the tool runs; the agent receives `{"error": "invalid_arguments", "allowed": [...]}`. |
| A token in an argument that does not accept its kind | The call is refused and nothing is read from the vault; the agent receives `{"error": "invalid_arguments", "token_not_accepted": [...]}`. |
| A token with whitespace around it in an argument | The whitespace is dropped and the tool receives the value alone. |
| A token with other text in an argument | The call is refused and nothing is read from the vault; the agent receives `{"error": "invalid_arguments", "token_with_other_text": [...]}`. A value is never restored into a longer text. |

Related settings:

| Setting | Content | After a change |
| --- | --- | --- |
| `guardrailTypes` | Types of personal data detected in free text; the tokenizer requests the same list from `InvokeGuardrailChecks`. A new kind of personal data in free text requires its type here. | `make eval-detector` ([section 8.2](#82-evaluation-of-the-detector)) |
| `placePrefixes` | Per kind, the words written before a value that the detector leaves out and that belong to its place, such as the Polish street types `ul.` and `al.` before an address ([ADR 0010](adr/0010-guardrail-checks-with-offsets-as-the-tokenizers-detector.md), point 4). | Deployment of the `Vault` stack; `make eval-detector` |

A tool that writes data, sends a message or reaches a network address requires the conditions of
[threat model, section 7](threat-model.md#7-conditions-for-a-tool-that-changes-data).

**Rollback:** deploy the previous commit.

## 16. Limitations

Limitations of the project, with the consequence and the mitigation of each:
[docs/threat-model.md, section 10](threat-model.md#10-limitations-of-the-deployment). Operator
actions that follow from them:

| Limitation | Operator action |
| --- | --- |
| Environments of one account are not isolated from each other. | Deploy a `prod` environment in a dedicated account. |
| The pipeline can invoke the interceptor functions of pull request environments directly. | Perform the post-deployment checks of a `prod` environment through the gateways ([sections 7](#7-test-users-and-agent-invocation) and [8](#8-verification)). |
| No environment is deployed or removed by CI. | Deploy and remove environments as an operator with the pipeline's profile ([sections 6](#6-deployment) and [9](#9-removal)). |
| `make deploy` does not search for data retained by an earlier removal. | Rebuild an environment with retained data with the import procedure ([section 10](#10-rebuild-with-retained-data)). |
| A recovery point that AWS Backup cannot remove at the end of its retention remains billed. | Perform the periodic check of [section 11](#11-backups). |
| On an account in the `prod` release stage the key administrator decides who may erase. | Apply a change of `ERASER_PRINCIPALS` with `make keys` ([section 14](#14-change-of-a-key-policy)). |
| The alerts topic has no subscription after a deployment. | Subscribe the people who respond and test the delivery ([section 8.1](#81-alerts)). |
| Key changes are reported only when a trail logs management events. | Keep the account's trail, or `pii-token-management-events`, running ([section 5](#5-account-preparation)). |
| The bound of the alarm `restores-unusual` is a fixed value. | Set `RESTORES_IN_ONE_ANSWER` in [`infra/stacks/alerts.py`](../infra/stacks/alerts.py) from the `replacements` of the environment's own `agent-response` entries. |
| Each function serves at most 10 requests at a time. | Raise `CONCURRENCY` in [`infra/stacks/vault.py`](../infra/stacks/vault.py) to the expected peak; the account's unreserved concurrency must stay at least 100. |
| Log entries, including the audit record, are kept for the retention of their log group. | Set `LOG_RETENTION_DAYS` and `INVOCATION_LOG_RETENTION_DAYS` ([section 18.1](#181-retention)) from the audit requirements of the organisation. |
| The scripted model is part of the Runtime package of every environment. | Deploy a production environment without `SCRIPTED_MODEL` ([section 3.2](#32-configuration-file-localtoml)). |
| Detection in free text covers English and Polish only. | Add a language with labeled samples with its `lang` and run `make eval-detector` ([section 8.2](#82-evaluation-of-the-detector)). |
| The prompt attack check can refuse a legitimate text. | Record each refused legitimate text as a false detection of the check ([section 17](#17-troubleshooting)). |
| The interceptor recognises two answers of the tools gateway by their wording. | Run `make verify-client-id` and `make verify-policy-order` ([section 8](#8-verification)); each reports an unexpected outcome when the denial is no longer recognised. |

## 17. Troubleshooting

| Symptom | Cause | Resolution |
| --- | --- | --- |
| `AccessDenied` for `cdk-piitoken-lookup-role` on `cloudformation:DescribeStacks` during `make deploy` without `APPROVE=never` | The account's bootstrap does not let the lookup role read the environment stack templates, which cdk reads to show the IAM changes before approval. | `make bootstrap ACCOUNT=<name>`. |
| The Agent stack rolls back on `AllowAgent` (`AWS::BedrockAgentCore::Policy`): "The gateway has a dynamic target … that listing failed". | An interceptor function refused the `tools/list` event that the entry gateway sends while the Policy is created; the log of the function shows an entry with `direction` `mcp-refused` (a method outside `PASSED_METHODS` of [`lambdas/interceptor.py`](../lambdas/interceptor.py)) or `interceptor-failed`. | Deploy a version in which both functions pass the methods the gateway sends ([ADR 0002](adr/0002-two-interceptor-functions-behind-two-gateways.md)); delete the rolled-back stack (`make destroy ENV=<env> STACK=Agent`, on a `prod` account with `PROFILE=<admin profile>`) and deploy again. |
| The Gateway stack rolls back on `ToolsGateway`: "Protocol type cannot be updated for an existing gateway". | The tools gateway of the environment exists without a protocol type ([ADR 0009](adr/0009-mcp-2026-07-28-on-the-tools-gateway.md)); the service does not change the protocol type of a gateway. | Tear the environment down (`make destroy ENV=<env> PURGE=1`, on a `prod` account with `PROFILE=<admin profile>`) and deploy it again ([sections 6](#6-deployment) and [7](#7-test-users-and-agent-invocation)). |
| `make deploy` (or `make observability`) stops with "no resource policy lets X-Ray put log events into it, so the agent's spans go to aws/spans"; or `make run` stops with `ResourceNotFoundException` "The specified log stream does not exist" while it waits for spans, the agent's log group has no `spans` stream, and the spans are in `aws/spans`. | The Runtime was created before the policy of its role: AgentCore then skips the X-Ray delivery of spans into the agent's log group (the group has no resource policy that lets `xray.amazonaws.com` perform `logs:PutLogEvents` on it), and the spans are outside the group's data protection and retention. | Deploy a version in which the Runtime depends on `AgentPolicy`; delete the Agent stack and deploy it again, because the delivery is set up only when the Runtime is created. |
| After a stack's first creation rolled back, the next deploy fails because a resource with the same name already exists. | The rollback keeps resources with the `RETAIN` policy (the user pool, the vault table, the Memory), as the deletion of a stack does. | When the retained resource holds no data (it was created by the failed attempt), the account administrator deletes it, for the Memory: `aws bedrock-agentcore-control delete-memory --memory-id <id>`, then deploys again. When it holds data, rebuild with the retained data ([section 10](#10-rebuild-with-retained-data)). |
| `AccessDenied` for `assumed-role/pii-token-pipeline-sso` | A script calls an AWS API that `PiiTokenPipeline` does not permit. | Add the single missing action, restricted to the project, in [`infra/bootstrap/account.yaml`](../infra/bootstrap/account.yaml); run `make bootstrap ACCOUNT=<name>`. |
| `AccessDenied` for `cdk-piitoken-cfn-exec-role` in a stack event | The execution policy does not permit an action required by a resource handler. | Add the single missing action, restricted to the project, in [`infra/bootstrap/execution-policies.yaml`](../infra/bootstrap/execution-policies.yaml); run `make bootstrap ACCOUNT=<name>`. |
| Explicit Deny from `PiiTokenPipeline` on an account in the `prod` release stage | Intended control. | Perform the deletion with `PROFILE=<admin profile>`, or as the key administrator with `make keys` or `make keys-destroy`. |
| A stack in `ROLLBACK_COMPLETE` | The first creation of the stack failed. | Run `make destroy ENV=<env> STACK=<part>` (on an account in the `prod` release stage with `PROFILE=<admin profile>`), then `make deploy ENV=<env> STACK=<part>`. For `PiiToken-<env>-Keys` on an account in the `prod` release stage: `make keys-destroy`, then `make keys`; keys retained by the failed creation are included by `keys-destroy`. |
| "the change would replace or remove data" | The change set would replace or remove a data resource. | No change was applied. If the data is not required, remove it ([section 9](#9-removal)) and deploy again; otherwise migrate the data. |
| A failed CodeDeploy deployment | The new function version failed, raised its error alarm or, for the tokenizer and the restorer, the alarm of its own failure. | The stack rolls back and the alias returns to the previous version. The cause is shown in the CodeDeploy console, application `pii-token-<env>-functions`. |
| `account settings missing` | [Section 5](#5-account-preparation), step 3, was not executed. | Run `make account-observability ACCOUNT=<name>`. |
| `AccessDeniedException` on a key for the account administrator | The policies of the vault and HMAC keys allow the account to read only the key state (`kms:DescribeKey`). | Key management is performed by the key administrator. |
| `AccessDeniedException` from `DescribeBackupVault` for a vault that was never created or is already deleted | AWS Backup answers a request for a vault that does not exist with a denial, not with "not found". | Confirm the existence of the vault with `aws backup list-backup-vaults`. |
| `make run` or `make mcp` fails with an authentication error after a rebuild or restore | The stored login belongs to a Cognito client that the removal deleted. | `make login ENV=<env> USER=<user>`. |
| Backup job `FAILED` with a KMS error | The vault key policy lacks the statement for AWS Backup's service role. | Deploy the `Keys` stack, then repeat the backup: on a `test` account `make deploy ENV=<env>` (pipeline); on a `prod` account `make keys ENV=<env>` (key administrator). |
| An alarm is in state `ALARM`, or a key was changed, and no notification arrives | The subscription is not confirmed; SNS cannot use the project key for the publishing service; or, for a key change, no trail logs the management events of the Region (the account's own trail or `pii-token-management-events` was stopped). | Check `aws sns list-subscriptions-by-topic --topic-arn <AlertsTopic>` for a confirmed subscription and the alarm's history for a failed action. A KMS denial for `cloudwatch.amazonaws.com` or `events.amazonaws.com` in CloudTrail points to the statements `AlarmsPublishAlerts` and `RulePublishesAlerts` in [`infra/stacks/masking.py`](../infra/stacks/masking.py). For key changes, confirm with `aws cloudtrail describe-trails` and `get-trail-status` that a trail logs management events in the Region. |
| HTTP 503 `tokenization unavailable` for a question | The tokenizer could not replace the personal data in the question: the vault or the HMAC key was unreachable, the detector failed or did not prove that it assessed the text, or a finding could not be placed (invalid offsets, or across a token; [ADR 0010](adr/0010-guardrail-checks-with-offsets-as-the-tokenizers-detector.md)). | The question was not passed on. The tokenizer's log entry names the exception type; check the tokenizer's permission `bedrock:InvokeGuardrailChecks` and that the Region offers the API. `"error": "AttributeError"` on every question: the function runs an SDK without `InvokeGuardrailChecks`; `make deploy` builds the functions' package again ([section 6](#6-deployment)). |
| HTTP 500 `request failed`, or a tool call answered with the JSON-RPC error -32603 "Internal error" | An interceptor function failed on the event and answered with a refusal; nothing was passed on. The alarm `pii-token-<env>-tokenizer-failed` or `pii-token-<env>-restorer-failed` is in `ALARM`. | The log entry with `direction` `interceptor-failed` names the type of the exception and the request. `ValueError` on every event of one interception point: the gateway is configured with the other function. Deploy a corrected version, or let the deployment roll back. |
| An MCP request answered with the JSON-RPC error -32601 "Method not found" | The method is neither `tools/call`, nor a `notifications/` method, nor in `PASSED_METHODS` of [`lambdas/interceptor.py`](../lambdas/interceptor.py) (log entry `direction` `mcp-refused`). | A method the gateway itself sends is added to the list after it is confirmed to carry no tool argument and no tool result; a method that carries data needs its own transformation. |
| HTTP 502 `answer unavailable` | The restorer could not read the token entries of the answer from the vault, or the agent answered with a 200 that has no `answer` text (log entry `"error": "AnswerShape"`). | The answer was not passed on; the alarm `pii-token-<env>-answer-unavailable` counts it. `AnswerShape`: read the agent's log for the request. Otherwise the restorer's log entry names the exception type; check the restorer's permissions and that the answer holds tokens of this environment. `"error": "VaultReadIncomplete"`: DynamoDB left keys unread in five attempts; check the table's throttling metrics (`ReadThrottleEvents`). |
| The log of an interceptor function shows `ValueError: an event with neither 'http' nor 'mcp'`, and its error alarm is in `ALARM`. | The function was invoked with an event that is not an interceptor event of a gateway: a direct invocation, or an interceptor input format other than the one the functions read. | The functions are invoked by the gateways and, in pull request environments, by the pipeline's smoke test ([section 6](#6-deployment)). For a gateway, compare the interceptor input format of the AgentCore Gateway documentation with [`lambdas/interceptor.py`](../lambdas/interceptor.py) and deploy a version that reads it. |
| The agent receives `{"error": "result_withheld"}` | The result was withheld: a field of the result is in no list of [`piitoken/identifiers.json`](../piitoken/identifiers.json), a text or a number of the result is under no field, or the result is not a JSON object or list (log entry `"error": "ValueError"`); or the detector found an instruction in a free-text field (`"error": "PromptAttack"`). The entry has `"outcome": "result_withheld"`, counted by the alarm `pii-token-<env>-result-withheld`. | `ValueError`: classify the field ([section 15](#15-change-of-a-tool)) and deploy. `PromptAttack`: examine the record at its source; a false detection on legitimate text is recorded as a sample for the measurement of the check ([threat model, section 9](threat-model.md#9-measurements)). |
| A status other than 200 with the body `{"error": "request failed"}` | The agent, the Runtime or the gateway answered with that status, and the restorer replaced the body, which it passes only for the tokenizer's own refusals of a question (log entry `direction` `agent-response`, `outcome` `error_replaced`, with the status). | Read the cause in the agent's log group and in the application log of the entry gateway for the time of the request. |
| HTTP 400 `question refused` | The detector found an instruction to override the agent in the question (log entry `"error": "PromptAttack"`, alarm `pii-token-<env>-prompt-attack`). | The question was not passed on. A legitimate question that is refused is rephrased and recorded as a false detection of the check. |
| HTTP 413 `question too long` | The question has more than 2000 characters (log entry `"error": "QuestionTooLong"`). | The question was not passed on and the detector was not called. The user shortens the question or splits it into several. |
| An answer shows `[link removed]`, `[image removed]` or `[markup removed]` | The model wrote a link, an image, a URL or an HTML tag, and the restorer replaced it (log entry `"outcome": "links_removed"`, alarm `pii-token-<env>-links-removed`). | Expected protection ([threat model, T5](threat-model.md#t5-values-sent-out-through-the-answer)). The logs hold no bodies: identify the tool calls of the session from the gateways' log entries and examine the records they returned at their source. |
| HTTP 401 `Ineffectual token, will expire within the next minute`, or HTTP 403 `insufficient_scope` or `Unauthorized inbound token` for a user who is in the group | The gateways refuse an access token that expires within the next minute, at every hop of a call: the entry gateway, the Runtime and the tools gateway. The status depends on the hop that refused ([threat model, section 9](threat-model.md#9-measurements)). | The client refreshes the token while more time is left than one minute plus the longest call. [`scripts/auth.py`](../scripts/auth.py) refreshes at 180 seconds (`MIN_VALIDITY`); an application that calls the agent needs the same margin. |
| The answer is `The question was not answered: the agent reached its limit of steps.` | The model asked for tools in 6 turns in a row without an answer (log entry of the agent `"invocation": "stopped", "limit": "turns"`). | Ask again in a new session: the session's history holds the calls of the stopped run. A question that needs more turns requires a higher `TURNS` in [`agent/app.py`](../agent/app.py) and a repeated evaluation of the agent ([section 8.3](#83-evaluation-of-the-agent)). |
| The agent receives `{"error": "invalid_arguments", ...}` | The arguments do not fit the tool's input schema, name a field the tool does not declare, carry a token in an argument that does not accept its kind, or carry a token together with other text. | Expected behaviour: the answer names the fields at fault so that the agent corrects the call. For a new argument that must receive a value, see [section 15](#15-change-of-a-tool), step 3. |

## 18. Retention and erasure of a person's data

### 18.1 Retention

Each store of the environment keeps data for a period set in the environment table of
`local.toml` ([section 3.2](#32-configuration-file-localtoml)). The defaults are the values of a demonstration; in production the
periods follow the retention schedule of the organisation.

| Store | Holds | Period | Setting |
| --- | --- | --- | --- |
| Vault table | Plain values and their tokens | 30 days from the creation of an entry | `VAULT_RETENTION_DAYS` |
| Memory | The messages of each session: questions, tool calls, tool results and answers, with tokens | 7 days from the event | `MEMORY_EXPIRY_DAYS` |
| Log groups | Log entries, with tokens and masked values | 30 days | `LOG_RETENTION_DAYS` |
| Runtime session | The question being answered | 1 minute without a request, 8 hours at most | `RUNTIME_IDLE_SECONDS`, `RUNTIME_MAX_LIFETIME_SECONDS` |
| Model invocation log (account) | The model's requests and answers, with tokens | 1 day | `INVOCATION_LOG_RETENTION_DAYS`, one value for every environment of the account, applied by `make account-observability` |
| Recovery points (after `make backup`) | Copies of the vault table | 35 days | backup plan ([section 11](#11-backups)) |
| Point-in-time recovery of the vault table | Changes of the vault table | 35 days | not configurable in the project |

The vault deletes an entry with DynamoDB time to live (attribute `expiresAt`). DynamoDB deletes
an expired entry within a few days; until then the restorer ignores it. A token is reissued when
less than the Memory expiry plus the Runtime lifetime remains before its expiry, so a token held
by a Memory event is always restorable; the vault retention must therefore exceed that sum, and
`make deploy` refuses other values ([ADR 0004](adr/0004-vault-retention-and-erasure.md)).

### 18.2 Erasing a person's data

**Purpose:** delete every vault entry that holds one value of a person, after the data
controller has decided to erase it.

**Decision:** by the data controller, not by the operator. A request for erasure is refused where
the controller must keep the data, for example records kept under a legal obligation or data
needed for an open claim (GDPR Article 17(3)(b) and (e)); those records are held by the systems
behind the tools, not by the vault.

**Scope:** a granted request; data that should not have been processed, such as the data of
another person written in a question.

**Consequence for data:** the tokens of the value can no longer be restored. Memory events and
log entries keep the tokens until their own retention ends; an answer built from such an event
shows the token in place of the value.

**Prerequisites:** the decision of the controller, recorded with the kind and the reference of
the request; an active session of the person's own profile, whose principal is named in
`ERASER_PRINCIPALS`. The command assumes the role itself, so no role profile is
configured for it. Before assuming the role, it reads the HMAC key's ARN from the outputs of
the stack `PiiToken-<env>-Keys` with the person's own profile, so the permission set (or IAM
policy) of that profile grants both actions, and only these:

```
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "sts:AssumeRole",
      "Resource": "arn:aws:iam::<account-id>:role/pii-token/pii-token-<env>-eraser"
    },
    {
      "Effect": "Allow",
      "Action": "cloudformation:DescribeStacks",
      "Resource": "arn:aws:cloudformation:<region>:<account-id>:stack/PiiToken-<env>-Keys/*"
    }
  ]
}
```

Every role of an environment is created under the path `/pii-token/` ([`infra/app.py`](../infra/app.py)), as are
the account roles of [section 3.3](#33-role-profiles).

| Step | Command | Executed by | Result |
| --- | --- | --- | --- |
| 1 | `make erase ENV=<env> KIND=<kind> PROFILE=<eraser's profile>`, then the value at the prompt | eraser | `make erase: the entries of this value are deleted; <n> of its tokens could still be restored`, or `make erase: the vault holds no entry for this value`. |
| 2 | Repeat step 1 for every other spelling of the value that the person's data contains. | eraser | As in step 1. |
| 3 | Record the request, the kinds and the time of the erasure in the controller's register of requests. The register refers to the request; it does not copy the value. | data controller | Entry in the controller's register. |

Step details:

1. `KIND` is one of the kinds of [`piitoken/identifiers.json`](../piitoken/identifiers.json) (for example `NAME`, `ADDRESS`,
   `NATIONAL_ID`). The value is read from standard input and not echoed, so that it stays out
   of the shell history and the process list; without a terminal it is piped:
   `printf '%s' '<value>' | make erase ...`. The command computes the MAC of the kind and the
   normalized value with the HMAC key, reads the index entry, and deletes in one transaction
   the index entry, the current token and the earlier tokens the index entry lists, which
   include expired ones until 30 days after their expiry. The role reads no token entry; only
   the number of tokens that could still be restored is printed. CloudTrail records the session
   `make-erase` of the role. The message `the entries of this value changed during every
   attempt; not erased, run the command again` (exit code 1) means that a new token was issued
   for the value during each of three attempts and nothing was deleted; the command is run
   again.
2. Normalization joins letter case, spacing, Unicode composition, and the separators of phone
   numbers and of runs that fail the check digit only.
   `Zoe` and `Zoë`, or `St.` and `Street`, are separate values with separate entries. An
   identifier with a check digit written in groups, such as `440514 01359`, is stored from free
   text as its digits; the command also deletes the entries of the digits of each identifier of
   `KIND` it finds in the value, so the spelling of the person's data is entered as it is. A value
   found inside a longer one is stored with it under one token: a name inside an address is
   part of the `ADDRESS` value ([threat model, section 10.4](threat-model.md#104-vault-and-tokens), "Overlapping findings become
   one token of one kind"), and is erased with `KIND=ADDRESS` and the whole address as the
   value.
3. An erasure does not reach the recovery points or the point-in-time recovery of the vault
   table; a restore returns every entry erased after the time it restores to. Step 1 records
   the index key of the value, without the value, in the register of erasures
   `pii-token-<env>-erasures` before it deletes, for 36 days. After a restore, `make
   erase-replay` deletes the entries of every recorded key ([section 12](#12-restore-from-a-backup), step 7). If the
   register itself is lost together with its point-in-time recovery, every erasure in the
   controller's register of requests from the last 36 days is repeated with step 1 before the
   environment is used.

**Verification:** a second run of step 1 with the same kind and value prints
`make erase: the vault holds no entry for this value`.

**Rollback:** none. Deleted entries return only with a restore of the whole table ([section 12](#12-restore-from-a-backup)),
which also returns every other erased value.

An erasure removes the entries that exist at its time. A later question that contains the value
creates a new entry.

### 18.3 Audit record

**Purpose:** establish which user received a record of a tool, which user received the plain
values of its tokens, and when.

Points of disclosure and issue:

- A value leaves the vault at two points only: the restorer writes it into the answer for the
  user, or into the arguments of a tool call.
- A token enters a conversation at the tokenizer, from a question or from a tool result.

The two interceptor functions write one log entry per event. Three kinds of entry form the audit
record:

| Entry (`direction`) | Log group | Written when | States |
| --- | --- | --- | --- |
| `tool-response` | `/aws/lambda/pii-token-<env>-tokenizer` | The result of a tool call was tokenized for the agent. | Access to a record: `caller`, `tool`, `records`, `tokens`. |
| `agent-response` | `/aws/lambda/pii-token-<env>-restorer` | The tokens of an answer were restored for the user. | A restore: `caller`, `tokens`, `replacements`. |
| `tool-request` | `/aws/lambda/pii-token-<env>-restorer` | The tokens of the arguments of a tool call were restored for the tool. | A restore: `caller`, `tool`, `tokens`, `replacements`. |

| Field | Content |
| --- | --- |
| `caller` | The `sub` claim of the caller's token: the identifier the user pool assigns to a user, a UUID without a name. Absent when the event carried no readable token or the claim is not a UUID; the restorer restores nothing for such a caller and writes `error` `CallerUnknown`, so every entry of a restore has the field. |
| `tool` | The tool, as `<target>___<tool>`. |
| `records` | For each field of `recordIdFields` ([section 15](#15-change-of-a-tool)), the values of the field in the result, each once, for example `{"claimId": ["CLM-1001"]}`. Absent when the result has no such field. A value is written only when it has the form of its field; a result with a value of another form is withheld. |
| `tokens` | The tokens issued in the result, or restored in the answer or the arguments, each once. A token the vault does not hold is not restored and is not listed. No value is written. |
| `replacements` | The number of values replaced with tokens, or of tokens restored. |
| `requestId` | The request of the function; the time of the entry is the time of the event. |

The entries are linked by their tokens: the tokens of a `tool-response` entry are those that
later `agent-response` and `tool-request` entries restore.

**A. Who received a record**

| Step | Action | Executed by | Expected result |
| --- | --- | --- | --- |
| 1 | Search the tokenizer's log group for the number of the record: filter pattern `"<number>"` (the number in double quotes, for example `"CLM-1001"`) over the period in question. | auditor (`pii-token-<env>-auditor`) | The `tool-response` entries of the record, each with `caller`, its time and the tokens issued for the values of the record. |
| 2 | To establish whether the values were shown in plain form, search the restorer's log group for the `caller` of an entry of step 1, and keep the entries whose `tokens` include a token of that entry. | auditor | The `agent-response` entries in which the user received the values, and the `tool-request` entries in which a tool received them. |
| 3 | Resolve each `caller` to a user of the user pool (`sub` attribute). | account administrator | The user of each entry. |

**B. Review of restores**

| Step | Action | Executed by | Expected result |
| --- | --- | --- | --- |
| 1 | After the alarm `pii-token-<env>-restores-unusual` ([section 8.1](#81-alerts)), or for a periodic review, search the restorer's log group: filter pattern `{ $.direction = "agent-response" && $.replacements > 20 }`, or `{ $.caller = "<sub>" }` for the restores of one user. | auditor | The entries, each with `caller`, its time and the tokens restored. |
| 2 | Search the tokenizer's log group for a token of an entry: filter pattern `"<token>"`. | auditor | The `tool-response` entry that issued the token, with the record it belongs to. |
| 3 | Resolve each `caller` to a user of the user pool (`sub` attribute). | account administrator | The user of each entry. |

Step details:

1. The auditor reads the entries unmasked. For other readers the data protection policy of the
   log groups masks part of some identifiers with hyphens ([threat model, section 10](threat-model.md#10-limitations-of-the-deployment)),
   which can cover part of a `caller` or of a token.
2. A token that no `tool-response` entry of the period names was issued for a value of a
   question: the user supplied the value.
3. The entries exist for the retention of the log groups, `LOG_RETENTION_DAYS`
   ([section 18.1](#181-retention)), and are not in immutable storage.
4. A search of the audit record is itself recorded: CloudTrail logs the calls
   `FilterLogEvents`, `GetLogEvents` and `GetQueryResults` with the identity of the reader
   (CloudWatch Logs User Guide, "Logging CloudWatch Logs API and console operations in AWS
   CloudTrail"). They are read events: the CloudTrail Event history holds them for 90 days; the
   trail of the project logs write events only.

## 19. Production deployment

Scope: for each requirement of a production deployment, the provision of the repository and the
addition by the organisation that operates the account. "Limitations": [`docs/threat-model.md`](threat-model.md),
[section 10](threat-model.md#10-limitations-of-the-deployment).

| Production requires | The repository provides | The organisation adds |
| --- | --- | --- |
| One account per environment | The `prod` release stage of an account ([section 4](#4-release-stage)). Environments of one account are not isolated from each other (limitations). | The accounts, and service control policies and IAM Identity Center assignments that restrict the account administrator (limitations). |
| Separation of duties | One identity per type of change: account administrator, pipeline, key administrator, backup administrator, restore operator, eraser ([section 2](#2-roles-and-responsibilities)). `make test-account` reports every profile that can assume a role other than its own ([section 5.1](#51-verification-of-the-separation-of-duties)). | Principal lists in `local.toml` in which no principal is named for two roles ([section 3.2](#32-configuration-file-localtoml)). |
| Keys out of reach of the pipeline | In the `prod` release stage: the policies of the HMAC, vault and Memory keys deny the actions of `PROTECTED` ([`infra/stacks/keys.py`](../infra/stacks/keys.py)) to all principals except `pii-token-key-admin`; the backup key is administered by `pii-token-backup-admin` only; the pipeline may not change a `Keys` or `Backup` stack or delete any stack ([section 4](#4-release-stage)). A change of a key policy follows [section 14](#14-change-of-a-key-policy). | Nothing further. |
| Notification of incidents | Alarms and key changes are published to the topic `pii-token-<env>-alerts` ([section 8.1](#81-alerts)). | Subscriptions of the people who respond; a trail that logs management events is kept running ([section 16](#16-limitations)). |
| Backups that survive the account administrator | A daily backup plan with a retention of 35 days, a backup key of its own, and a restore only by `pii-token-restore` ([sections 11](#11-backups) and [12](#12-restore-from-a-backup)). | A backup account with a copy rule, and Vault Lock ([section 13](#13-vault-lock)). |
| Deployment by a pipeline | CI runs `make check` and `make audit`; environments are deployed by an operator with the pipeline's profile, which holds the permissions of the policy intended for CI ([section 2](#2-roles-and-responsibilities)). | A role for the pipeline with federated credentials, and an approval before a deployment to `prod` (limitations). |
| Sign-in of users | Test users with passwords, without a second factor ([section 7](#7-test-users-and-agent-invocation)). | Sign-in through the organisation's identity provider, which enforces the second factor (limitations). |
| Access to records | Rules that decide by group, audience and client (limitations). | Authorisation per record in the tools (limitations). |
| Gradual release of a function | CodeDeploy shifts all requests at once and rolls back on the error alarm ([section 6](#6-deployment)). | A canary configuration, once traffic is steady (limitations). |
| Retention | Settings per environment for the vault, Memory and the log groups, and per account for the model invocation log ([section 18.1](#181-retention)). | Values from the retention schedule of the organisation. |
| Erasure of a person's data | `make erase` by the eraser role, and the procedure of [section 18.2](#182-erasing-a-persons-data). | The controller's register of requests; the repetition of erasures after a restore ([section 18.2](#182-erasing-a-persons-data)). |
| An audit record that outlasts its administrators | Log entries that name the user, the record and the tokens of every tool result and of every restore, and an alarm on an answer that restores more than 20 tokens ([section 18.3](#183-audit-record)). The entries are in log groups with a retention of 30 days by default ([section 18.1](#181-retention)). | Storage of the entries that the account administrator cannot change, with the retention of the audit requirements; a bound of the alarm set from the environment's traffic ([section 16](#16-limitations)). |
