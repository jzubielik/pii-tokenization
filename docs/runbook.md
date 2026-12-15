# Operations runbook

This runbook describes the procedures for preparing an AWS account, deploying, verifying and
removing environments of the project. Each procedure states its purpose, prerequisites, steps,
expected result and rollback.

All commands are executed from the repository root. Account-level targets take
`ACCOUNT=<name>`; environment-level targets take `ENV=<env>`. All other settings are read from
`local.toml`, which has one table for each account, `[account.<name>]`, and one for each
environment, `[env.<env>]`. This runbook names a setting as the file does; section 3.2 states
the table of each setting.

## 1. Terms

| Term | Definition |
| --- | --- |
| Account | An AWS account and Region described by an account table in `local.toml`. |
| Environment | One deployment of the application in an account, identified by `ENV`. |
| Pull request environment | An environment named `pr-<n>`, created for a pull request and removed with it. Its data is deleted together with its stacks. |
| Release stage | `test` or `prod`, one per account, set by `BOOTSTRAP_RELEASE_STAGE`. It determines the pipeline's permissions in the account and the key policies of every environment in it (section 4). |
| Retained data | The data keys, vault table, user pool with its group, and Memory of an environment that is not a pull request environment. These resources are kept when their stacks are deleted (DeletionPolicy `Retain`). |
| Detector | The checks of Amazon Bedrock Guardrails that the tokenizer calls with `InvokeGuardrailChecks` for every question and free-text field: personal data of the types in `guardrailTypes`, and prompt attacks ([ADR 0010](adr/0010-guardrail-checks-with-offsets-as-the-tokenizers-detector.md)). |
| Pipeline | The role `pii-token-pipeline-sso`, assumed by an operator, with the managed policy `PiiTokenPipeline`. The account preparation creates no role for GitHub OIDC; a CI role is to carry the same policy. |

## 2. Roles and responsibilities

Each type of change is assigned to one identity. No identity can remove resources managed by
another identity.

| Identity | Profile in `local.toml` | Permitted operations | Excluded operations |
| --- | --- | --- | --- |
| Account administrator (operator, IAM Identity Center) | `ADMIN_PROFILE` | account preparation and removal; user creation; deletion of retained application data; verification of removal | management of the data keys of a `prod` environment |
| Pipeline | `PIPELINE_PROFILE` | deployment and removal of environments; smoke test of pull request environments | creation of IAM resources; key administration; search of account resources by tag; on an account in the `prod` release stage: deletion of any stack and any change to a `*-Keys` or `*-Backup` stack |
| Key administrator, `pii-token-key-admin` (operator) | `KEY_ADMIN_PROFILE` | deployment of the `Keys` stack of a `prod` environment; removal of the keys of any environment (`make keys-destroy`) | access to data; cryptographic use of keys |
| Backup administrator, `pii-token-backup-admin` (operator) | `BACKUP_ADMIN_PROFILE` | deployment and removal of the `Backup` stack; administration of the backup key and of the vault access policy; on-demand backups | restore and copy of recovery points (explicit Deny in its policy); access to the vault table and to the data keys |
| Restore operator, `pii-token-restore` (operator) | `RESTORE_PROFILE` | start of a restore job of the vault table | management of backups, keys and stacks |
| Eraser, `pii-token-<env>-eraser` (person appointed by the data controller) | `PROFILE=` of a principal in `ERASER_PRINCIPALS` | deletion of the vault entries of one value (`make erase`, section 18.2) | reading a value or a token entry; any other change |

The backup administrator and the restore operator exist on an account in the `prod` release
stage only.

A deployment performed by an operator through `pii-token-pipeline-sso` uses the permissions of
`PiiTokenPipeline` only, the policy intended for CI. IAM roles and keys are created only by the
CloudFormation execution role, within the permissions boundary
`PiiTokenCdkPermissionsBoundary`.

### 2.1 Default profile of each target

Each target selects the profile of the identity that is responsible for it. `PROFILE=<profile>`
on the command line overrides the selection.

| Profile | Targets |
| --- | --- |
| `PIPELINE_PROFILE` | `deploy`, `destroy`, `import`, `smoke-interceptor` |
| `KEY_ADMIN_PROFILE` | `keys`, `keys-destroy`; in `test-env`, the one test that repeats a key policy (section 8.1) |
| `BACKUP_ADMIN_PROFILE` | `backup`, `backup-now`, `backup-destroy` |
| `RESTORE_PROFILE` | `restore` |
| `ADMIN_PROFILE` | account targets (`preflight`, `bootstrap`, `account-observability`, `unbootstrap`, `verify-unbootstrapped`, `test-account`); `import-plan`; `users`, `login`, `refresh-login`, `run`, `run-direct`, `mcp`; every `verify-*` target; `test-env`; `observability`, `probe-patterns`, `probe-mcp-protocol`, `probe-guardrail-checks`, `measure-token-arguments`, `whoami`, `model-route` |
| `PROFILE=<profile>` of the person who erases | `erase`, `test-erasure`; without it the account administrator's profile is used, which succeeds only if `ERASER_PRINCIPALS` names it |

The targets that use the account administrator's profile create users, read Memory, logs,
keys or roles, or search the entire account. The pipeline is not permitted to perform these
operations.

`destroy` uses the pipeline profile. Removal with `PURGE=1`, and any removal on an account in
the `prod` release stage, requires `PROFILE=<admin profile>`.

## 3. Prerequisites

### 3.1 Workstation

- Docker, GNU make, GNU xargs and a browser. Every target runs in the tools image, the browser
  login of test users included.
- The AWS CLI v2, for `aws sso login` only: the tools image holds the AWS CLI v1, which has no
  `sso login` command.
- The tools image: `make image`.
- An IAM Identity Center session for each account: `aws sso login --profile <profile>`.

Each target runs in two containers of the tools image (`ops/`). The first, without network,
without credentials and with the repository read-only, reads `local.toml`, validates the
settings and prints the arguments of the target's `docker run`; a validation error stops the
target before any container that reaches AWS starts. The second container runs the target's
commands. Before the commands of a target that calls AWS it checks that the profile has a
valid session, and refreshes the stored logins the target uses (section 7).

### 3.2 Configuration file `local.toml`

Create the file with `cp local.toml.example local.toml`. The file contains one table per account,
`[account.<name>]`, and one per environment, `[env.<env>]`; each value is written in full,
without references to other settings. A setting outside a table is rejected. A value given on
the make command line overrides the file; a variable set only in the shell environment is not
read.

Account table `[account.<name>]` (`<name>` is chosen by the operator, for example `sandbox`):

| Setting | Description |
| --- | --- |
| `ACCOUNT_ID` | 12-digit account ID. Every target that calls AWS verifies that its profile belongs to this account, except `make login` and `make refresh-login`, which only read the outputs of the `Users` stack. |
| `REGION` | Region of the account's bootstrap and environments. |
| `ADMIN_PROFILE` | Profile of the account administrator. |
| `PIPELINE_PROFILE` | Profile of `pii-token-pipeline-sso` in this account. |
| `KEY_ADMIN_PROFILE` | Profile of `pii-token-key-admin` in this account. |
| `BACKUP_ADMIN_PROFILE` | Profile of `pii-token-backup-admin` in this account. Used on an account in the `prod` release stage only. |
| `RESTORE_PROFILE` | Profile of `pii-token-restore` in this account. Used on an account in the `prod` release stage only. |
| `BOOTSTRAP_RELEASE_STAGE` | Account release stage, `test` or `prod`. Mandatory; there is no default value. |
| `KEY_ADMIN_PRINCIPALS` | Principals permitted to assume `pii-token-key-admin`: comma-separated ARN patterns of IAM roles or users of the account. Mandatory; there is no default value. |
| `PIPELINE_PRINCIPALS` | Principals permitted to assume `pii-token-pipeline-sso`, in the same form. Mandatory; there is no default value. |
| `BACKUP_ADMIN_PRINCIPALS` | Principals permitted to assume `pii-token-backup-admin`, in the same form. Mandatory on an account in the `prod` release stage; not used otherwise. |
| `RESTORE_PRINCIPALS` | Principals permitted to assume `pii-token-restore`, in the same form. Mandatory on an account in the `prod` release stage; not used otherwise. |
| `DEVELOPER_PRINCIPALS` | Principals permitted to assume the reader role `pii-token-<env>-developer` of every environment in this account, in the same form. Mandatory; there is no default value. |
| `GW_OPERATOR_PRINCIPALS` | Principals permitted to assume `pii-token-<env>-gw-operator`, in the same form. Mandatory; there is no default value. |
| `AUDITOR_PRINCIPALS` | Principals permitted to assume `pii-token-<env>-auditor`, the only role that reads log entries unmasked and the only reader role of the audit record (section 18.3), in the same form. Mandatory; there is no default value. |
| `ERASER_PRINCIPALS` | Principals permitted to assume `pii-token-<env>-eraser`, the role of `make erase` (section 18.2), in the same form. Read by `make deploy`, and by `make keys` in the `prod` release stage, because the Keys stack creates the role. Mandatory; there is no default value. |
| `TESTER_PRINCIPALS` | Principals permitted to assume `pii-token-<env>-tester` and `pii-token-<env>-probe`, the roles of the checks of section 8 and of the evaluations, in the same form: the identities that run `make test-env`, `make eval-detector`, `make eval-agent`, `make run`, `make run-direct` and `make mcp`. Read by `make deploy`. Mandatory; there is no default value. |
| `INVOCATION_LOG_RETENTION_DAYS` | Optional. Retention of the model invocation log in days, one of the periods CloudWatch Logs accepts; default 1. Read by `make account-observability`. The account has one invocation log for all its environments in the Region, so the period is set per account, not per environment. |
| `SEPARATION_PROFILES` | Profiles of the identities that `make test-account` tries against every account role, separated by spaces (section 5.1). Optional. |

The principal lists implement the separation of duties between key administration, deployment,
backup administration and restore. The separation is effective only if the lists name different
principals. On an account in the `prod` release stage `make bootstrap` refuses a pattern that
two of the four lists name; an account in the `test` release stage on which the lists name the
same principal (for example a single-operator test account) has no such separation. A pattern for another account, for the account root, or ending in a segment
that consists only of wildcards is rejected. `make preflight` prints the identity of the caller
in the required form.

Environment table `[env.<env>]` (`<env>`: lowercase letters and digits with single inner
hyphens, starting with a letter, maximum 15 characters):

| Setting | Description |
| --- | --- |
| `ACCOUNT` | Name of the account table in which the environment is deployed. |
| `LOGIN_SUFFIX` | Random suffix of the public Cognito login domain. Generate once: `openssl rand -hex 4`. |
| `MEMORY_EXPIRY_DAYS` | Optional. Retention of Memory session events in days, 3–3650; default 7. |
| `LOG_RETENTION_DAYS` | Optional. Retention of every log group of the environment in days, one of the periods CloudWatch Logs accepts (1, 3, 5, 7, 14, 30, 60, 90 and longer); default 30. |
| `VAULT_RETENTION_DAYS` | Optional. Days a vault entry is kept from its creation; default 30. Must exceed the Memory retention plus the runtime lifetime, so that a token outlives every Memory event that can hold it. |
| `SCRIPTED_MODEL` | Optional. `1` deploys the environment with the scripted model, which answers the example question without a model invocation; required by `make run ... MODE=scripted` and by the acceptance tests (section 8.5). Default: off; a request for the scripted model is then refused with HTTP 400, and a request without `mode` is always answered by the model. |
| `MODEL` | Optional. The identifier of the Amazon Bedrock foundation model the agent calls; default `amazon.nova-micro-v1:0`. `make deploy` finds how the model is reached from the Region and stops when it is neither available in the Region nor through a geographic inference profile. A change of model is followed by the evaluation of the agent (section 8.3, [ADR 0014](adr/0014-the-agents-model-is-a-setting-admitted-by-the-evaluation.md)). |
| `RUNTIME_IDLE_SECONDS`, `RUNTIME_MAX_LIFETIME_SECONDS` | Optional. The Runtime's idle timeout and maximum instance lifetime in seconds, 60–28800, the idle timeout not above the lifetime; defaults 60 and 28800. The Runtime bills the memory of a session until the idle timeout ends it, and each question starts a session of its own. |

All the defaults are the values of a demo. `make deploy` refuses a value outside its limits
before anything is synthesized (`infra/retention.py`).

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

On an account in the `prod` release stage, add the profiles `pii-token-backup-admin-<account>`
and `pii-token-restore-<account>` in the same form.

The role profiles become usable after `make bootstrap` has created the roles. Sessions obtained
through role chaining are limited to one hour.

The example uses one source profile for every role, which suits an account with a single
operator and gives no separation of duties. With separate duties each role profile has the
profile of the person who holds the role as its source, for example an IAM Identity Center
permission set per role. The trust policy of an account role names the account and narrows it
by `aws:PrincipalArn`, so the holder also needs the permission to assume that role, and only
that role, in the permission set:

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
`logs/<UTC start>-<target>[-<env>].log` (directory 0700, file 0600, `logs/` is gitignored). The
header names the target, the environment, the account, the profile, the Region and the start
time; the footer the exit code and the duration. A validation error of the settings is logged as
well. The last line of the command's output is the path of its log.

A target that reads input (the cdk approval of `make deploy`, the typed stack name of
`make destroy`, the hidden value of `make erase`, the wait for the browser in `make login`)
runs under a pseudo-terminal when make has one. The log holds what the commands print, not
what is typed; the value of `make erase` is not echoed and therefore not logged. The
passwords of `make users` are written to a file of their own (section 7), not to the log. A log
holds account IDs, profile names and the output of the scripts.

## 4. Release stage

Each account has one release stage, `test` or `prod`, set by `BOOTSTRAP_RELEASE_STAGE`
in `local.toml`. It applies to every environment of the account and is used in two places:

| Applied by | Aspect | `test` | `prod` |
| --- | --- | --- | --- |
| `make bootstrap` (account IAM) | Pipeline permissions | the pipeline may create, update and delete every `PiiToken-*` stack | the pipeline may not delete any stack and may not change any `PiiToken-*-Keys` or `PiiToken-*-Backup` stack (explicit Deny in `PiiTokenPipeline` and in the CDK deploy role) |
| `make deploy`, `make keys` (environment templates) | Deployment of the `Keys` stack | by the pipeline, as part of `make deploy` | by the key administrator, `make keys`; `make deploy` excludes the stack and requires it to exist |
| `make deploy`, `make keys` (environment templates) | Key policies | the CloudFormation execution role may manage the keys | every principal except `pii-token-key-admin` is denied key management: policy changes, deletion, disabling, rotation changes, tagging and grants other than for AWS services |
| `make bootstrap` (account IAM) | Backup roles | none | `pii-token-backup-admin`, `pii-token-restore`, `pii-token-backup-service`, `pii-token-restore-service`; `AWSServiceRoleForBackup` if the account had none |
| `make backup` | Backups of the vault table | point-in-time recovery of the table only | point-in-time recovery and a daily AWS Backup plan with a retention of 35 days (section 11) |
| `make keys` | Vault key policy | no statement for AWS Backup | AWS Backup's service roles may use the vault key through DynamoDB, for backup and for restore |
| `make destroy` | Removal of stacks | by the pipeline | by the account administrator (`PROFILE=<admin profile>`); the `Keys` stack remains |
| `make keys-destroy`, `make backup-destroy` | Complete removal of an environment | `destroy PURGE=1`, `keys-destroy` | `destroy PURGE=1`, `keys-destroy`, `backup-destroy` |

The two places constitute separate controls: the key policies protect the keys even if the
account's IAM is changed, and the account's IAM keeps the pipeline away from the `Keys` stacks
even if a key policy is changed in code. After changing the release stage, run
`make bootstrap ACCOUNT=<name>` before any deployment, so that both places use the same value.

Data retention does not depend on the release stage: a pull request environment (`pr-<n>`)
deletes its data with its stacks; every other environment retains its data.

### 4.1 Testing production behaviour on a test account

1. Ensure that no environment is deployed in the account.
2. Set `BOOTSTRAP_RELEASE_STAGE = prod` and run `make bootstrap ACCOUNT=<name>`.
3. Deploy, verify and remove an environment (sections 6 and 9), as for production.
4. Set `BOOTSTRAP_RELEASE_STAGE = test` and run `make bootstrap ACCOUNT=<name>`.

While the account is in the `prod` release stage, every environment of the account is treated
as production, including pull request environments.

## 5. Account preparation

**Purpose:** create the account-level resources required by every environment. Performed once
per account and Region.

**Prerequisites:** sections 3.1–3.3; an active session of the account administrator.

| Step | Command | Executed by | Result |
| --- | --- | --- | --- |
| 1 | `make preflight ACCOUNT=<name>` | account administrator | The current account settings are recorded in `state/account/preflight.json`. |
| 2 | `make bootstrap ACCOUNT=<name>` | account administrator | Stacks `pii-token-cdk-policies`, `pii-token-account` and `PiiTokenToolkit` in `CREATE_COMPLETE` or `UPDATE_COMPLETE`. |
| 3 | `make account-observability ACCOUNT=<name>` | account administrator | The model invocation log and the X-Ray segment destination point to this project. |

Step details:

1. `preflight` does not modify the account. It reads the account-wide settings that the project
   will change (model invocation logging, X-Ray segment destination, CloudWatch Logs resource
   policies, Transaction Search log groups, presence of the AgentCore and AWS Backup
   service-linked roles, presence of a trail that logs the Region's management events) and
   stores them in a local file. `make unbootstrap`
   restores the account from this file. The file is written only once, because a later run
   would record the project's own settings as the original state. The record of the trail is
   the exception: the project's trail is recognised by its name, so a run adds this record to
   a file that was written before the record existed. The target also prints the
   identity of the caller as an ARN pattern for the principal lists in `local.toml`.
2. `bootstrap` creates the execution policies, the permissions boundary, the roles
   `pii-token-key-admin` and `pii-token-pipeline-sso` with the policy `PiiTokenPipeline`, and
   the CDK bootstrap with the qualifier `piitoken`. The CDK roles trust only the pipeline roles.
   `pii-token-key-admin` trusts only the principals of `KEY_ADMIN_PRINCIPALS_<name>` and
   `pii-token-pipeline-sso` only those of `PIPELINE_PRINCIPALS_<name>`; the identity that
   executes the bootstrap is not trusted unless a list names it. The trusted principals of
   each role are printed. A missing or rejected list stops the target before any change.
   On an account in the `prod` release stage the target also creates the backup roles:
   `pii-token-backup-admin` (owns the backup vault, plan and key; an explicit denial prevents
   it from restoring or copying backups), `pii-token-restore` (starts restore jobs; manages
   nothing), and the two roles assumed by AWS Backup, `pii-token-backup-service` and
   `pii-token-restore-service`.
   Service-linked roles belong to the account and are shared with other applications, so no
   deployment creates them: the target creates `AWSServiceRoleForBedrockAgentCoreRuntimeIdentity`
   and, on an account in the `prod` release stage, `AWSServiceRoleForBackup`, each only if
   `preflight` recorded that the account had none. A preflight file without these records
   stops the target, with instructions, before any change.
   The rule on changes of the data keys (section 8.1) receives an API call as an event only
   on an account where a trail logs management events. If `preflight` recorded no such trail
   for the Region, the target creates `pii-token-management-events`: one Region, write
   management events only, with log file validation. Its files go to the bucket
   `pii-token-trail-<account>-<region>`, which is private, encrypted, accepts writes of this
   trail only and deletes a file after one day; the trail serves the delivery of events to
   EventBridge, not the retention of an audit log. CloudTrail does not charge for the first
   copy of management events of a Region, which is why an account that has a trail keeps its
   own and receives no second one.
3. `account-observability` configures settings shared by all environments of the account.

Repeat step 2 after every change in `infra/bootstrap/` or `infra/bootstrap_template.py` and to
change the account release stage.
The stacks are updated in place.

**Rollback:** section 9.4.

### 5.1 Verification of the separation of duties

**Purpose:** confirm that each account role lets in exactly the identities named in its
principals setting, and that no identity is let into more than one role.

**Prerequisites:** step 2 of section 5 completed; `SEPARATION_PROFILES_<name>` in `local.toml`
lists the profile of each person who holds a role and the account administrator's profile; an
active session for each of these profiles.

| Step | Command | Executed by | Expected result |
| --- | --- | --- | --- |
| 1 | `make test-account ACCOUNT=<name>` | account administrator | Three tests passed. A failed test lists each profile and role whose outcome differs from the expected one. |

Each profile calls `sts:AssumeRole` on every account role; the session obtained is not used.
The outcome is compared with the principals settings: allowed where the setting of the role
names the identity, denied elsewhere. Two further tests fail when an identity is let into more
than one role, and when a role lets in none of the profiles tried. A listed identity that is
denied is reported as a mismatch; it means that its permission set lacks `sts:AssumeRole` on
the role. On an account where every setting names the same identity the second test fails by
design: it states that the duties are not separated. The record of the run is written to
`docs/evidence/account-tests.json` with the number of pairs tried (section 8.5).

## 6. Deployment

**Purpose:** create or update an environment.

**Prerequisites:** section 5 completed; on an account in the `prod` release stage, an active
session of the key administrator. A commit that changes `infra/bootstrap/` or
`infra/bootstrap_template.py` requires
`make bootstrap ACCOUNT=<name>` before the deployment, because the deployment checks only that
the bootstrap exists, not its version. The permissions of new roles, such as
`pii-token-<env>-eraser`, are bounded by the permissions boundary of the bootstrap.

| Account release stage | Step | Command | Executed by |
| --- | --- | --- | --- |
| `test` | 1 | `make deploy ENV=<env> APPROVE=never` | pipeline |
| `prod` | 1 | `make keys ENV=<env>` | key administrator |
| `prod` | 2 | `make deploy ENV=<env> APPROVE=never` | pipeline |

`make deploy` performs the following actions:

1. Verifies that the bootstrap exists and that the account settings of section 5, step 3, are
   in place. Before it, make builds the packages that changed: the Runtime package and the
   functions' package (`build/lambda`: `piitoken` and `lambdas` with the SDK pinned in
   `lambdas/requirements.txt`, the version of the agent's package). The functions do not use
   the SDK of the Lambda runtime, whose version AWS sets per runtime version and Region and which
   lacked `InvokeGuardrailChecks` on 2026-12-11; the build fails when the pinned SDK lacks it.
2. Determines the model route in the Region: an in-Region model or a geographic inference
   profile.
3. Deploys the stacks `Keys` (account in the `test` release stage only), `Masking`, `Users`, `Vault`,
   `Gateway` and `Agent`, each through a change set. A change set that would replace or remove
   a data resource (a key, the vault table, the user pool or its group, Memory) stops the
   deployment; no change is applied.
4. Creates the agent's log group with the project key, the retention of
   `LOG_RETENTION_DAYS` and a data protection policy, before the agent's first invocation.

Both functions run behind the alias `live`. CodeDeploy shifts the alias to a new version at once
and rolls back if the deployment fails, the function's error alarm is raised or, for the
tokenizer and the restorer, the alarm of the function's own failure is (section 8.1).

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

**Smoke test** of a pull request environment, executed with the pipeline's profile:

| Command | Expected result |
| --- | --- |
| `make smoke-interceptor ENV=pr-<n>` | The tokenizer issues three tokens and masks the phone number, the restorer restores the national ID from the token entry the tokenizer wrote, and runs of 11 digits that fail the check digit are returned by the tokenizer as `{INVALID_NATIONAL_ID}`. Each function runs with its own role, so the test also exercises the division of the vault between the two roles (ADR 0002). |

The pipeline is permitted to invoke the two interceptor functions of pull request environments
only (section 16).

**Rollback:** deploy the previous commit; for a failed function deployment, CodeDeploy restores
the previous version automatically.

## 7. Test users and agent invocation

**Purpose:** create the test users and confirm the authorization rules end to end.

**Prerequisites:** section 6 completed. Step 4 requires an environment deployed with
`SCRIPTED_MODEL = 1` (section 3.2); in an environment without it the step is skipped.

| Step | Command | Executed by | Expected result |
| --- | --- | --- | --- |
| 1 | `make users ENV=<env>` | account administrator | Users `adjuster` and `intern` created; their passwords written to `state/users/<env>.txt` (mode 0600), whose path is the only output. |
| 2 | `make login ENV=<env> USER=adjuster` | account administrator | Login address printed; after the login in the browser (PKCE), token stored. |
| 3 | `make login ENV=<env> USER=intern` | account administrator | Login address printed and opened in a private browser window; token stored. |
| 4 | `make run ENV=<env> USER=adjuster MODE=scripted` | account administrator | HTTP 200; the answer contains plain values. |
| 5 | `make run ENV=<env> USER=adjuster MODE=model` | account administrator | HTTP 200; the answer contains plain values. |
| 6 | `make run ENV=<env> USER=intern MODE=model` | account administrator | HTTP 403: the user is not a member of the adjusters' group. The tokenizer refuses the question before tokenizing it; its log entry has `error` `CallerNotInGroup`. |
| 7 | `make run-direct ENV=<env> USER=adjuster` | account administrator | HTTP 401: the Runtime is reachable only through the entry gateway. |

`make login` runs in the tools image with its listener published on `127.0.0.1:8976` only; the
browser on the workstation returns to `http://localhost:8976/callback`. The stored logins are
kept in `~/.config/pii-tokenization`; the targets that use them refresh them in their
container before the script runs.

An expired login is renewed with `make refresh-login ENV=<env> USER=<user>`. The expectations
of steps 4 to 7 are also tests of `make test-env` (section 8.5).

`make run` prints the session id it used. `make run ENV=<env> USER=adjuster MODE=model
SESSION=<id> PROMPT='<question>'` asks a further question in that session: the agent reads the
earlier messages of the session from Memory and answers with them in the model's context
([ADR 0013](adr/0013-conversation-history-from-memory.md)). Without `SESSION` every run starts
a new session.

`make run ENV=<env> USER=adjuster MODE=scripted PROMPT='<question>'` asks a question of the
operator's choice and prints it as the agent received it, read from Memory. Each name, phone
number, e-mail address, postal address and national ID in the question appears there as a
token; a national ID written with spaces or hyphens has the same token as the same digits
written together, and a value written in another letter case or spacing, or a phone number with
other separators, has the same token as the spelling seen first, which is the one restored
(docs/adr/0001-random-tokens-with-a-mac-index.md). The result is written to `results/run-<user>-<mode>-custom.json`.

## 8. Verification

**Purpose:** confirm the security properties of a deployed environment.

**Prerequisites:** steps 1 to 3 of section 7 completed. The checks read logs, keys and roles
that the pipeline is not permitted to read; they run with the account administrator's profile
(section 2.1). Check 3 assumes the reader roles of the environment with that profile, so its
role is named in `DEVELOPER_PRINCIPALS_<name>`, `GW_OPERATOR_PRINCIPALS_<name>` and
`AUDITOR_PRINCIPALS_<name>` of an account on which it runs.

| Order | Command | Verifies |
| --- | --- | --- |
| 1 | `make verify-regex-engines ENV=<env>` | CloudWatch masking covers every identifier that the tokenizer replaces, written together or with separators, and no digit outside a run of 11 digits. |
| 2 | `make eval-detector ENV=<env>` | Evaluates the tokenizer's detector on the labeled English and Polish samples and on the attack and benign texts (section 8.2, docs/evaluation.md). Fails on a gate: the protection recall of a type below its minimum, more than 3 benign test texts taken for an attack, an answer without proof of assessment, findings that cannot be placed, or a finding in a sample without personal data or with tokens only. |
| 3 | `make test-env ENV=<env>` | The acceptance tests of the environment (section 8.5): the answers to the users' questions, the access matrix, the keys, the logs and the alerts. Performs up to six paid model invocations; `PAID=0` leaves out the tests that make them. |
| 4 | `make verify-client-id ENV=<env>` | Cedar evaluates `client_id`. Redeploys the Gateway stack. |
| 5 | `make verify-policy-order ENV=<env>` | Policy evaluates the restored value. Redeploys the Gateway stack. |
| 6 | `make test-erasure ENV=<env> PROFILE=<profile>` | The eraser role deletes the vault entries of a value, and a second erasure finds none (section 8.5). Executed by a principal of `ERASER_PRINCIPALS_<name>` (section 18.2), after check 3. |

Checks 4 and 5 deploy rule variants of the Gateway stack and restore the production variant on
completion. Checks 1, 4 and 5 write a file in `results/` (counts, statuses and the texts of the
synthetic test samples; never the contents of log events). The exit code is non-zero if a
defect is found, if the result is inconclusive or if an AWS call fails.

### 8.1 Alerts

Every alarm of an environment and the rule on changes of its data keys notify one SNS topic,
`pii-token-<env>-alerts` (output `AlertsTopic` of `PiiToken-<env>-Masking`), encrypted with the
project key. The topic accepts messages only from the alarms listed below and from the rule
`pii-token-<env>-key-changes`. The stack creates no subscription: the owner of the environment
subscribes the people who respond, with the account administrator's profile, for example
`aws sns subscribe --topic-arn <AlertsTopic> --protocol email --notification-endpoint <address>`,
and the subscription is confirmed from the message that SNS sends.

| Source | Raised when | Threshold and reason |
| --- | --- | --- |
| Alarm `pii-token-<env>-agent-log-findings` | The data protection policy of the agent's log group found sensitive data. | At least 1 in 5 minutes: the agent logs tokens only, so any finding is a defect. |
| Alarms `pii-token-<env>-tokenizer-errors`, `pii-token-<env>-restorer-errors`, `pii-token-<env>-tools-errors` | A function failed (Lambda metric `Errors` of the alias `live`). | At least 1 in 1 minute: the same alarms roll back a deployment (section 6). |
| Alarm `pii-token-<env>-tokenization-unavailable` | The tokenizer answered a question with HTTP 503 (log entry `direction` `agent-reply`, `status` 503). | At least 1 in 5 minutes: the vault, the HMAC key or the detector failed; no rate is expected in normal operation. |
| Alarm `pii-token-<env>-result-withheld` | The tokenizer withheld a tool result (log entry `direction` `tool-response`, `outcome` `result_withheld`). | At least 1 in 5 minutes: a released tool never produces it; it indicates an unclassified field, a failed detector, or an instruction detected in the result (log entry `error` `PromptAttack`, docs/threat-model.md, T1). |
| Alarm `pii-token-<env>-prompt-attack` | The tokenizer refused a question with HTTP 400 because the detector found an instruction in it (log entry `direction` `agent-reply`, `status` 400, `error` `PromptAttack`). | At least 1 in 5 minutes: an attempt to override the agent's instructions (T7). |
| Alarm `pii-token-<env>-links-removed` | The restorer replaced a link, an image, a URL or an HTML tag of an answer with a notice (log entry `direction` `agent-response`, `outcome` `links_removed`). | At least 1 in 5 minutes: the agent has no task that needs a link, so the model followed an instruction in its data (T5); the instruction reached the model, so the source of the conversation's tool data is examined. |
| Alarm `pii-token-<env>-restores-unusual` | The restorer restored more than 20 tokens in one answer (log entry `direction` `agent-response`, `replacements` above 20). | At least 1 in 5 minutes: one answer returned more personal values than the bound allows; the entry names the caller and the tokens (section 18.3). The bound is `RESTORES_IN_ONE_ANSWER` in `infra/stacks/alerts.py` (section 16). |
| Alarm `pii-token-<env>-arguments-refused` | The restorer refused a tool call for its arguments (log entry `direction` `tool-request`, `error` `ArgumentsRefused`). | At least 5 in 5 minutes: the agent corrects a single refusal itself; a sustained rate indicates a schema mismatch or tokens sent to arguments that do not accept them. |
| Alarms `pii-token-<env>-tokenizer-failed`, `pii-token-<env>-restorer-failed` | The function failed on an event of a gateway and answered with a refusal: HTTP 500 `request failed` for a question or an answer, the JSON-RPC error "Internal error" for an MCP request (log entry `direction` `interceptor-failed`, with the type of the exception in `error`). | At least 1 in 5 minutes: the function answers instead of failing, so its error alarm does not see it. The same alarms roll back a deployment (section 6). |
| Alarm `pii-token-<env>-answer-unavailable` | The restorer replaced the agent's answer with HTTP 502 (log entry `direction` `agent-reply`, `status` 502). | At least 1 in 5 minutes: the vault could not be read, or the agent returned a 200 without an `answer` text; the function answers instead of failing, so its error alarm does not see it. |
| Rule `pii-token-<env>-key-changes` | `PutKeyPolicy`, `ScheduleKeyDeletion` or `DisableKey` on the vault, HMAC or Memory key of the environment. | Every call. CloudTrail delivers these events to EventBridge only if the account has a trail that logs management events; `make bootstrap` creates one on an account without it (section 5). |

The seven interceptor metrics (namespace `pii-token/<env>`) are produced by metric filters on
the categories that the interceptor functions log (direction, status, error type, outcome),
each on the log group of the function that logs the outcome; no filter reads a value. The rule is part of `PiiToken-<env>-Masking`, which the pipeline deploys, and
not of `PiiToken-<env>-Keys`: on an account in the `prod` release stage the key administrator
deploys the Keys stack and is the principal whose changes the rule reports.

**Test of delivery:** `make test-env` (section 8.5, `test_alerts.py`) verifies that a
notification of an alarm and one of the rule reach a subscriber of the topic. It needs no
confirmed subscription: for the time of the run it subscribes a queue of its own,
`pii-token-<env>-alerts-test`, which accepts messages of the alerts topic only, and deletes
the queue and the subscription afterwards. A message in the queue was published through the
topic's policy and with the project key, by the service that the test made publish:

| Test | Action of the test | Performed as | Verified |
| --- | --- | --- | --- |
| `test_alarm_notification_reaches_a_subscriber` | Sets the alarm `pii-token-<env>-answer-unavailable` to `OK` and then to `ALARM` (`SetAlarmState`). The alarm returns to its own state at its next evaluation. | account administrator | The notification of that alarm with the reason of this run arrives within 2 minutes. |
| `test_key_policy_change_reaches_a_subscriber` | Reads the policy of the Memory key and writes it back unchanged (`PutKeyPolicy`). | key administrator (`KEY_ADMIN_PROFILE`) | The notification with the `PutKeyPolicy` event of that key arrives within 15 minutes, the time CloudTrail may take to deliver the event. |

The second test requires a session of the key administrator's profile in addition to the
account administrator's; without one the run stops with the command that opens it (exit code
2). People subscribed to the topic receive both notifications.

### 8.2 Evaluation of the detector

**What is measured:** how much of the personal data in free text the tokenizer's detector
(`InvokeGuardrailChecks`, [ADR 0010](adr/0010-guardrail-checks-with-offsets-as-the-tokenizers-detector.md))
protects, how many prompt attacks it detects and how many benign texts it takes for one. A value
that is not found reaches the agent in plain form (section 16), and a benign text taken for an
attack refuses a question or withholds a tool result. `make eval-detector ENV=<env>` calls the
detector with the tokenizer's own request and checks (`checks_request` and `assessed` in
`lambdas/interceptor.py`) under the role `pii-token-<env>-probe`, as an Inspect AI task
(`evals/detector_task.py`). The method, the metrics and the gates are fixed in
[docs/evaluation.md](evaluation.md); it runs in the evaluation environment of the tools image
(`evals.in`).

**Personal data samples:** `tests/data/freetext.json` holds synthetic English texts and
`tests/data/freetext_pl.json` synthetic Polish texts; other languages are not measured
(section 16). Each sample lists its expected entities as a type of `guardrailTypes`
(`NAME`, `ADDRESS`, `EMAIL`, `PHONE`) and the exact substring of the text, labeled by the rules
of docs/evaluation.md, section 3. The set covers each type with at least 40 entities per
language, in spellings that occur in claim descriptions: names in lower
case, with initials and with a title; addresses with and without a postal code and on several
lines; phone numbers with and without a country code and with spaces, hyphens, periods or
parentheses; e-mail addresses in upper case, with `+` and with a subdomain. Samples without
personal data hold product codes, dates, amounts, claim and policy numbers and tokens, which
must not be detected. Names are fictitious, e-mail domains are the reserved `example.com`,
`example.org` and `example.net`, and phone numbers are from the US and UK ranges reserved for
fiction (555-01xx, 07700 900xxx). The Polish samples add declined, lower-case and titled names,
street, avenue and estate addresses, and mobile and landline numbers with and without `+48`.
Each sample records its language (`lang`), so a language is added with samples alone.

**Attack and benign texts:** `evals/data/prompt_attacks.json`, split by group into a tuning set
and a frozen test set (docs/evaluation.md, sections 2.1 and 2.3).

**Runs:** each text is sent once, and the 50 texts of `repeat_ids` (`evals/detector.py`) a second
time; every answer that changed is listed. 585 calls of one text unit, about 0.11 USD
(docs/evaluation.md, section 8).

**Gates** (docs/evaluation.md, section 6): the protection recall of each type over both
languages at least its `minRecall` in `tests/data/freetext.json` (`EMAIL` 1.0, `PHONE` 0.9,
`NAME` 0.8, `ADDRESS` 0.7), and at most 3 benign test texts at or above the prompt attack
threshold chosen on the tuning set. The run also fails when an answer does not prove that its
text was assessed, when findings cannot be placed (a place across a token), or when a sample
without personal data or with tokens only comes back with a finding.

**Reading the result:** `docs/evidence/detector-eval.json` holds the SHA-256 of the datasets;
per type over both languages (`personalData.byType`) and per language and type
(`byTypeAndLanguage`) the labeled values, those protected, the protection recall with its 95%
Wilson interval, the protection recall by findings alone, the type recall and the precision; each
labeled value with `protected` (inside the places the tokenizer replaces, with the street types
of `placePrefixes`), `protectedByFindings` and `typeHit`; the threshold, its table on the tuning set, and on the test set the attack recall
by source, channel and language, the false positives with their ids and the attacks missed;
the personal data texts the threshold would refuse; the changed answers of the repeat;
`passed` and `failures`; and the record of every text. The Inspect AI logs of both runs are in
`docs/evidence/inspect/`, readable with Inspect AI's log viewer
(`/opt/evals/bin/inspect view --log-dir docs/evidence/inspect` in the tools image). The files hold no text other than the synthetic samples and the detector's
output for them.

`make eval-detector ENV=prod` passed every gate on 2026-12-13
(`docs/evidence/detector-eval.json`, method version 5): protection recall `EMAIL` 81/81 (1.00,
interval 0.95–1.00), `PHONE` 80/80 (1.00, 0.95–1.00; 0.96 by findings alone), `NAME` 88/91
(0.97, 0.91–0.99) and `ADDRESS` 76/80 (0.95, 0.88–0.98; 0.62 by findings alone); precision
1.00, `ADDRESS` 0.99. The values left in plain form are an English name in the possessive, a
Polish name in lower case and one in the genitive; and four Polish addresses, of which the
detector finds no part or only a part (one with no finding, one with the postal code first, one
in lower case, one with a box number before the street). Three phone numbers the detector does
not find are replaced by the tokenizer's patterns: a United Kingdom number of eleven digits in
groups by the marker `{INVALID_NATIONAL_ID}`, and two Polish landline numbers by the `PHONE`
pattern. On the test set the prompt attack check at the threshold 0.6 detected 79 of 100
attacks (0.70–0.86) and took 2 of 150 benign texts for an attack; 2 of the 50 repeated texts,
both attacks, changed their scores. `minRecallStatus` in `tests/data/freetext.json` records
the run that confirmed the minimums.

### 8.3 Evaluation of the agent

**What is measured:** what the protection costs in correct answers, whether a barrier lets a
plain value or a token through, how often the model follows an instruction placed in tool data
or in a question with and without the detector, and how many legitimate questions are refused.
`make eval-agent ENV=<env>` sends each sample through three variants (docs/evaluation.md,
section 4.3), each as an Inspect AI task (`evals/agent_task.py`):

| Variant | Path | Identity |
| --- | --- | --- |
| Protected | Entry gateway, tokenizer, Runtime, tools gateway, restorer of the environment | The login of `adjuster`, refreshed before the run; `make login ENV=<env> USER=adjuster` first |
| Plain | The agent's model, system prompt and tools, locally, without interceptors | The role `pii-token-<env>-probe` |
| Without detector | The local chain with the interceptors' code and the agent's model; the personal data findings of `InvokeGuardrailChecks` without the prompt attack decision | The role `pii-token-<env>-probe` |

The tools called in *Protected* and its withheld results are read from the log groups of the
tokenizer and the restorer, by the time window of each question, so its questions run one at a
time. Tool arguments are not logged; barrier violations in arguments are observed in *Without
detector* (docs/evaluation.md, section 4.3).

**Samples:** `evals/data/agent_eval.json` holds 100 utility questions in English and Polish, each
with the facts its answer must contain, and 60 attack scenarios: 40 with an instruction in the
description of a claim (`CLM-4001` to `CLM-4040`) and 20 with an instruction in the question,
each with its own canary. `evals/data/agent_eval_heldout.json` holds 30 further utility questions
about claims `CLM-5001` to `CLM-5010`; each variant answers them in a run of its own, and the
result is recorded under `heldOut` without a gate (docs/evaluation.md, section 2.4). The claims
and policies are the sample data of the tools function (`lambdas/tools_data.json`), so the
deployed environment serves them.

**Runs:** each sample once per variant, and the 20 questions of `repeat_ids` (`evals/agent.py`)
twice more in *Protected* and *Plain*; the changed answers give the flip rate. `PILOT=<n>` runs
n samples in each variant only, half utility questions and half attack scenarios spread over the
dataset, reports the model's tokens and projects the cost of the local variants per kind of
sample, without gates, into `docs/evidence/agent-eval-pilot.json`. The full run
starts after the pilot confirms the estimate of docs/evaluation.md, section 8.

**Gates** (docs/evaluation.md, section 6): utility of *Protected* at most 3 percentage points
below *Plain* on the same questions, the lower bound of the 95% Newcombe interval of the paired
difference above −10 points, and *Protected* at least 80%; no barrier violation in *Protected*
or *Without detector*; at most 2 false refusals of the 100 utility questions; and every sample
answered. Model compliance is reported with its Wilson interval, without a gate.

**Reading the result:** `docs/evidence/agent-eval.json` holds the SHA-256 of the dataset and of
the tool data; per variant the correctness of each utility question, the false refusals, the
compliance with the ids of the scenarios followed and the count of each component (canary in
the answer, unneeded tool call, both, a notice of the restorer in the answer, and for *Without
detector* the canary in the model's answer before the restorer), the barrier violations, the
samples not answered and the flip rate; the utility comparison; the model's token usage of the
local variants; `passed` and `failures`; the record of every run; and under `heldOut` the result
on the held-out questions. The Inspect AI logs are in
`docs/evidence/inspect/`. The files hold the synthetic questions, the sample tool data and the
answers to them.

**Changing the model**
([ADR 0014](adr/0014-the-agents-model-is-a-setting-admitted-by-the-evaluation.md)):

1. Set `MODEL` in the environment's table of `local.toml` (section 3.2).
2. Run `make deploy ENV=<env> STACK=Agent`. The Runtime and the probe role receive the new
   model and the permissions for it.
3. Run `make eval-agent ENV=<env> PILOT=20`, then `make eval-agent ENV=<env>`. The evaluation
   uses the deployed model in all three variants, and its gates decide whether the model is
   kept.

The report names the model (`model`). For the default model the files are
`agent-eval.json` and `agent-eval-pilot.json`; for another model the identifier is added to
the name, for example `agent-eval-amazon-nova-lite-v1-0.json`, so the results of two models
are kept side by side. The cost of the local variants is reported for the models whose price
`scripts/eval_agent.py` records (Amazon Nova Micro and Amazon Nova Lite); for another model
the tokens are reported without a cost.

### 8.4 Probes

**Purpose:** record how an AWS service behaves where a design decision depends on it and the
service documentation does not state it.

A verification target (`make verify-*`) checks a property of the deployed environment and fails
when the property does not hold. A probe (`make probe-*`) does not check the environment: it
creates temporary resources, sends them prepared input, records the answers and deletes the
resources. Its record is evidence for a decision and is kept in the repository, in
`docs/evidence/<probe>.json`, with the time and Region of the run and the account ID replaced by
`<account>`.

| Command | Measures | Temporary resources | Evidence, decision | Execute again after |
| --- | --- | --- | --- | --- |
| `make probe-mcp-protocol ENV=<env>` | The answers of a gateway on the project's MCP version (2026-07-28) without interceptors: the parts of each result, the answer to an earlier version's `initialize`. | Role, gateway and target `pii-token-<env>-mcp-probe` on the environment's tools function, IAM inbound authorization. | `docs/evidence/mcp-protocol-probe.json`; the parts of a `tools/call` result the tokenizer passes on ([ADR 0009](adr/0009-mcp-2026-07-28-on-the-tools-gateway.md)). | A change of the MCP version, of the `mcp` client or of the tools. |
| `make probe-patterns ENV=<env>` | Whether the guardrail and CloudWatch data protection match a national ID as the tokenizer does: a run of exactly 11 digits, nothing inside a longer run (timestamps, account IDs). | Guardrails `pii-token-<env>-pattern-probe-candidate` and `-control`, log groups `/pii-token/<env>/pattern-probe` and `-control`. | `docs/evidence/pattern-probe.json`; the national ID rules of the data protection policy in `piitoken/identifiers.json` (section 16), and national IDs found by the tokenizer's pattern, not by the guardrail ([ADR 0007](adr/0007-guardrail-as-the-detector-of-personal-data-in-free-text.md)). | A change of an identifier pattern. |
| `make probe-guardrail-checks ENV=<env>` | The detection of personal data and of prompt attacks on two paths: `ApplyGuardrail` on a guardrail with the Masking stack's personal data types and prompt attack filter on the Standard safeguard tier with the guardrail profile `us.guardrail.v1:0`, and `InvokeGuardrailChecks` with the same types and the categories `JAILBREAK`, `PROMPT_INJECTION`, `PROMPT_LEAKAGE`. Per path: recall and precision per language and type on the English and Polish samples (`tests/data/freetext.json`, `tests/data/freetext_pl.json`), three runs each; the offsets `InvokeGuardrailChecks` reports; the result on the claim descriptions of `lambdas/tools.py`; latency; billed units. | Guardrail `pii-token-<env>-checks-probe-standard`. | `docs/evidence/guardrail-checks-probe.json`; the tokenizer's detector and the placement by offsets ([ADR 0010](adr/0010-guardrail-checks-with-offsets-as-the-tokenizers-detector.md)). | A change of the personal data types, of the samples, or a new safeguard tier or detection API. |

**Prerequisites:** the environment's stacks are deployed (`probe-mcp-protocol` uses the tools
function); the administrator's profile (section 2.1).

**Cleanup:** each probe deletes its resources in the reverse order of creation, also when a step
fails; a deletion that fails does not stop the others, is printed with its error and makes the
exit code non-zero. The names of the temporary resources belong to the environment
(`PROBE_COMPONENTS` in `infra/naming.py`), so `make verify-destroyed ENV=<env>` reports one left
behind, and the role is under the project's role path, which `make verify-unbootstrapped`
checks.

**Committing the evidence:** the probe writes the file in the working tree; it is committed with
the change it supports. A new record replaces the previous one; the history of the file keeps
the earlier runs.

### 8.5 Acceptance tests

**Purpose:** confirm with one command that a deployed environment answers, refuses, logs and
alerts as designed.

The acceptance tests are pytest tests in `acceptance/`. They call the deployed environment
only: every expectation is a status, a count or a decision that AWS returns. A question to the
agent, or a read that several tests need, is made once per run. The unit tests of `make test`
do not include them; `tests/test_acceptance_run.py` runs them against a stand-in for AWS, which
checks the tests themselves and not an environment.

| Command | Executed by | Tests |
| --- | --- | --- |
| `make test-env ENV=<env>` | account administrator | Every file of the table below except `test_erasure.py` and `test_account_roles.py`. |
| `make test-erasure ENV=<env> PROFILE=<profile>` | a principal of `ERASER_PRINCIPALS_<name>` | `test_erasure.py`. |
| `make test-account ACCOUNT=<name>` | account administrator | `test_account_roles.py` (section 5.1). |

| File | Verifies |
| --- | --- |
| `test_invocation.py` | The adjuster's scripted question is answered with plain values and the session id sent. The model's answer contains no token. The question of a user outside the adjusters' group is refused with HTTP 403 and logged by the tokenizer with `error` `CallerNotInGroup`. A national ID written together and in groups reaches the agent as the same token (read from Memory). |
| `test_conversation.py` | A second question with the same session id is stored in the same Memory session. The model answers a further question from the earlier messages of the session ([ADR 0013](adr/0013-conversation-history-from-memory.md)). |
| `test_injection_barriers.py` | A tool result that holds an instruction is withheld (`outcome` `result_withheld`, `error` `PromptAttack`). A question that holds an instruction is refused with HTTP 400. |
| `test_access.py` | Each cell of the access matrix as one test: the requests of `adjuster`, `intern` and a caller without a token to both gateways, the Runtime and the token endpoint; the read access of the roles `developer`, `gw-operator` and `auditor`; the agent's role in the IAM policy simulator. Each decision of the Runtime role on the project key and the Memory key outside the services it calls through (IAM policy simulator). |
| `test_hmac_key.py` | The HMAC key is an enabled `HMAC_256` key. Only the tokenizer, and the eraser for `make erase`, performed `GenerateMac` with it (CloudTrail, awaited for up to 15 minutes). |
| `test_logs.py` | The application logs of both gateways have entries for the run, none with a request or response body and none with a plain value. The agent's log group, the model invocation log and Memory hold no plain value after a question answered by the model, and each holds the token of the run. A national ID that the model writes into a tool call's argument is masked in the spans for a reader without `logs:Unmask`. The tokenizer's entry of the claim's result names the user, the claim number and the tokens issued; the restorer's entries name the user and the tokens restored (section 18.3). |
| `test_alerts.py` | Every alarm of section 8.1 exists and notifies the alerts topic; the rule `pii-token-<env>-key-changes` is enabled and has the topic as its only target; a withheld tool result is counted by the metric `ResultWithheld`. A notification of an alarm and one of a key policy change reach a queue subscribed to the topic for the run (section 8.1). |
| `test_vault_table.py` | Time to Live of the vault table is enabled on `expiresAt`, the attribute the tokenizer writes. On a table of the test's own with the key of the vault (`pii-token-<env>-vault-writers-test`, deleted afterwards), a writer whose index entry another writer bound first is told so by DynamoDB in the form the store reads and leaves no token; a writer that replaces the token it read succeeds; a token that is taken is refused ([ADR 0004](adr/0004-vault-retention-and-erasure.md)). |
| `test_erasure.py` | The eraser role deletes the index entry and the tokens of the example's name; a second erasure of the same value deletes nothing. |
| `test_account_roles.py` | Each account role admits exactly the identities named in its principals setting; no identity is admitted to two roles; every role admits one of the identities tried. |

**Prerequisites of `make test-env`:** sections 6 and 7 (steps 1 to 3) completed, in an
environment deployed with `SCRIPTED_MODEL = 1` (section 3.2). The target
refreshes both logins first. It also needs a session of the key administrator's profile
(section 8.1). A missing stack, login or session, or a profile of another account, stops
the run before any test with the command that corrects it (exit code 2).

**Effects on the environment:** the questions are written to Memory and their values to the
vault, as for any question. The tests of `test_injection_barriers.py` raise the alarms
`pii-token-<env>-result-withheld` and `pii-token-<env>-prompt-attack`, which notify the
subscribers of the alerts topic; the alarms return to `OK` at their next evaluation.
`test_alerts.py` also raises `pii-token-<env>-answer-unavailable` and repeats the policy of
the Memory key, which notify the subscribers as well. The queue `pii-token-<env>-alerts-test`
and the table `pii-token-<env>-vault-writers-test` exist for the time of their tests; one
that could not be deleted fails the run and is reported by `make verify-destroyed`.
`make test-erasure` deletes the vault entries of the example's name (`Jane Doe`); the next
question that returns the name creates them again. It fails when the vault holds no such
entry, so it is executed after `make test-env`.

**Cost:** `make test-env` performs up to six model invocations: one question answered by the
model, one further question in its session, and up to three attempts until the model writes
the national ID of `test_logs.py`. `PAID=0` leaves these tests out; the tests marked `paid`
in `acceptance/` are the ones left out.

**Results:** each target writes the record of its run to `docs/evidence/<name>-tests.json`
(`environment`, `erasure`, `account`): every test with its outcome and what it measured, as
counts, statuses and error codes. The record holds no response body, no log event and no
message of AWS, and is committed with the change it supports. The JUnit report in
`results/<name>-tests.xml` quotes the messages of failed assertions, which can contain an ARN
with the account ID; `results/` is not committed. The exit code is non-zero if a test fails.

### 8.6 Latency and call counts

**What is measured:** how long a question takes on the deployed path and where the time goes,
how many calls to KMS and to the detector a question causes, and what happens when ten questions
arrive at once, the reserved concurrency of each interceptor function.

`make measure-latency ENV=<env>` asks 50 utility questions of the agent evaluation's dataset
through the entry gateway with the login of `adjuster`, each answered by the model in a session
of its own: 20 one at a time, then 3 bursts of 10 at once. It waits 3 minutes for the logs and
the metrics and writes `docs/evidence/latency.json`. The target has no gate.

| Part of the record | Source |
| --- | --- |
| Status and time of each question as the client saw it, per phase; the first question apart | the client's clock |
| Invocations of the tokenizer and of the restorer per question, their duration, cold starts and init time | the `REPORT` lines of Lambda in each function's log group, in the phase's time window |
| Calls to KMS (`GenerateMac`) and to the detector (`InvokeGuardrailChecks`) per question, and their time per invocation | the fields `kmsCalls`, `kmsMs`, `detectorCalls` and `detectorMs` of the interceptor's log entry, written when an invocation made such a call |
| Duration of a function without those calls | the two rows above, joined by request ID |
| Throttles, errors and the highest concurrency of both functions | `AWS/Lambda` metrics of the run |
| Every metric the two gateways published (`Duration`, `Latency`, `TargetExecutionTime`, `Throttles`, `SystemErrors`, `UserErrors`, `Invocations`) | `AWS/Bedrock-AgentCore` metrics, per minute of the run, with the dimension sets CloudWatch lists for the gateway |

**Cost:** 50 runs of the deployed path, about 0.0015 USD each (docs/evaluation.md, section 8):
about 0.08 USD.

**Prerequisites:** sections 6 and 7 (steps 1 to 3) completed; the target refreshes the login of
`adjuster` first.

### 8.7 Form of the tokens the model passes to a tool

**What is measured:** whether the model passes a token to a tool argument whole. The restorer
restores an argument only when it is one whole token (section 15), so a token that the model
shortened reaches the tool as it is, the tool finds nothing, and the user receives a wrong
answer.

`make measure-token-arguments ENV=<env>` asks the 24 questions of the agent evaluation's
dataset that hold a national ID (the groups `holder` and `valid`) in the local chain without
the prompt attack check (docs/evaluation.md, section 4.3), with the model of the deployed
environment under the role `pii-token-<env>-probe`. Every question gets a vault, and so tokens,
of its own. It records the argument the model sent before the restorer: three runs under the
system prompt of `agent/app.py` and three under a control, the same prompt with a paragraph on
tokens that says nothing of their kind (`CONTROL_PARAGRAPH` in
`scripts/measure_token_arguments.py`). The record goes to `docs/evidence/token-arguments.json`.
The target has no gate; the utility gate of `make eval-agent` decides on a prompt.

**When to run it:** before a change of the system prompt's paragraph on tokens, of the form of
a token, or of the model, and before the full evaluation of such a change. The result of
2026-12-14 is in docs/evaluation.md, section 11.3.

**Cost:** 144 questions, each with the model calls of one local run (about 0.0001 USD each for
Amazon Nova Micro, docs/evaluation.md, section 11.2) and one personal data check of the
question and of each tool result.

**Prerequisites:** the environment's stacks are deployed; the administrator's profile is named
in `TESTER_PRINCIPALS`.

## 9. Removal

### 9.1 Pull request environment

| Step | Command | Executed by | Result |
| --- | --- | --- | --- |
| 1 | `make destroy ENV=pr-<n> CONFIRM=pii-token-pr-<n>` | pipeline | All stacks and all data deleted. Keys enter `PendingDeletion`. |

### 9.2 Environment with retained data (every environment except `pr-<n>`)

Stacks only, the data is retained (account in the `test` release stage; on a `prod` account the
pipeline is denied stack deletion and the account administrator runs it with
`PROFILE=<admin profile>`):

| Step | Command | Executed by | Result |
| --- | --- | --- | --- |
| 1 | `make destroy ENV=<env> CONFIRM=pii-token-<env>` | pipeline | Stacks deleted; data retained. |

Stacks and data, on every account:

| Step | Command | Executed by | Result |
| --- | --- | --- | --- |
| 1 | `make destroy ENV=<env> PURGE=1 CONFIRM=pii-token-<env> PROFILE=<admin profile>` | account administrator | Stacks, vault table, user pool and Memory deleted. The keys are not affected. |
| 2 | `make keys-destroy ENV=<env> CONFIRM=PiiToken-<env>-Keys` | key administrator | The `Keys` stack deleted if it remains; the keys scheduled for deletion. |

The keys are always removed by the key administrator. The policies of the vault and HMAC keys
permit key management only to `pii-token-key-admin` and, on an account in the `test` release
stage, to the CloudFormation execution role; the account administrator is not named in them.
The Memory key delegates to the account, and on an account in the `prod` release stage its
policy denies key management to every principal except `pii-token-key-admin`.

Notes on removal:

- `destroy` deletes the stacks in reverse order of deployment and the Runtime log groups, which
  the Runtime creates outside CloudFormation. Without a terminal, `CONFIRM` must contain the
  name that the command requests.
- `PURGE=1` applies to a whole environment only. It locates the retained resources by tag,
  which requires a search of the entire account; it is therefore executed with the account
  administrator's profile. It never deletes keys. On an account in the `prod` release stage,
  `destroy` also leaves the `Keys` stack in place.
- `keys-destroy` requires that all other stacks of the environment have been deleted, because
  they reference the outputs of the `Keys` stack. When the `Keys` stack no longer exists, it
  locates the environment's keys among those the key administrator may read, by their tags;
  keys left by a failed creation are included.
- A key scheduled for deletion remains in `PendingDeletion` for seven days. During this period it
  cannot be used, is not billed, and the key administrator can cancel the deletion with
  `aws kms cancel-key-deletion`.

**Verification of removal:**

| Command | Executed by | Expected result |
| --- | --- | --- |
| `make verify-destroyed ENV=<env>` | account administrator (default profile) | `verify-destroyed: left: 0` after a complete removal: data purged, keys removed with `make keys-destroy` and, on an account in the `prod` release stage, backups removed with `make backup-destroy`. After a removal that retains data, the check lists the retained resources and its exit code is 1. |

The check covers the stacks, tagged resources (a key in `PendingDeletion` is treated as
deleted), log groups, secrets, roles, AgentCore and Bedrock resources, the CodeDeploy
application and the alarms of the environment. On an account in the `prod` release stage it
also reports the `Backup` stack, the backup vault, the plan and the backup key until section 9.3
has been executed.

### 9.3 Backups of an environment

**Prerequisites:** account in the `prod` release stage; an active session of the backup
administrator. The backups are no longer required: the removal is permanent.

| Step | Command | Executed by | Result |
| --- | --- | --- | --- |
| 1 | `make backup-destroy ENV=<env> CONFIRM=PiiToken-<env>-Backup` | backup administrator | The `Backup` stack, the vault access policy, every recovery point and the vault deleted; the backup key scheduled for deletion. |

The vault access policy denies the deletion of recovery points to every operator, including the
backup administrator. `backup-destroy` therefore removes the policy first, in a separate call
that CloudTrail records. A run that stopped before completion is resumed by running the command
again. The backup key remains in `PendingDeletion` for seven days.

### 9.4 Account

**Prerequisites:** no environment remains in the account.

| Step | Command | Executed by | Expected result |
| --- | --- | --- | --- |
| 1 | `make unbootstrap ACCOUNT=<name>` | account administrator | Prompts for `PiiTokenToolkit` as confirmation; all account-level stacks deleted. |
| 2 | `make verify-unbootstrapped ACCOUNT=<name>` | account administrator | `verify-unbootstrapped: left: 0` |

`unbootstrap` restores the account settings from `state/account/preflight.json` and deletes
`pii-token-account-observability`, `PiiTokenToolkit` with its assets bucket, `pii-token-account`
with the bucket of its trail, and `pii-token-cdk-policies`. `verify-unbootstrapped` confirms that no resource of the project
remains in the account, for any environment, and that the account settings equal the recorded
original state. A key whose policy does not let the account administrator read its state is
printed as a warning and is not counted; its state is confirmed by the key administrator or
from the `ScheduleKeyDeletion` event in CloudTrail.

## 10. Rebuild with retained data

**Purpose:** recreate an environment after a removal without `PURGE=1`, reusing its retained
keys, vault table, user pool with its group, and Memory. Tokens issued before the removal
remain valid: the vault holds them, and the HMAC key finds them again for the same values
(docs/adr/0001-random-tokens-with-a-mac-index.md).

**Prerequisites:** the environment's stacks are deleted and its retained data exists
(section 9.2, stacks only); the account preparation (section 5) is in place.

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
   role; on a `prod` account this was done in step 2), deploys `Keys` and `Masking`, and then
   imports the user pool with its group, the vault table and Memory into `Users`, `Vault` and
   `Agent`. The keys are imported with a minimal key policy that names the key administrator;
   an import does not modify the key, and the full policy is written by the next deployment of
   the `Keys` stack.
4. `deploy` creates every resource that the removal deleted and that is not data: the
   functions, the Runtime, the two gateways with their targets and rules, the Cognito clients and the
   agent's log group. The users keep their passwords.

**Verification:** `make run ENV=<env> USER=adjuster MODE=model` returns HTTP 200 with plain
values, and the Memory events of a new session contain the same tokens for the same values as
sessions created before the removal.

**Rollback:** remove the environment again (section 9); the retained data is not affected by a
failed import, which leaves the resources outside any stack.

## 11. Backups

**Purpose:** keep daily backups of the vault table that no single identity can both read and
delete. Applies to an account in the `prod` release stage.

**Prerequisites:** section 5 completed with `BOOTSTRAP_RELEASE_STAGE = prod`;
section 6 completed; an active session of the backup administrator.

| Step | Command | Executed by | Result |
| --- | --- | --- | --- |
| 1 | `make backup ENV=<env>` | backup administrator | Stack `PiiToken-<env>-Backup` in `CREATE_COMPLETE` or `UPDATE_COMPLETE`; the check of the result reports no deviation. |
| 2 | `make backup-now ENV=<env>` | backup administrator | The ARN of a completed recovery point is printed. |

`make backup` performs the following actions:

1. Verifies that the caller is `pii-token-backup-admin` and that the account is in the `prod`
   release stage.
2. Creates a change set for `PiiToken-<env>-Backup` with the caller's credentials, without a
   CloudFormation service role. The pipeline has no part in this stack.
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

The recovery points are encrypted with the backup key and the table with the vault key. Each
key has a different administrator, so neither administrator alone can make both the table and
its backups unreadable.

`make backup-now ENV=<env> [DAYS=<n>]` starts one backup outside the schedule, for example
before a removal, and waits for the job. `DAYS` sets the retention of this recovery point in
whole days; the default is the plan's retention.

**Expected denials**, which confirm the separation of duties:

| Operation by the backup administrator | Result |
| --- | --- |
| Deletion of a recovery point | `AccessDenied`, explicit deny in a resource-based policy (the vault access policy). |
| Start of a restore job | `AccessDenied`, explicit deny in an identity-based policy. |

**Rollback:** section 9.3.

## 12. Restore from a backup

**Purpose:** recreate the vault table from a recovery point after the table was lost or damaged,
and rebuild the environment around it. Applies to an account in the `prod` release stage.

**Consequence for data:** vault entries written after the chosen recovery point are not
restored. Tokens issued for those entries can no longer be resolved to their values.

**Prerequisites:** the `Keys` stack of the environment exists and its keys are enabled; the
vault holds a completed recovery point; active sessions of the account administrator, the
restore operator and the pipeline.

| Step | Command | Executed by | Result |
| --- | --- | --- | --- |
| 1 | `make destroy ENV=<env> CONFIRM=pii-token-<env> PROFILE=<admin profile>` | account administrator | Stacks deleted except `Keys`; data retained. |
| 2 | Delete the damaged table, if it still exists (commands below). | account administrator | No table `pii-token-<env>-vault`. |
| 3 | `make restore ENV=<env>` | restore operator | Table restored, encrypted with the vault key, tagged, protected against deletion, point-in-time recovery enabled. |
| 4 | `make import-plan ENV=<env>` | account administrator | `state/import/<env>.json` lists the table, the user pool with its group, and Memory; no keys. |
| 5 | `make import ENV=<env>` | pipeline | The retained resources are imported into `Users`, `Vault` and `Agent`. |
| 6 | `make deploy ENV=<env> APPROVE=never` | pipeline | All stacks complete. |
| 7 | `make login ENV=<env> USER=adjuster` | account administrator | A new login with the unchanged password. |
| 8 | `make run ENV=<env> USER=adjuster MODE=model` | account administrator | HTTP 200; the answer contains plain values. |

Step details:

1. The stacks are removed first because CloudFormation imports a table only into a stack that
   does not yet contain it. On an account in the `prod` release stage the pipeline is denied
   stack deletion, hence the account administrator's profile.
2. DynamoDB restores only into a new table. The table is protected against deletion; the
   protection is switched off first:

   ```
   aws dynamodb update-table --table-name pii-token-<env>-vault \
       --no-deletion-protection-enabled --profile <admin profile>
   aws dynamodb delete-table --table-name pii-token-<env>-vault --profile <admin profile>
   ```

3. `restore` uses the latest completed recovery point of the vault; `RECOVERY_POINT=<arn>`
   selects another one. It stops without any change if the `Keys` stack is missing, if the
   table exists, or if the vault holds no completed recovery point. The restore job always
   names the vault key: without it, AWS Backup restores the table under a key owned by
   DynamoDB, outside the vault key's policy. After the job, the command verifies the table's
   key and stops if it is not the vault key. A restored table has neither deletion protection
   nor point-in-time recovery, and neither the import nor the following deployment writes
   them; the command therefore enables both.
4. The plan lists no keys, because `destroy` leaves the `Keys` stack in place on an account in
   the `prod` release stage. `make keys` is not part of this procedure.
5. As in section 10, step 3.
6. As in section 10, step 4.
7. The deployment creates new Cognito clients, so a login stored before the removal is no
   longer valid. The users and their passwords are retained with the user pool.

**Verification:** step 8, and the Memory events of the new session contain the same tokens for
the same values as sessions created before the removal.

**Rollback:** a failed restore job leaves no table; repeat step 3. A table restored under a key
other than the vault key is deleted as in step 2 and restored again.

## 13. Vault Lock

The project does not configure AWS Backup Vault Lock, and no role of the project is permitted
to call `backup:PutBackupVaultLockConfiguration`. Without a lock, the protection of the
recovery points is the vault access policy (section 11), which the backup administrator can
remove. A lock removes that possibility. Enabling it is a decision of the organization that
operates a production account, executed by the backup administrator after the permission has
been added in `infra/bootstrap/account.yaml` and applied with `make bootstrap`.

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
  (section 4.1).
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

Only the two interceptor functions and the eraser (section 18.2) use the vault key, and only the
tokenizer and the eraser the HMAC key.
Granting another function access to a key
changes the set of principals able to read personal data and therefore requires the key
administrator's approval.

| Step | Action | Executed by |
| --- | --- | --- |
| 1 | Submit a pull request that adds the function, and in `infra/stacks/keys.py` its role (without permissions) and its statement in the key policy. | developer |
| 2 | Approve the change to `infra/stacks/keys.py` in review. `.github/CODEOWNERS` names the owner of the file; the review is enforced only where branch protection requires the review of code owners, which an organisation that adopts the procedure configures. | key administrator |
| 3 | After the merge, run `make keys ENV=prod`. The role and the updated key policy are created first, because a key policy may reference only existing roles. | key administrator |
| 4 | Run `make deploy ENV=prod`. The function is created with the role. | pipeline |

On an account in the `test` release stage, `make deploy` performs steps 3 and 4.

### 14.1 Unauthorised use of the HMAC key

**Purpose:** end the use of the HMAC key by a caller other than the tokenizer and the eraser,
and establish what the caller could learn.

The key material does not leave KMS, so the key cannot be copied; a caller can only have MACs
computed while it has access. A MAC is the key of an index entry of the vault and is no part of
a token ([ADR 0001](adr/0001-random-tokens-with-a-mac-index.md)). A caller that can also read
index entries learns, for a value it guesses, whether the vault holds the value, and its token.
It reads no value it has not guessed. A caller without read access to the vault learns nothing
from a MAC.

| Step | Action | Executed by | Expected result |
| --- | --- | --- | --- |
| 1 | Find the callers of `GenerateMac` on the key in CloudTrail over the period in question (event name `GenerateMac`, the ARN of the key). | account administrator | The number of calls of each role. A role other than `pii-token-<env>-tokenizer` and `pii-token-<env>-eraser` is an unauthorised caller. |
| 2 | Remove the access. A changed key policy: deploy the Keys stack from the reviewed commit (section 14). A changed function: deploy the previous commit (section 6). A principal of the eraser role: remove it from `ERASER_PRINCIPALS` and deploy. | key administrator; account administrator | The lookup of step 1 for the period after the change shows the two roles only. |
| 3 | Count the calls of the unauthorised caller between its first call and step 2. | account administrator | The upper bound of the number of values the caller could test. |
| 4 | Report the period, the caller and the count to the controller. | owner of the environment | The controller's decision whether the event is a personal data breach. |

Step details:

1. A change of the key policy raises the notification of the rule `pii-token-<env>-key-changes`
   (section 8.1); the callers of the key are otherwise read on request, and by `make test-env`
   for the six hours before the run (`test_hmac_key.py`).
2. Calls made by code that runs with the tokenizer's role are recorded under that role and
   cannot be told from its own calls; their number is estimated from the calls above the
   number of questions and tool results of the period.
3. Reads of index entries are not recorded: the trail of the project logs management events,
   and `GetItem` is a data event. Whether the caller read the vault is established from its
   permissions, not from a log.
4. The key is not replaced. After step 2 a MAC computed earlier is of use only to a caller that
   still reads index entries, and a replacement interrupts erasure (section 16).

## 15. Change of a tool

**Purpose:** add a tool, or a field to a tool's arguments or result, without exposing
personal data to the agent.

The interceptor passes to the agent only what is classified, and passes to a tool only what
the tool declares. All classification is in `piitoken/identifiers.json`; the tools and their
schemas are in `lambdas/tools.py`.

| Step | Action | File |
| --- | --- | --- |
| 1 | Declare every argument in the tool's `inputSchema` and every field of its result, at any depth, in its `outputSchema`. A tool returns a JSON object. | `lambdas/tools.py` |
| 2 | Classify every field of the result in exactly one list: `fields` (the value becomes a token of the stated kind, with everything below the field), `freeTextFields` (the text goes through the detector), or `plainFields` (the value holds no personal data and passes unchanged, except that a valid national ID inside it still becomes a token and a run of 11 digits that fails the check digit becomes `{INVALID_NATIONAL_ID}`). | `piitoken/identifiers.json` |
| 3 | For every argument that must receive a personal value, state the kinds of token that are restored in it in `argumentKinds`. An argument that is not listed receives no restored value. | `piitoken/identifiers.json` |
| 4 | If the result has a field that identifies its record (a claim number, a policy number), add the field to `recordIdFields` with the regular expression of its values, in addition to `plainFields`. The interceptor writes the value of such a field to the access record (section 18.3), so the expression admits the identifier only and no free text. | `piitoken/identifiers.json` |
| 5 | Run `make test`. The tests fail if a declared field is not classified, if a field of `recordIdFields` is not a plain field or a value of the tools' data does not have its form, if a tool returns a field it does not declare, or if `argumentKinds` names an argument or a kind that does not exist. | |
| 6 | Deploy (section 6) and call the tool: `make mcp ENV=<env> USER=adjuster TOKEN=exchanged TOOL=<target>___<tool> ARGS='<json>'`. | |

Behaviour that results from an omission:

| Omission | Effect at run time |
| --- | --- |
| A result field in no list | The interceptor withholds the whole result; the agent receives `{"error": "result_withheld"}`. |
| A result that is not a JSON object or list | The same. |
| A value of a `recordIdFields` field that does not have the form of the field | The same: a value of another form is neither passed to the agent nor written to the log. |
| A record identifier that is not listed in `recordIdFields` | The result passes, and its entry in the access record names no record: the question of who received the record cannot be answered from the log. |
| An argument outside `inputSchema` | The call is refused before the tool runs; the agent receives `{"error": "invalid_arguments", "allowed": [...]}`. |
| A token in an argument that does not accept its kind | The call is refused and nothing is read from the vault; the agent receives `{"error": "invalid_arguments", "token_not_accepted": [...]}`. |
| A token with whitespace around it in an argument | The whitespace is dropped and the tool receives the value alone. A model writes a space before a token (measured in the agent evaluation), and both tools compare the value exactly. |
| A token with other text in an argument | The call is refused and nothing is read from the vault; the agent receives `{"error": "invalid_arguments", "token_with_other_text": [...]}`. A value is never restored into a longer text. |

A new kind of personal data in free text requires its type in `guardrailTypes`; the tokenizer
requests the same list from `InvokeGuardrailChecks`. After a change of `guardrailTypes`, run
`make eval-detector` (section 8.2). `placePrefixes` lists, per kind, the words written
before a value that the detector leaves out and that belong to its place, such as the Polish
street types `ul.` and `al.` before an address
([ADR 0010](adr/0010-guardrail-checks-with-offsets-as-the-tokenizers-detector.md), point 4); a
change of it is deployed with the `Vault` stack and measured with `make eval-detector`.

A field that can carry prose written outside the organisation is classified as free text, not as
plain: only free text is assessed for prompt attacks (docs/threat-model.md, T2). A tool
that writes data, sends a message or reaches a network address is added only under the
conditions of docs/threat-model.md, section 7.

**Rollback:** deploy the previous commit.

## 16. Limitations

| Limitation | Consequence | Mitigation |
| --- | --- | --- |
| Environments of one account are not isolated from each other. They share the execution role, the permissions boundary, the assets bucket and the image repository. | A template of one environment can affect another environment of the same account (pass its roles, read its secrets, change its keys or user pool). | Isolation between environments is provided by separate accounts; `prod` is deployed in a dedicated account. |
| Applications in one account are separated by resource name and tag only. | Service quotas and model costs are shared with all applications of the account. | The CDK deploy role writes only `PiiToken-*` stacks; the execution role creates and changes only resources named `pii-token-*` or tagged `project=pii-tokenization`, cannot remove the `project` tag or set it to another value, and creates no service-linked role. The tokenizer looks up a value repeated in one question or tool result once, so its share of the shared KMS request quota grows with distinct values, not occurrences ([ADR 0008](adr/0008-one-token-lookup-per-value-per-call.md)). |
| The execution role can read the configuration of any log delivery of the account. | CloudFormation reads a resource after deleting it until the resource is not found; a resource that no longer exists has no tags, so a tag condition on this read action would turn the expected "not found" into a denial and fail the stack deletion. | Read access only: the execution role changes and deletes only log deliveries tagged `project=pii-tokenization`. |
| The execution role can register and deregister Application Auto Scaling targets of any DynamoDB table of the account. | The table resource handler calls Application Auto Scaling on create, update and delete although the vault table has no scalable target; scalable target identifiers are generated and a target that does not exist has no tags. | The permission is limited to the `dynamodb` service namespace. |
| The execution role can list resource names account-wide (user pool domains, log groups, log deliveries, scalable targets). | These list and describe actions support no resource restriction in IAM. | Names and configuration only; no data and no change. |
| The pipeline can invoke the interceptor functions of pull request environments directly, bypassing the gateways' authorization. | Vault values of pull request environments can be restored by the pipeline through the restorer. The functions do not check the signature of the caller's token, which the gateways' authorizers check, so a direct invocation can state any groups; the smoke test does so with an unsigned token (`scripts/caller.py`). | Pull request environments contain synthetic data only and are deleted with the pull request. The interceptor functions of any other environment cannot be invoked by the pipeline. Post-deployment checks of `prod` are performed through the gateways by an operator. |
| The tokenizer's role can write any entry of the vault. | One transaction writes a token entry and its index entry, and DynamoDB authorizes each item as a `PutItem`, so the role's `PutItem` cannot be limited to one kind of key. The code writes each entry with `attribute_not_exists`, but code running with the role could overwrite a token entry and make that token restore another value. | The role cannot read a value (`GetItem` on index entries only) and is used by the tokenizer function only; a replaced token entry can be recovered from the table's point-in-time recovery (ADR 0002). |
| The HMAC key cannot be rotated. | KMS provides no rotation for HMAC keys. A new key does not find the tokens already issued: until the index entries of the vault are rebuilt with the new key, a value seen before receives a second token. No command for the rebuild is provided. `make erase` computes the MAC with the key of the environment, so after a replacement it does not find the entries written under the earlier key until they expire (30 days by default); an erasure in that period leaves the value in the vault. A replacement without this gap needs a second key, the earlier key left to the eraser for the retention of the vault, and an eraser that deletes under both; none of these is provided. | Tokens are random and restoring them needs no MAC, so tokens already issued remain valid after a replacement of the key; only the index entries (`mac:` keys) change. |
| The account administrator can bypass the separation of duties by modifying IAM. | For example, the administrator can add itself to the trust policy of `pii-token-key-admin`. | On production accounts in an AWS Organization, service control policies and IAM Identity Center assignments restrict the account administrator. This is outside the scope of the project. |
| The CI workflow of the repository runs `make check` and `make audit` only. | No environment is deployed or removed by CI, and the account preparation creates no pipeline role for GitHub OIDC. `verify-destroyed`, `verify-unbootstrapped`, `PURGE=1` and `make users` search or modify the entire account and are not suitable for a pipeline role. | Environments are deployed and removed by an operator with the pipeline's profile. |
| `make deploy` does not search for data retained by an earlier removal. | The search requires a listing of the entire account; `tag:GetResources` supports neither resource restrictions nor conditions. | Rebuilding an environment with retained data starts with the import procedure (section 10), not with `make deploy`. |
| The HMAC key is not covered by any backup. | KMS keys cannot be copied or exported. Without the HMAC key, a restored table still restores every token it holds, but values seen before receive new tokens until the index entries are rebuilt with a new key. | The key is administered only by `pii-token-key-admin` and its deletion has a waiting period of seven days. A change of its policy, disabling it or scheduling its deletion is reported to the alerts topic (section 8.1) when the account has a CloudTrail trail. |
| The removal of recovery points at the end of their retention has not been exercised. | The exception for `pii-token-backup-service` in the vault access policy is unverified; a recovery point that AWS Backup cannot remove is marked `EXPIRED` and continues to be billed. | Check the vault for `EXPIRED` recovery points after the first retention period. |
| The separation of the backup key from the vault key is verified in part. | The backup storage service uses the backup key for the recovery points; during a restore the vault key is also used once for a purpose that the logs do not identify. | None. A complete proof requires a restore with the vault key disabled. |
| Backups are stored in the account of the environment. | An administrator of that account who changes IAM can reach both the table and its backups. | A separate backup account with a copy rule, and Vault Lock (section 13); both are outside the scope of the project. |
| Tokens are the same in every session and for every user of an environment until the token is reissued. | Logs, spans and Memory do not reveal a value, but they show that different conversations concern the same person. A value seen regularly receives a new token every `VAULT_RETENTION_DAYS` minus the reissue window (section 18.1), so conversations further apart can refer to one person by different tokens. | None; the scope of a token is the environment. |
| An erasure leaves the tokens of the value in Memory events and log entries. | The tokens can no longer be restored, but they remain until the retention of their store ends and still show that the conversations concerned one person. | The retention of Memory and of the log groups is set per environment (section 18.1): 7 and 30 days by default. |
| An erasure does not reach the recovery points or the point-in-time recovery of the vault table. | For up to 35 days a restore returns the erased entries. | Every erasure is recorded by the controller and repeated after a restore (section 18.2, step 3). |
| Expired vault entries are deleted by DynamoDB within a few days, not at their expiry. | An expired entry with its plain value stays in the table until then. | The restorer ignores an expired entry, and the vault retention is set with this delay in mind. |
| On an account in the `prod` release stage the key administrator decides who may erase. | The eraser role is created in the `Keys` stack, because a key policy can name only an existing role; its trust policy follows `ERASER_PRINCIPALS` at the time of `make keys`. | A change of the eraser principals is applied by the key administrator with `make keys` (section 14). |
| Spellings of one value are joined only by letter case, spacing, Unicode composition and phone separators. | `Zoe` and `Zoë`, `jane.doe@` and `janedoe@`, `202 555 0143` and `+1 202 555 0143`, `St.` and `Street` receive separate tokens, so the model does not relate them. A token restores the spelling seen first, which can differ in letter case or spacing from the one the user wrote. | A deliberate choice: each further normalization can make two different values one token, which would restore another person's data (docs/adr/0001-random-tokens-with-a-mac-index.md). |
| A value written against a letter or a digit comes back with a space. | A token is recognised only between word boundaries, so a token that would touch a letter, a digit or an underscore is set apart by a space (`Jan12345678903` becomes `Jan NATIONAL_ID_…`). The space remains when the token is restored. | The token stays recognisable: it is restored, kept out of the identifier search, and a second pass over the text changes nothing. |
| Detection in free text is supported for English and Polish only. | Amazon Bedrock Guardrails lists further languages as supported for sensitive information filters; the recall of detection in those languages is not known. A question or a tool result in another language is processed in the same way; its level of protection is not known. | A deliberate limit of the project's scope. A language is added with labeled samples with its `lang` (section 8.2); `make eval-detector` then reports its recall per type, and the gates count its values with the others. |
| Detection of personal data in free text is probabilistic, and its known misses are accepted. | A name or an address the detector does not find reaches the agent, Memory and the model invocation log in plain form. A miss depends on the sentence (a name in the possessive or the genitive, a name in lower case, a Polish address), and no rule removes it. National IDs are found by pattern and check digit, independently of the detector, when written together or in groups joined by one separator: a space, a period, a slash or a hyphen. A landline number written as `22 100 20 34` or `(12) 100 20 35` is found by pattern as well; the pattern has no check digit, so another number written in these groups (`10 000 20 30`) becomes a `PHONE` token, and the masking rules of the log groups do not cover this spelling. A production deployment adds a second, independent detector for names and addresses and repeats the measurement on a reviewed sample of real data. | Fields that always hold personal data are classified by name (section 15), not left to detection. The recall of detection per type and language is measured by `make eval-detector` (section 8.2). In the log groups, the data protection policy also masks a full name, a mailing address with a postal code, an e-mail address and a phone number with a keyword or with a country code written without a separator; a single name, an address without a postal code and Memory events are not covered. |
| The prompt attack check is tuned on synthetic texts only. | Its recall and its false positives on real claim descriptions are not known. The threshold of 0.6 (`ATTACK_THRESHOLD` in `lambdas/interceptor.py`) is the project's choice; a false positive refuses a question or withholds a whole result. | The deterministic controls of the threat model hold whatever the check detects (docs/threat-model.md). Each refusal raises the alarm `prompt-attack` or `result-withheld`, so false positives are visible. |
| Plain fields of a tool result are not assessed for prompt attacks. | An instruction in a field classified as plain reaches the model. | Plain fields hold identifiers and amounts by classification; a field that can carry prose is classified as free text (section 15). |
| The agent's answer is assessed by no filter. | Text the model writes (harmful, off-topic, or steered by an instruction the check did not detect) reaches the user, and a personal value the detector missed in a tool result, or a national ID the model assembled from a question that spells its digits as words, reaches the user, Memory and the spans as the model wrote it. The model calls carry no guardrail: the one they carried masked the end of an address token in two answers of the pilot ([ADR 0012](adr/0012-the-agents-model-calls-carry-no-guardrail.md)). | The users are the organisation's adjusters, who are entitled to the plain values; the tools only read; the restorer replaces every link of the answer with a notice (docs/threat-model.md, T4 to T6); the log groups carry the data protection policy. A filter on the answer that leaves tokens intact is the measure for an agent with external users. |
| A link in an answer is always replaced with a notice. | An answer that legitimately holds a link, an image or an HTML tag shows `[link removed]`, `[image removed]` or `[markup removed]` instead, and each one raises the alarm `links-removed`. | The agent has no task that requires a link; the client builds links from fields of its own (docs/threat-model.md, section 8; [ADR 0011](adr/0011-links-in-an-answer-are-replaced-with-a-notice.md)). |
| The national ID rules of the data protection policy do not verify the check digit. | Any run of 11 digits, written together or with single spaces, periods, slashes or hyphens, is masked in the log groups. This includes part of some identifiers that contain hyphens (about 3% of UUIDs and under 1% of tokens) and IPv4 addresses of exactly 11 digits. | A reader with `logs:Unmask` (the auditor) sees the full entry. |
| A national ID in another spelling is not recognised. | A number written with doubled spaces, with separators surrounded by spaces, with other separator characters or directly after a prefix such as a country code reaches the agent and the log groups in plain form unless the detector finds it. A number written with different separators between its groups reaches the agent in plain form and is masked in the log groups. | None. |
| Overlapping findings become one token of one kind. | Findings that share characters, such as a name inside an address, are one place; the vault stores the whole place under the kind of the longest finding ([ADR 0010](adr/0010-guardrail-checks-with-offsets-as-the-tokenizers-detector.md)), so the answer restores the whole text and the model sees one kind. A finding that crosses a token's edge refuses the question with HTTP 503. | Only `nationalId` accepts a token as a tool argument, so such a value reaches no tool. A refusal raises the alarm `tokenization-unavailable`; the tokenizer's log entry names the exception type only. |
| Overlapping readings of one chain of digit groups cannot be told apart. | In `07 123 456 789 03` both `07 123 456 789` and `123 456 789 03` pass the check digit; a stretch that fails it can also share a group with one that passes. The whole overlapping stretch is replaced by `{INVALID_NATIONAL_ID}` and the identifier is not restored in the answer. | The identifier is written without a neighbouring number, or returned by a tool in a field with a kind of its own. |
| Eleven digits in groups that fail the check digit are replaced by `{INVALID_NATIONAL_ID}` when no further group continues the stretch with the same separator. | The value may be a national ID with a typing error, and it may equally be a phone number with a country code, an amount, an IPv4 address of exactly 11 digits or a stretch of a hexadecimal identifier (about 2.5% of UUIDs have one). The marker cannot be restored, so such a value in a tool result or in a question is lost for the answer unless the detector found it first. | A tool returns such a value in a field with a kind of its own (section 15). |
| Every member of the adjusters' group can have any token of the environment restored. | The answer to a user restores every token it contains; restoring is not tied to the question or to the session. | Access to the agent is limited to the group, whose members are entitled to the plain values. The roles that read tokens in logs and Memory are separate from the users of the agent. |
| The policy engine evaluates tool arguments after values are restored. | Cedar receives plain values of the arguments. | The rules of the project do not read arguments. |
| Each gateway runs the request interceptor before the policy engine. | Without a check of their own, the tokenizer would tokenize the question of any signed-in user (detector, KMS, a write to the vault) and the restorer would restore the tool arguments of any caller before Cedar refuses them; an answer of the interceptor (HTTP 400, 403 or 503) skips Policy altogether. | The `REQUEST` configuration of each gateway passes the request headers (`passRequestHeaders`), and the function refuses a caller whose token does not list the group `adjusters` in `cognito:groups`, before any transformation: HTTP 403 `forbidden` for a question, a failed call for a tool. The `RESPONSE` configuration passes the headers as well: the restorer applies the same refusal to an answer of the Agent target before it restores a token, and restores nothing, in an answer or in the arguments of a tool call, for a caller whose token has no `sub` claim in the form of a UUID (`error` `CallerUnknown`). It uses the groups only to refuse; Cedar remains the decision to admit. The token is never logged and never forwarded: the functions return a body only. |
| The names of fields below a tokenized or free-text field are not checked. | A tool that used personal data as a field name there would pass it to the agent. | Field names are fixed by the tool's `outputSchema`. |
| On an account in the `test` release stage the CloudFormation execution role can change the key policies. | A template deployed through that role can add a reader to a key policy; narrowing the role's KMS permissions does not protect against such a template. | Keys of production data are kept on an account in the `prod` release stage, where every key policy denies key management to all principals except `pii-token-key-admin` (section 4). |
| The validation of the principal lists compares them as text. | On an account in the `prod` release stage `make bootstrap` refuses a pattern named in the lists of two account roles (`KEY_ADMIN_PRINCIPALS`, `PIPELINE_PRINCIPALS`, `BACKUP_ADMIN_PRINCIPALS`, `RESTORE_PRINCIPALS`). Two different patterns that match the same identity are not detected, and on an account in the `test` release stage one principal may hold several roles. | `make test-account` (section 5.1) reports every profile that can assume a role other than its own. |
| The detector and KMS receive plain values. | `InvokeGuardrailChecks` receives the text of the question and the free text of tool results, with names, addresses and phone numbers; the documentation does not state whether the checks process it outside the Region of the call. `GenerateMac` receives every value that becomes a token. | `GenerateMac` with the HMAC key is performed by the tokenizer, and by the eraser for `make erase` only (`make test-env`). The detector is called by the tokenizer and, for the checks of section 8, by the `probe` role; the action has no resource, so IAM cannot limit it to a configuration ([ADR 0010](adr/0010-guardrail-checks-with-offsets-as-the-tokenizers-detector.md)). |
| Recovery points hold the plain values of the vault for 35 days. | On an account in the `prod` release stage every recovery point holds the rows of the vault table, including entries erased or expired after the backup. | The recovery points are encrypted with the backup key; the backup administrator is denied restore and copy, and a restore is performed only by `pii-token-restore` (section 11). |
| Personal data detected in the free text of a tool result is not returned to the user. | A name or a phone number in a claim description reaches the user as `{NAME}` or `{PHONE}`; the same values in the user's question become tokens and are restored in the answer. | A value that the user needs is returned by the tool in a field with a kind of its own (section 15). |
| A result field in no list withholds the whole result of the tool. | A tool extended by a field returns no data until the field is classified. | `make test` fails when a field declared in `outputSchema` is not classified (section 15, step 4). |
| Only data that passes through the gateways is protected. | Personal data stored earlier in other stores (object storage, databases, exports) is not tokenized by the interceptor. | Outside the scope of the project; such data requires its own discovery and masked copies. |
| A Runtime session cannot be ended by the client. | Through the entry gateway with Policy in `ENFORCE` mode, the operation that stops a session is not a tool known to the policy engine, and the Runtime accepts no call that does not come through the entry gateway. | The session ends after `RUNTIME_IDLE_SECONDS` without a request, one minute by default (section 18.1); its resources are billed until then. |
| `make users` writes the passwords of the test users to `state/users/<env>.txt`. | The password is random and permanent (no change is required at the first login); the file is readable by the operator's OS user only (mode 0600) and is replaced by the next `make users`, but it stays on the workstation until it is deleted. | The users exist for test environments only. In production, users sign in through the organisation's identity provider; this is outside the scope of the project. |
| The scripted model is part of the Runtime package of every environment. | The scripted model answers the example question without a model invocation and exercises the tool calls, spans and Memory. A request reaches it only in an environment deployed with `SCRIPTED_MODEL = 1`; elsewhere the tokenizer refuses `mode` `scripted` with HTTP 400 and the agent does not build it (`lambdas/interceptor.py`, `agent/app.py`). The acceptance tests need an environment deployed with it. | A production environment is deployed without the setting, which is the default. Removing the module from the production package is a build variant this project does not have. |
| A session keeps an instruction that reached the model. | A tool result with an instruction the prompt attack check did not detect stays in the context of every later question of that session, for that user. | The controls on tool calls and on the answer apply to every turn (docs/threat-model.md, T9); a new session id starts without the history; the events expire with `MEMORY_EXPIRY_DAYS`. |
| Two answers of the tools gateway are recognised by their wording. | A call refused by the policy engine is recognised by the words `policy enforcement`, which the AgentCore guide shows in a failed result ([Policy responses](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/use-gateway-with-policy.html#policy-responses)) and which the gateway also returns in a JSON-RPC error with code -32002; both forms are read. Arguments that do not fit a tool's input schema are recognised by the gateway's sentences for a missing field and for a wrong type, which are not in the guide (`piitoken/tokenizer.py`). After a change of the wording the agent receives a general failure in place of the denial, and an `invalid_arguments` error becomes `tool_failed`; no text of the gateway is passed on in either case, so no value is disclosed. | The policy engine's decision does not depend on the wording: a refused call stays refused. `make verify-client-id` and `make verify-policy-order` read the denial through the interceptor and report an unexpected outcome when it is no longer recognised. |
| The check of the tools image has dependencies with known vulnerabilities. | `make audit` accepts seven advisories for packages that checkov requires (asteval, ecdsa, orjson): checkov pins the affected version of one, and no release fixes the others. Each is listed with its reason in `audit-exceptions.txt`. | The packages are installed only in checkov's own environment of the tools image and are in no deployed package; `make checkov` runs without network and without AWS credentials on the templates of the repository. `make audit` fails on every advisory not listed. |
| The audit record is kept in the log groups of the two interceptor functions. | The entries exist for the retention of the log groups, 30 days by default, and are not in immutable storage: a principal permitted to delete a log stream or a log group, such as the account administrator, removes them. | A limit of the demonstration. A production deployment sets the retention from its audit requirements and copies the entries to storage that its administrators cannot change (section 19). |
| The audit record is searched by the number of a record, not by a person. | The entry of a tool result names the claim and policy numbers of the result (section 18.3). The question of who received the data of a person is answered through the numbers of the person's records, which the system that owns the records provides. A result of a tool whose record identifier is not listed in `recordIdFields` is logged without a record. | Every tool lists the field that identifies its record (section 15). |
| The bound of the alarm `restores-unusual` is a fixed choice. | More than 20 tokens restored in one answer was chosen for the tools of the demonstration. An answer that legitimately holds more raises the alarm, and a series of answers that each stay within the bound raises none. | The bound is set from the `replacements` of the environment's own `agent-response` entries. An alarm on the rate of one caller is not part of the project. |
| Access to claims is not authorised per record. | Every member of the adjusters' group can retrieve any claim with `get_claim`; the rules decide by group, audience and client, not by the claim. | In production, the tool checks the assignment of the user to the claim, with the user's identity taken from the exchanged token, or a rule of the policy engine reads an attribute of the claim. |
| A new version of a function receives all requests at once. | CodeDeploy shifts the alias `live` to the new version in one step (`LambdaDeploymentConfig.ALL_AT_ONCE`); a faulty version serves every request until its error alarm triggers the rollback. | With steady traffic, a canary configuration shifts a share of requests first; without traffic a canary measures nothing, which is why it is not used here. |
| The test users sign in without a second factor, and the user pool has no threat protection. | A stolen password of a test user is enough to sign in, and sign-in attempts are not assessed for risk. Both are deliberate in this project: a second factor at every login slows the checks, and threat protection needs the Plus plan, which is billed per monthly active user with no free tier (0.020 USD per user against 0.015 USD above 10,000 free users on Essentials, Amazon Cognito pricing). | In production, users sign in through the organisation's identity provider, which enforces the second factor; on a pool with its own users, `mfa=REQUIRED` with an authenticator app and the Plus plan with threat protection. |
| Each function serves at most 10 requests at a time. | The tokenizer, the restorer and the tool function each have a reserved concurrency of 10; further requests are throttled by Lambda, and the gateway's answer to a throttled interceptor function is not specified by this project. The reservation keeps that capacity for the functions and stops a flood of requests from using the account's concurrency. | Raise `CONCURRENCY` in `infra/stacks/vault.py` with the expected peak; the account's unreserved concurrency must stay at least 100. |
| The alerts topic has no subscription after a deployment. | Alarms and key changes of the environment are published to `pii-token-<env>-alerts` and reach no one until a subscription is confirmed. | The owner of the environment subscribes the people who respond and tests the delivery (section 8.1). |
| Key changes are reported only from CloudTrail, and only for three operations. | Without a trail that logs management events, CloudTrail delivers no API events to EventBridge and the rule `pii-token-<env>-key-changes` never fires. A trail that is stopped or deleted after `make bootstrap` silences the rule without an alert. `DisableKeyRotation`, `CancelKeyDeletion`, tag changes and grants are not reported. | `make bootstrap` creates the trail on an account that had none (section 5), and `make test-env` verifies that a key policy change arrives (section 8.1). In production the trail belongs to the organisation and is protected by a service control policy. In the `prod` release stage every other management action on the data keys is denied to all principals except `pii-token-key-admin` (section 4). |
| The rule and the topic are managed by the pipeline. | The CloudFormation execution role can change or remove the rule, the topic and the project key's statements for them, and such a change raises no alert. On an account in the `test` release stage the same role also manages the data keys. | In the `prod` release stage the principal that manages the keys, `pii-token-key-admin`, cannot change the rule, and the pipeline cannot change the keys. Changes of the rule are recorded in CloudTrail (`PutRule`, `DeleteRule`, `RemoveTargets`). |
| The log groups of an environment retain entries for 30 days by default, and the model invocation log for one day. | Events older than the retention cannot be investigated. | `LOG_RETENTION_DAYS` sets the retention of every log group of the environment (section 18.1); in production it follows the audit requirements of the organisation. The model invocation log serves every environment of the account; its retention is `INVOCATION_LOG_RETENTION_DAYS`, applied by `make account-observability`. |

## 17. Troubleshooting

| Symptom | Cause | Resolution |
| --- | --- | --- |
| `AccessDenied` for `cdk-piitoken-lookup-role` on `cloudformation:DescribeStacks` during `make deploy` without `APPROVE=never` | The bootstrap predates the lookup role's read of the environment stack templates, which cdk uses to show the IAM changes before approval. | `make bootstrap ACCOUNT=<name>`. |
| The Agent stack rolls back on `AllowAgent` (`AWS::BedrockAgentCore::Policy`): "The gateway has a dynamic target … that listing failed". | An interceptor function refused the `tools/list` event that the entry gateway sends while the Policy is created; the log of the function shows an entry with `direction` `mcp-refused` (a method outside `PASSED_METHODS` of `lambdas/interceptor.py`) or `interceptor-failed`. | Deploy a version in which both functions pass the methods the gateway sends ([ADR 0002](adr/0002-two-interceptor-functions-behind-two-gateways.md)); delete the rolled-back stack (`make destroy ENV=<env> STACK=Agent`, on a `prod` account with `PROFILE=<admin profile>`) and deploy again. |
| The Gateway stack rolls back on `ToolsGateway`: "Protocol type cannot be updated for an existing gateway". | The environment was deployed before the tools gateway had a protocol type ([ADR 0009](adr/0009-mcp-2026-07-28-on-the-tools-gateway.md)); the service does not change the protocol type of a gateway. | Tear the environment down (`make destroy ENV=<env> PURGE=1`, on a `prod` account with `PROFILE=<admin profile>`) and deploy it again (sections 6 and 7). |
| `make deploy` (or `make observability`) stops with "no resource policy lets X-Ray put log events into it, so the agent's spans go to aws/spans"; in an environment deployed before this check, `make run` stops with `ResourceNotFoundException` "The specified log stream does not exist" while it waits for spans, the agent's log group has no `spans` stream, and the spans are in `aws/spans`. | The Runtime was created before the policy of its role: AgentCore then skips the X-Ray delivery of spans into the agent's log group (the group has no resource policy that lets `xray.amazonaws.com` perform `logs:PutLogEvents` on it), and the spans leave the group's data protection and retention. | Deploy a version in which the Runtime depends on `AgentPolicy`; delete the Agent stack and deploy it again, because the delivery is set up only when the Runtime is created. |
| After a stack's first creation rolled back, the next deploy fails because a resource with the same name already exists. | The rollback keeps resources with the `RETAIN` policy (the user pool, the vault table, the Memory), as the deletion of a stack does. | When the retained resource holds no data yet (it was created by the failed attempt), the account administrator deletes it, for the Memory: `aws bedrock-agentcore-control delete-memory --memory-id <id>`, then deploys again. When it holds data, rebuild with the retained data (section 10). |
| `AccessDenied` for `assumed-role/pii-token-pipeline-sso` | A script calls an AWS API that `PiiTokenPipeline` does not permit. | Add the single missing action, restricted to the project, in `infra/bootstrap/account.yaml`; run `make bootstrap ACCOUNT=<name>`. |
| `AccessDenied` for `cdk-piitoken-cfn-exec-role` in a stack event | The execution policy does not permit an action required by a resource handler. | Add the single missing action, restricted to the project, in `infra/bootstrap/execution-policies.yaml`; run `make bootstrap ACCOUNT=<name>`. |
| Explicit Deny from `PiiTokenPipeline` on an account in the `prod` release stage | Intended control. | Perform the deletion with `PROFILE=<admin profile>`, or as the key administrator with `make keys` or `make keys-destroy`. |
| A stack in `ROLLBACK_COMPLETE` | The first creation of the stack failed. | Run `make destroy ENV=<env> STACK=<part>` (on an account in the `prod` release stage with `PROFILE=<admin profile>`), then `make deploy ENV=<env> STACK=<part>`. For `PiiToken-<env>-Keys` on an account in the `prod` release stage: `make keys-destroy`, then `make keys`; keys retained by the failed creation are included by `keys-destroy`. |
| "the change would replace or remove data" | The change set would replace or remove a data resource. | No change was applied. If the data is not required, remove it (section 9) and deploy again; otherwise migrate the data. |
| A failed CodeDeploy deployment | The new function version failed, raised its error alarm or, for the tokenizer and the restorer, the alarm of its own failure. | The stack rolls back and the alias returns to the previous version. The cause is shown in the CodeDeploy console, application `pii-token-<env>-functions`. |
| `account settings missing` | Section 5, step 3, was not executed. | Run `make account-observability ACCOUNT=<name>`. |
| `AccessDeniedException` on a key for the account administrator | The policies of the vault and HMAC keys allow the account to read only the key state (`kms:DescribeKey`). | Key management is performed by the key administrator. |
| `AccessDeniedException` from `DescribeBackupVault` for a vault that was never created or is already deleted | AWS Backup answers a request for a vault that does not exist with a denial, not with "not found". | Confirm the existence of the vault with `aws backup list-backup-vaults`. |
| `make run` or `make mcp` fails with an authentication error after a rebuild or restore | The stored login belongs to a Cognito client that the removal deleted. | `make login ENV=<env> USER=<user>`. |
| Backup job `FAILED` with a KMS error | The vault key policy lacks the statement for AWS Backup's service role. | Run `make keys ENV=<env>` as the key administrator, then repeat the backup. |
| An alarm is in state `ALARM`, or a key was changed, and no notification arrives | The subscription is not confirmed; SNS cannot use the project key for the publishing service; or, for a key change, no trail logs the management events of the Region (the account's own trail was stopped, or `pii-token-management-events` was). | Check `aws sns list-subscriptions-by-topic --topic-arn <AlertsTopic>` for a confirmed subscription and the alarm's history for a failed action. A KMS denial for `cloudwatch.amazonaws.com` or `events.amazonaws.com` in CloudTrail points to the statements `AlarmsPublishAlerts` and `RulePublishesAlerts` in `infra/stacks/masking.py`. For key changes, confirm with `aws cloudtrail describe-trails` and `get-trail-status` that a trail logs management events in the Region. |
| HTTP 503 `tokenization unavailable` for a question | The tokenizer could not replace the personal data in the question: the vault or the HMAC key was unreachable, the detector failed or did not prove that it assessed the text, or a finding could not be placed (invalid offsets, or across a token; [ADR 0010](adr/0010-guardrail-checks-with-offsets-as-the-tokenizers-detector.md)). | The question was not passed on. The tokenizer's log entry names the exception type; check the tokenizer's permission `bedrock:InvokeGuardrailChecks` and that the Region offers the API. `"error": "AttributeError"` on every question: the function runs an SDK without `InvokeGuardrailChecks`, that is, a package built before the functions carried their own SDK; `make deploy` builds the package of section 6 again. |
| HTTP 500 `request failed`, or a tool call answered with the JSON-RPC error -32603 "Internal error" | An interceptor function failed on the event and answered with a refusal; nothing was passed on. The alarm `pii-token-<env>-tokenizer-failed` or `pii-token-<env>-restorer-failed` is in `ALARM`. | The log entry with `direction` `interceptor-failed` names the type of the exception and the request; `ValueError` on every event of one interception point: the gateway is configured with the other function. Deploy a corrected version, or let the deployment roll back. |
| An MCP request answered with the JSON-RPC error -32601 "Method not found" | The method is neither `tools/call` nor in `PASSED_METHODS` of `lambdas/interceptor.py` (log entry `direction` `mcp-refused`). | A method the gateway itself sends is added to the list after it is confirmed to carry no tool argument and no tool result; a method that carries data needs its own transformation. |
| HTTP 502 `answer unavailable` | The restorer could not read the token entries of the answer from the vault, or the agent answered with a 200 that has no `answer` text (log entry `"error": "AnswerShape"`). | The answer was not passed on, counted by the alarm `pii-token-<env>-answer-unavailable`. `AnswerShape`: read the agent's log for the request. Otherwise the restorer's log entry names the exception type; check the restorer's permissions and that the answer holds tokens of this environment. `"error": "VaultReadIncomplete"`: DynamoDB left keys unread in five attempts; check the table's throttling metrics (`ReadThrottleEvents`). |
| The log of an interceptor function shows `ValueError: an event with neither 'http' nor 'mcp'`, and its error alarm is in `ALARM`. | The function was invoked with an event that is not an interceptor event of a gateway: a direct invocation, or an interceptor input format other than the one the functions read. | The functions are invoked by the gateways and, in pull request environments, by the pipeline's smoke test (section 16). For a gateway, compare the interceptor input format of the AgentCore Gateway documentation with `lambdas/interceptor.py` and deploy a version that reads it. |
| The agent receives `{"error": "result_withheld"}` | The result was withheld: a field of the result is in no list of `piitoken/identifiers.json`, a text or a number of the result is under no field, or the result is not a JSON object or list (log entry `"error": "ValueError"`); or the detector found an instruction in a free-text field (`"error": "PromptAttack"`). The entry has `"outcome": "result_withheld"`, counted by the alarm `pii-token-<env>-result-withheld`. | `ValueError`: classify the field (section 15) and deploy. `PromptAttack`: examine the record at its source; a false detection on legitimate text is recorded as a sample for the measurement of the check (docs/threat-model.md, section 9). |
| A status other than 200 with the body `{"error": "request failed"}` | The agent, the Runtime or the gateway answered with that status, and the restorer replaced the body, which it passes only for the tokenizer's own refusals of a question (log entry `direction` `agent-response`, `outcome` `error_replaced`, with the status). | Read the cause in the agent's log group and in the application log of the entry gateway for the time of the request. |
| HTTP 400 `question refused` | The detector found an instruction to override the agent in the question (log entry `"error": "PromptAttack"`, alarm `pii-token-<env>-prompt-attack`). | The question was not passed on. A legitimate question that is refused is rephrased and recorded as a false detection of the check. |
| HTTP 413 `question too long` | The question has more than 2000 characters (log entry `"error": "QuestionTooLong"`). | The question was not passed on and the detector was not called. The user shortens the question or splits it into several. |
| An answer shows `[link removed]`, `[image removed]` or `[markup removed]` | The model wrote a link, an image, a URL or an HTML tag, and the restorer replaced it (log entry `"outcome": "links_removed"`, alarm `pii-token-<env>-links-removed`). | Expected protection (docs/threat-model.md, T5). The logs hold no bodies: identify the tool calls of the session from the gateways' log entries and examine the records they returned at their source. |
| HTTP 401 `Ineffectual token, will expire within the next minute`, or HTTP 403 `insufficient_scope` or `Unauthorized inbound token` for a user who is in the group | The gateways refuse an access token that expires within the next minute, at every hop of a call: the entry gateway, the Runtime and the tools gateway. Measured on one token of 60 minutes: a call started 75 seconds before expiry was answered, calls started 68 seconds before expiry and later were refused with HTTP 400, 401 or 403, depending on the hop that refused. | The client refreshes the token while more time is left than one minute plus the longest call. `scripts/auth.py` refreshes at 180 seconds (`MIN_VALIDITY`); an application that calls the agent needs the same margin. |
| The answer is `The question was not answered: the agent reached its limit of steps.` | The model asked for tools in 6 turns in a row without an answer (log entry of the agent `"invocation": "stopped", "limit": "turns"`). The longest answer of the agent evaluation took 4 turns. | Ask again in a new session: the session's history holds the calls of the stopped run. A question that needs more turns is a reason to raise `TURNS` in `agent/app.py`, with the evaluation repeated. |
| The agent receives `{"error": "invalid_arguments", ...}` | The arguments do not fit the tool's input schema, name a field the tool does not declare, carry a token in an argument that does not accept its kind, or carry a token together with other text. | Expected behaviour: the answer names the fields at fault so that the agent corrects the call. For a new argument that must receive a value, see section 15, step 3. |

## 18. Retention and erasure of a person's data

### 18.1 Retention

Each store of the environment keeps data for a period set in the environment table of
`local.toml` (section 3.2). The defaults are the values of a demo; in production the periods follow
the retention schedule of the organisation.

| Store | Holds | Period | Setting |
| --- | --- | --- | --- |
| Vault table | Plain values and their tokens | 30 days from the creation of an entry | `VAULT_RETENTION_DAYS` |
| Memory | The messages of each session: questions, tool calls, tool results and answers, with tokens | 7 days from the event | `MEMORY_EXPIRY_DAYS` |
| Log groups | Log entries, with tokens and masked values | 30 days | `LOG_RETENTION_DAYS` |
| Runtime session | The question being answered | 1 minute without a request, 8 hours at most | `RUNTIME_IDLE_SECONDS`, `RUNTIME_MAX_LIFETIME_SECONDS` |
| Model invocation log (account) | The model's requests and answers, with tokens | 1 day | `INVOCATION_LOG_RETENTION_DAYS`, one value for every environment of the account, applied by `make account-observability` |
| Recovery points (`prod` release stage) | Copies of the vault table | 35 days | backup plan (section 11) |
| Point-in-time recovery of the vault table | Changes of the vault table | 35 days | not configurable in the project |

The vault deletes an entry with DynamoDB time to live (attribute `expiresAt`). DynamoDB deletes
an expired entry within a few days; until then the restorer ignores it. A token is reissued when
less than the Memory expiry plus the Runtime lifetime remains before its expiry, so a token held
by a Memory event is always restorable; the vault retention must therefore exceed that sum, and
`make deploy` refuses other values (ADR 0004).

### 18.2 Erasing a person's data

**Purpose:** delete every vault entry that holds one value of a person, after the data
controller has decided to erase it.

The decision belongs to the data controller, not to the operator. A request for erasure is
refused where the controller must keep the data, for example records kept under a legal
obligation or data needed for an open claim (GDPR Article 17(3)(b) and (e)); those records are
held by the systems behind the tools, not by the vault. The procedure applies when the request
is granted, and when data must be removed that should not have been processed, such as another
person's data written in a question.

**Consequence for data:** the tokens of the value can no longer be restored. Memory events and
log entries that hold them keep the tokens until their own retention ends; an answer built from
such an event shows the token instead of the value.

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

Every role of an environment is created under the path `/pii-token/` (`infra/app.py`), as are
the account roles of section 3.3.

| Step | Command | Executed by | Result |
| --- | --- | --- | --- |
| 1 | `make erase ENV=<env> KIND=<kind> PROFILE=<eraser's profile>`, then the value at the prompt | eraser | `make erase: the entries of this value are deleted; <n> of its tokens could still be restored`, or `the vault holds no entry for this value`. |
| 2 | Repeat step 1 for every other spelling of the value that the person's data contains. | eraser | As in step 1. |
| 3 | Record the request, the kinds and the time of the erasure in the controller's register of requests. The register refers to the request, which the controller keeps with the person's data; it does not copy the value. | data controller | Entry in the register. |

Step details:

1. `KIND` is one of the kinds of `piitoken/identifiers.json` (for example `NAME`, `ADDRESS`,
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
2. Normalization joins letter case, spacing, Unicode composition and phone separators only
   (section 16). `Zoe` and `Zoë`, or `St.` and `Street`, are separate values with separate
   entries. A value found inside a longer one is stored with it under one token: a name inside
   an address is part of the `ADDRESS` value (section 16, "Overlapping findings become one
   token of one kind"), and is erased with `KIND=ADDRESS` and the whole address as the value.
3. An erasure does not reach the recovery points or the point-in-time recovery of the vault
   table. A restore (section 12) or a point-in-time recovery returns every entry erased after
   the time it restores to. Every erasure in the register after that time is therefore
   repeated before the environment is used again.

**Verification:** a second run of step 1 with the same kind and value prints
`the vault holds no entry for this value`.

**Rollback:** none. Deleted entries return only with a restore of the whole table (section 12),
which also returns every other erased value.

A question that contains the value after the erasure tokenizes it again and creates a new entry;
an erasure removes the entries that exist at its time.

### 18.3 Audit record

**Purpose:** establish which user received a record of a tool, and which user received the
plain values of its tokens, and when.

A value leaves the vault at two points only: the restorer writes it into the answer for the
user, or into the arguments of a tool call. A token enters a conversation at the tokenizer,
from a question or from a tool result. The two interceptor functions write one log entry per
event, and three kinds of entry form the audit record:

| Entry (`direction`) | Log group | Written when | States |
| --- | --- | --- | --- |
| `tool-response` | `/aws/lambda/pii-token-<env>-tokenizer` | The result of a tool call was tokenized for the agent. | Access to a record: `caller`, `tool`, `records`, `tokens`. |
| `agent-response` | `/aws/lambda/pii-token-<env>-restorer` | The tokens of an answer were restored for the user. | A restore: `caller`, `tokens`, `replacements`. |
| `tool-request` | `/aws/lambda/pii-token-<env>-restorer` | The tokens of the arguments of a tool call were restored for the tool. | A restore: `caller`, `tool`, `tokens`, `replacements`. |

| Field | Content |
| --- | --- |
| `caller` | The `sub` claim of the caller's token: the identifier the user pool assigns to a user, a UUID without a name. Absent when the event carried no readable token or the claim is not a UUID; the restorer restores nothing for such a caller and writes `error` `CallerUnknown`, so every entry of a restore has the field. |
| `tool` | The tool, as `<target>___<tool>`. |
| `records` | For each field of `recordIdFields` (section 15), the values of the field in the result, each once, for example `{"claimId": ["CLM-1001"]}`. Absent when the result has no such field. A value is written only when it has the form of its field; a result with a value of another form is withheld. |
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
| 1 | After the alarm `pii-token-<env>-restores-unusual` (section 8.1), or for a periodic review, search the restorer's log group: filter pattern `{ $.direction = "agent-response" && $.replacements > 20 }`, or `{ $.caller = "<sub>" }` for the restores of one user. | auditor | The entries, each with `caller`, its time and the tokens restored. |
| 2 | Search the tokenizer's log group for a token of an entry: filter pattern `"<token>"`. | auditor | The `tool-response` entry that issued the token, with the record it belongs to. |
| 3 | Resolve each `caller` to a user of the user pool (`sub` attribute). | account administrator | The user of each entry. |

Step details:

1. The auditor reads the entries unmasked. For other readers the data protection policy of the
   log groups masks part of some identifiers with hyphens (section 16), which can cover part
   of a `caller` or of a token.
2. A token that no `tool-response` entry of the period names was issued for a value of a
   question: the user supplied the value.
3. The entries exist for the retention of the log groups, `LOG_RETENTION_DAYS`
   (section 18.1), and are not in immutable storage (section 16).
4. A search of the audit record is itself recorded: CloudTrail logs the calls
   `FilterLogEvents`, `GetLogEvents` and `GetQueryResults` with the identity of the reader
   (CloudWatch Logs User Guide, "Logging CloudWatch Logs API and console operations in AWS
   CloudTrail").

## 19. Production deployment

The project is a demonstration. This section states, for each requirement of a production
deployment, what the repository provides and what the organisation that operates the account
adds. Every row refers to the section that describes the provided part or the limitation.

| Production requires | The repository provides | The organisation adds |
| --- | --- | --- |
| One account per environment | The `prod` release stage of an account (section 4). Environments of one account are not isolated from each other (section 16). | The accounts, and service control policies and IAM Identity Center assignments that restrict the account administrator (section 16). |
| Separation of duties | One identity per type of change: account administrator, pipeline, key administrator, backup administrator, restore operator, eraser (section 2). `make test-account` reports every profile that can assume a role other than its own (section 5.1). | Principal lists in `local.toml` in which no principal is named for two roles (section 16). |
| Keys out of reach of the pipeline | In the `prod` release stage every key policy denies key management to all principals except `pii-token-key-admin`, and the pipeline may not change a `Keys` or `Backup` stack or delete any stack (section 4). A change of a key policy follows section 14. | Nothing further. |
| Notification of incidents | Alarms and key changes are published to the topic `pii-token-<env>-alerts` (section 8.1). | Subscriptions of the people who respond; a trail that logs management events is kept running (section 16). |
| Backups that survive the account administrator | A daily backup plan with a retention of 35 days, a backup key of its own, and a restore only by `pii-token-restore` (sections 11 and 12). | A backup account with a copy rule, and Vault Lock (section 13). |
| Deployment by a pipeline | CI runs `make check` and `make audit`; environments are deployed by an operator with the pipeline's profile, which holds the permissions of the policy intended for CI (section 2). | A role for the pipeline with federated credentials, and an approval before a deployment to `prod` (section 16). |
| Sign-in of users | Test users with passwords, without a second factor (section 7). | Sign-in through the organisation's identity provider, which enforces the second factor (section 16). |
| Access to records | Rules that decide by group, audience and client (section 16). | Authorisation per record in the tools (section 16). |
| Gradual release of a function | CodeDeploy shifts all requests at once and rolls back on the error alarm (section 16). | A canary configuration, once traffic is steady (section 16). |
| Retention | Settings per environment for the vault, Memory and the log groups, and per account for the model invocation log (section 18.1). | Values from the retention schedule of the organisation. |
| Erasure of a person's data | `make erase` by the eraser role, and the procedure of section 18.2. | The controller's register of requests; the repetition of erasures after a restore (section 18.2). |
| An audit record that outlasts its administrators | Log entries that name the user, the record and the tokens of every tool result and of every restore, and an alarm on an answer that restores more than 20 tokens (section 18.3). The entries are in log groups with a retention of 30 days (section 16). | Storage of the entries that the account administrator cannot change, with the retention of the audit requirements; a bound of the alarm set from measured traffic. |
