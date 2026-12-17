# Runbook

The `make` targets are run from the repository root. Account commands take `ACCOUNT=<name>`,
environment commands take `ENV=<env>`; the settings of the account and of the environment are
read from `local.toml`. Each command uses the profile of its role
([Default profile of each command](operations.md#default-profile-of-each-command)); `PROFILE=<profile>` overrides it.

Every command ends with `log: <path>`, the file in `logs/` that holds its output.

## Before you start

1. Install Docker, GNU make, GNU xargs and the AWS CLI v2. A browser is needed for the login of
   test users.
2. `cp local.toml.example local.toml` and fill it in. The file explains each setting.
3. Add the profiles to `~/.aws/config`: one per person, and one per account role, whose
   `source_profile` is the profile of the person who holds that role.

   ```
   [sso-session <session>]
   sso_start_url = <start URL>
   sso_region = <region>
   sso_registration_scopes = sso:account:access

   # People: one profile per permission set
   [profile <admin profile>]
   sso_session = <session>
   sso_account_id = <account-id>
   sso_role_name = <AdministratorPermissionSet>
   region = <region>

   [profile pii-deploy]
   sso_session = <session>
   sso_account_id = <account-id>
   sso_role_name = <DeployPermissionSet>
   region = <region>

   [profile pii-keys]
   sso_session = <session>
   sso_account_id = <account-id>
   sso_role_name = <KeyAdminPermissionSet>
   region = <region>

   [profile pii-backup]
   sso_session = <session>
   sso_account_id = <account-id>
   sso_role_name = <BackupPermissionSet>
   region = <region>

   [profile pii-restore]
   sso_session = <session>
   sso_account_id = <account-id>
   sso_role_name = <RestorePermissionSet>
   region = <region>

   [profile pii-privacy]
   sso_session = <session>
   sso_account_id = <account-id>
   sso_role_name = <PrivacyPermissionSet>
   region = <region>

   # Account roles: one profile per role
   [profile pii-token-pipeline-sso-<account>]
   source_profile = pii-deploy
   role_arn = arn:aws:iam::<account-id>:role/pii-token/pii-token-pipeline-sso
   region = <region>

   [profile pii-token-key-admin-<account>]
   source_profile = pii-keys
   role_arn = arn:aws:iam::<account-id>:role/pii-token/pii-token-key-admin
   region = <region>

   [profile pii-token-backup-admin-<account>]
   source_profile = pii-backup
   role_arn = arn:aws:iam::<account-id>:role/pii-token/pii-token-backup-admin
   region = <region>

   [profile pii-token-restore-<account>]
   source_profile = pii-restore
   role_arn = arn:aws:iam::<account-id>:role/pii-token/pii-token-restore
   region = <region>
   ```

   - In `local.toml`: `ADMIN_PROFILE` is the admin profile; `PIPELINE_PROFILE`,
     `KEY_ADMIN_PROFILE`, `BACKUP_ADMIN_PROFILE` and `RESTORE_PROFILE` are the four role
     profiles; `SEPARATION_PROFILES` lists the profiles of the people.
   - `pii-privacy` is the eraser's profile (`<eraser's profile>` in the commands below); its
     identity must be named in `ERASER_PRINCIPALS`.
   - Each permission set of a role holder allows `sts:AssumeRole` on that one role.
   - The role profiles work after `make bootstrap`; a session lasts one hour.
4. Build the tools image:

   ```
   make image
   ```

5. Log in and confirm the account:

   ```
   aws sso login --sso-session <session>
   make whoami ENV=<env>
   ```

   Expected: the environment, the account name, the profile and the Region you intend. One
   login serves every profile of the session. When a command answers that the token or the
   session has expired, run `aws sso login --sso-session <session>` again.

## Prepare the account

Once per account and Region, as the account administrator:

```
make preflight ACCOUNT=<name>               # records the account's current settings, changes nothing
make bootstrap ACCOUNT=<name>
make account-observability ACCOUNT=<name>
```

Expected after `bootstrap`: the stacks `pii-token-cdk-policies`, `pii-token-account` and
`PiiTokenToolkit` in `CREATE_COMPLETE` or `UPDATE_COMPLETE`.

- `preflight` prints your identity in the form the `*_PRINCIPALS` settings need. Keep
  `state/account/preflight.json`: `make unbootstrap` restores the account from it.
- Run `make bootstrap` again after a change in `infra/bootstrap/` or of
  `BOOTSTRAP_RELEASE_STAGE`, before the next deployment.
- In the `prod` release stage `bootstrap` refuses one pattern named in two of
  `KEY_ADMIN_PRINCIPALS`, `PIPELINE_PRINCIPALS`, `BACKUP_ADMIN_PRINCIPALS` and
  `RESTORE_PRINCIPALS`.

Check that each account role admits only the identities named for it. Needs
`SEPARATION_PROFILES` in `local.toml` and a session for each profile listed there:

```
make test-account ACCOUNT=<name>
```

Expected: three tests passed. If the output shows `denied` for an identity listed in a
`*_PRINCIPALS` setting, that identity's permission set lacks `sts:AssumeRole` on the role. On an account where one identity holds every role, the test of
separation fails by design.

## Deploy

`test` release stage:

```
make deploy ENV=<env> APPROVE=never
```

`prod` release stage, the key administrator first:

```
make keys ENV=<env>                  # key administrator; type "yes" to apply the shown changes
make deploy ENV=<env> APPROVE=never  # pipeline
```

Expected: every stack (`Keys`, `Masking`, `Users`, `Vault`, `Gateway`, `Agent`) in
`CREATE_COMPLETE` or `UPDATE_COMPLETE`.

- Without `APPROVE=never`, `deploy` shows IAM changes and asks. `STACK=<part>` deploys one stack.
- A change that would replace or remove a key, a table, the user pool or Memory stops the
  deployment. The named stack is not changed; stacks deployed earlier in the same run stay
  changed.
- A failed function deployment is rolled back by CodeDeploy.

Smoke test of a pull request environment (pipeline):

```
make smoke-interceptor ENV=pr-<n>
```

Deploy another commit (a new version, or the previous one to roll back):

```
git checkout <commit>
make deploy ENV=<env> APPROVE=never
```

Subscribe the people who respond to alerts, once per environment (account administrator).
Nobody is notified until someone subscribes:

```
aws cloudformation describe-stacks --stack-name PiiToken-<env>-Masking --profile <admin profile> \
    --query "Stacks[0].Outputs[?OutputKey=='AlertsTopic'].OutputValue" --output text
aws sns subscribe --profile <admin profile> --topic-arn <the ARN printed above> \
    --protocol email --notification-endpoint <address>
```

The person confirms from the message SNS sends.

## State of an environment

```
make status ENV=<env>
```

Expected: one line per stack with `CREATE_COMPLETE` or `UPDATE_COMPLETE` (`Backup`:
`not deployed` before `make backup`), then `status: alarms in ALARM: none`. What each alarm
means: [Alerts](#alerts).

## Users and a first question

1. Create the test users `adjuster` and `intern`:

   ```
   make users ENV=<env>
   ```

   Expected: the path of the password file, `state/users/<env>.txt`.

2. Log in the first user:

   ```
   make login ENV=<env> USER=adjuster
   ```

   The command prints `Open this address in a browser on this machine:` and an address, and
   waits. Open the address, sign in as `adjuster` with the password from the file.

   Expected: `logged in as adjuster, token valid until …`.

3. Log in the second user **in a private window or in another browser**:

   ```
   make login ENV=<env> USER=intern
   ```

   In the browser of the first login the session of `adjuster` is reused and the command stops
   with `the browser logged in as another user, not 'intern'; nothing saved`: run it again.

   Expected: `logged in as intern, token valid until …`.

4. Ask a question. `test` release stage only (`run` and `run-direct` are refused in `prod`):

   ```
   make run ENV=<env> USER=adjuster MODE=model    # expected: HTTP 200, plain values in the answer
   make run ENV=<env> USER=intern MODE=model      # expected: HTTP 403
   make run-direct ENV=<env> USER=adjuster        # expected: HTTP 401
   ```

- Running `make users` again sets new passwords.
- Your own question: add `PROMPT='<question>'`. Continue a conversation: add `SESSION=<id>`,
  printed by the earlier run.
- `MODE=scripted` answers without a model call; it needs `SCRIPTED_MODEL = 1` in the
  environment's table.
- A login about to expire: `make refresh-login ENV=<env> USER=<user>`. After the environment was
  removed and deployed again: `make login`.

## Check the environment

`test` release stage only. Needs the logins above, your identity in `DEVELOPER_PRINCIPALS`,
`GW_OPERATOR_PRINCIPALS`, `AUDITOR_PRINCIPALS` and `TESTER_PRINCIPALS`, and an environment
deployed with `SCRIPTED_MODEL = 1`.

```
make test-env ENV=<env>                                  # acceptance tests; PAID=0 skips the tests that call the model
make test-erasure ENV=<env> PROFILE=<eraser's profile>   # after test-env
```

Expected: all tests passed; the record is written to `docs/evidence/`.

- `test-env` also needs a session of the key administrator's profile: one test writes a key
  policy back unchanged.
- `test-env` raises three alarms on purpose and notifies the subscribers of the alerts topic.

Further checks, each with a non-zero exit code on a defect:

```
make verify-regex-engines ENV=<env>     # log masking covers every national ID the tokenizer replaces
make verify-client-id ENV=<env>         # redeploys the Gateway stack and restores it
make verify-policy-order ENV=<env>      # redeploys the Gateway stack and restores it
```

Evaluations and measurements (they call paid services; results in [evaluation](evaluation.md)):

```
make eval-detector ENV=<env>            # about 0.11 USD
make eval-agent ENV=<env> PILOT=20      # prints the projected cost of the full run
make eval-agent ENV=<env>               # about 0.56 USD with Amazon Nova Micro
make measure-latency ENV=<env>          # about 0.08 USD
```

Run `eval-detector` after a change of `guardrailTypes` or `placePrefixes`, and `eval-agent` after
a change of the model or of the system prompt.

## Remove

Stacks only, data kept:

```
make destroy ENV=<env> CONFIRM=pii-token-<env>                           # test release stage
make destroy ENV=<env> CONFIRM=pii-token-<env> PROFILE=<admin profile>   # prod release stage
```

Everything, data included:

```
make destroy ENV=<env> PURGE=1 CONFIRM=pii-token-<env> PROFILE=<admin profile>   # account administrator
make keys-destroy ENV=<env> CONFIRM=PiiToken-<env>-Keys                          # key administrator
make backup-destroy ENV=<env> CONFIRM=PiiToken-<env>-Backup                      # backup administrator, if make backup was run
make verify-destroyed ENV=<env>                                                  # expected: verify-destroyed: left: 0
```

- A pull request environment keeps no data: `make destroy ENV=pr-<n> CONFIRM=pii-token-pr-<n>`
  removes all of it, the keys included (in the `prod` release stage: with the admin profile,
  then `make keys-destroy`).
- Keys stay in `PendingDeletion` for seven days; `aws kms cancel-key-deletion` brings one back.
- After `PURGE=1`, DynamoDB keeps a system backup of each deleted table for 35 days. Tables of a
  pull request environment leave none.
- `backup-destroy` is permanent. If it stops, run it again.
- `STACK=<part>` deletes one stack; `CONFIRM` is then that stack's name, or `pii-token-<env>`
  for `STACK=Agent` when log groups of the Runtime exist.

The account, once no environment is left and every key is scheduled for deletion:

```
make unbootstrap ACCOUNT=<name>             # type PiiTokenToolkit to confirm
make verify-unbootstrapped ACCOUNT=<name>   # expected: verify-unbootstrapped: left: 0
```

- `unbootstrap` lists the keys that still block it.
- Without `state/account/preflight.json` it leaves the account settings and the stack
  `pii-token-account-observability` as they are.
- If the account's other applications use AWS Backup or AgentCore, the deletion of
  `pii-token-account` can fail on a service-linked role this project created; it succeeds once
  that use ends.

## Read the logs

```
make logs ENV=<env> GROUP=<group>                              # the last 60 minutes
make logs ENV=<env> GROUP=<group> SINCE=240                    # the last 240 minutes
make logs ENV=<env> GROUP=tokenizer ERRORS=1                   # entries that name an error
make logs ENV=<env> GROUP=restorer DIRECTION=interceptor-failed
make logs ENV=<env> GROUP=tokenizer PATTERN=<request id or other text>
```

Expected: the entries with their time, then `logs: <n> entries of <log group> in the last <m>
minute(s)`.

The command reads the group as the role that may read it. Your identity must be named in the
`*_PRINCIPALS` setting of that role:

| `GROUP` | Log | Read as |
| --- | --- | --- |
| `tokenizer`, `restorer` | The interceptor functions: the audit record | `pii-token-<env>-auditor`, unmasked |
| `invocations` | Model invocations of the account | `pii-token-<env>-auditor`, unmasked |
| `agent` | The agent | `pii-token-<env>-developer` |
| `gateway-entry`, `gateway-tools` | The gateways | `pii-token-<env>-gw-operator` |
| `tools` | The tools function | your own profile (account administrator) |

- One filter per command: `PATTERN`, `DIRECTION` or `ERRORS=1`.
- `DIRECTION` of the interceptor functions: `agent-request`, `agent-reply`, `agent-response`,
  `tool-request`, `tool-response`, `notification-response`, `interceptor-failed`, `mcp-refused`.
- An entry holds tokens, never values.

## Alerts

Subscription: [Deploy](#deploy). Alarms raised now: [State of an environment](#state-of-an-environment).
`make test-env` tests the delivery.

| Alarm `pii-token-<env>-…` | Means | Do |
| --- | --- | --- |
| `tokenizer-errors`, `restorer-errors`, `tools-errors` | A function crashed. | [Read its log group](#read-the-logs); a new deployment is rolled back automatically. |
| `tokenizer-failed`, `restorer-failed` | A function could not handle a request and answered HTTP 500. | [Troubleshoot](#troubleshoot), HTTP 500. |
| `tokenization-unavailable` | A question was answered with HTTP 503. | [Troubleshoot](#troubleshoot), HTTP 503. |
| `answer-unavailable` | An answer was replaced with HTTP 502. | [Troubleshoot](#troubleshoot), HTTP 502. |
| `result-withheld` | A tool result was not passed to the model. | [Troubleshoot](#troubleshoot), `result_withheld`. |
| `prompt-attack` | A question was refused because it holds an instruction to the model. | Nothing, unless the question was legitimate: then record it as a false detection. |
| `links-removed` | The model wrote a link, an image or HTML markup, and it was removed from the answer. | Run `make logs ENV=<env> GROUP=tokenizer DIRECTION=tool-response` for the time of the alarm ([Read the logs](#read-the-logs)) and examine the records named in `records` at their source. |
| `restores-unusual` | One answer showed more than 20 personal values. | [Find who received a record](#find-who-received-a-record), review of restores. |
| `arguments-refused` | Five tool calls in five minutes were refused for their arguments. | [Troubleshoot](#troubleshoot), `invalid_arguments`. |
| `agent-log-findings` | Personal data was found in the agent's log. | Treat as a defect: the agent logs tokens only. |
| rule `key-changes` | The policy of a data key was changed, or a key was disabled or scheduled for deletion. | Confirm the change with the key administrator; for the HMAC key see [Unauthorised use of the HMAC key](#unauthorised-use-of-the-hmac-key). |

## Retention

| Store | Kept for | Setting |
| --- | --- | --- |
| Vault table (values and tokens) | 30 days from the creation of an entry | `VAULT_RETENTION_DAYS` |
| Memory (conversations, with tokens) | 7 days | `MEMORY_EXPIRY_DAYS` |
| Log groups | 30 days | `LOG_RETENTION_DAYS` |
| Model invocation log (account) | 1 day | `INVOCATION_LOG_RETENTION_DAYS`, applied by `make account-observability` |
| Recovery points | 35 days; `DAYS` for `make backup-now DAYS=<n>` | fixed |
| Point-in-time recovery of the vault (not in `pr-<n>`) | 35 days; after the table is deleted, its last state only | fixed |

The values with a setting are defaults. To change one, set it in `[env.<env>]` of `local.toml` and deploy:

```
make deploy ENV=<env> APPROVE=never
```

`INVOCATION_LOG_RETENTION_DAYS` is set in `[account.<name>]` and applied by
`make account-observability ACCOUNT=<name>`. `make deploy` refuses a vault retention that does
not exceed `MEMORY_EXPIRY_DAYS` plus `RUNTIME_MAX_LIFETIME_SECONDS`.

## Back up the vault

Not for a pull request environment. As the backup administrator:

```
make backup ENV=<env>        # creates the backup stack: daily backup at 05:00 UTC, kept 35 days
make backup-now ENV=<env>    # one backup now; DAYS=<n> sets how long it is kept
```

Expected: stack `PiiToken-<env>-Backup` complete; `backup-now` prints the ARN of the recovery
point.

List the recovery points (backup administrator):

```
make backups ENV=<env>
```

Expected: one line per recovery point with its time, state and ARN, then
`backups: <n> recovery point(s) in pii-token-<env>-backup`.

- A recovery point in the state `EXPIRED` could not be removed and is still billed: the account
  administrator deletes it.
- The backup administrator cannot delete a recovery point or start a restore; both answer
  `AccessDenied`.

## Restore from a backup

Use when the vault table is lost or damaged. Entries written after the recovery point are lost.
Not for a pull request environment.

Before you start: the `Keys` stack exists; sessions of the account administrator, the restore
operator, the pipeline and the eraser are active.

1. Delete the stacks and keep the keys (account administrator):

   ```
   make destroy ENV=<env> CONFIRM=pii-token-<env> KEEP_KEYS=1 PROFILE=<admin profile>   # test release stage
   make destroy ENV=<env> CONFIRM=pii-token-<env> PROFILE=<admin profile>               # prod release stage
   ```

   Outside a pull request environment `make destroy` deletes no key. In the `test` release stage it
   deletes the `Keys` stack unless `KEEP_KEYS=1` is given, and `make restore` reads the vault
   key from that stack. In the `prod` release stage the `Keys` stack always stays.

2. Delete the damaged table, if it still exists (account administrator):

   ```
   aws dynamodb update-table --table-name pii-token-<env>-vault \
       --no-deletion-protection-enabled --profile <admin profile>
   aws dynamodb delete-table --table-name pii-token-<env>-vault --profile <admin profile>
   ```

3. Restore (restore operator):

   ```
   make restore ENV=<env>
   ```

   Expected: `restore: pii-token-<env>-vault restored, encrypted with the vault key, …`. It uses
   the latest recovery point; `RECOVERY_POINT=<arn>` picks another. If the command stops, run it
   again with `RESTORE_JOB=<id>`, the id it printed.

4. Rebuild the environment:

   ```
   make import-plan ENV=<env>             # account administrator
   make import ENV=<env>                  # pipeline
   make deploy ENV=<env> APPROVE=never    # pipeline
   ```

5. Repeat the erasures made after the recovery point (eraser). Do not use the environment before
   this step:

   ```
   make erase-replay ENV=<env> PROFILE=<eraser's profile>
   ```

   Expected: `make erase-replay: <n> recorded erasures, entries found and deleted for <m>`. The
   message `changed during every attempt`: run the command again.

6. Log in again and check (`make run` in the `test` release stage only):

   ```
   make login ENV=<env> USER=adjuster
   make run ENV=<env> USER=adjuster MODE=model
   ```

   Expected: HTTP 200 with plain values.

A failed restore leaves no table: repeat step 3.

## Restore to a point in time

Use when the table is damaged but still exists, and a state of the last 35 days is needed (up
to about five minutes before now). Do step 1 before the table is deleted: a deleted table keeps
only its last state.

1. Copy the table as it was at the chosen time (restore operator):

   ```
   make restore ENV=<env> POINT_IN_TIME=2026-12-15T10:30:00Z
   ```

   Expected: `restore: pii-token-<env>-vault-pitr holds the vault at … under the vault key`.

2. Delete the stacks and the damaged table: steps 1 and 2 of
   [Restore from a backup](#restore-from-a-backup). Do not delete `pii-token-<env>-vault-pitr`.

3. Put the copy in place (restore operator):

   ```
   make restore ENV=<env> FROM_PITR=1
   ```

4. Steps 4 to 6 of [Restore from a backup](#restore-from-a-backup).

5. Delete the copy, which holds plain values (account administrator):

   ```
   aws dynamodb delete-table --table-name pii-token-<env>-vault-pitr --profile <admin profile>
   ```

If step 1 or 3 stops, run it again with the same arguments and `RESTORE_EXECUTION=<id>`, the id
it printed.

## Rebuild after a removal that kept the data

Use after `make destroy` without `PURGE=1`. `make deploy` alone does not find the kept data.
Tokens issued before the removal stay valid.

```
make import-plan ENV=<env>             # account administrator; writes state/import/<env>.json
make keys ENV=<env>                    # prod release stage only, key administrator
make import ENV=<env>                  # pipeline
make deploy ENV=<env> APPROVE=never    # pipeline
make login ENV=<env> USER=adjuster     # earlier logins no longer work
```

Run all of it on one workstation: the plan is a local file. If it fails, remove the environment
again; the kept data is not affected.

## Erase a person's data

Use after the data controller decided to erase a value. Deletes every vault entry of one value;
its tokens in Memory and in the logs can no longer be turned back into the value. There is no
undo.

Your profile must be named in `ERASER_PRINCIPALS` and may do two things only: `sts:AssumeRole`
on `arn:aws:iam::<account-id>:role/pii-token/pii-token-<env>-eraser` and
`cloudformation:DescribeStacks` on the stack `PiiToken-<env>-Keys`.

```
make erase ENV=<env> KIND=NAME PROFILE=<eraser's profile>
```

Type the value at the prompt; it is not shown and not logged.

Expected: `make erase: the entries of this value are deleted; <n> of its tokens could still be
restored`, or `make erase: the vault holds no entry for this value`.

- `KIND`: `NAME`, `ADDRESS`, `NATIONAL_ID`, `INVALID_NATIONAL_ID`, `PHONE` or `EMAIL`; the command lists every kind
  when `KIND` is wrong.
- Repeat the command for every spelling of the value. Letter case, spacing and the separators of
  phone numbers do not matter; `Zoe` and `Zoë`, or `St.` and `Street`, are different values.
- A name inside an address was stored as part of the address: erase it with `KIND=ADDRESS` and
  the whole address.
- Without a terminal: `make erase … < <file>`, with the value in a file only you can read, and
  delete the file afterwards. Do not write the value on a command line.
- The message `changed during every attempt` (exit code 1): run the command again.
- A later question that contains the value stores it again.
- Record the request and the time in the controller's register, without the value.
- Backups still hold the value for 35 days. After a restore, `make erase-replay` deletes it again
  ([Restore from a backup](#restore-from-a-backup), step 5).

Check: the same command again prints `the vault holds no entry for this value`.

## Find who received a record

Your identity must be named in `AUDITOR_PRINCIPALS`. For example the claim `CLM-1001`:

```
make audit-record ENV=<env> RECORD=CLM-1001
```

Expected: one line per tool result that held the record, and under it one line per restore of
its tokens for the same user:

```
audit-record: <time> returned to <caller> (<user name>) by Claims___get_claim: 4 token(s)
audit-record:   <time> shown in an answer: 3 of them
audit-record:   <time> passed to a tool: 1 of them
```

- `returned to`: the model received the record's values as tokens, on a question of this user.
- `shown in an answer`: the answer showed that many of the record's values to the user.
- `passed to a tool`: the values were restored in an argument of a tool call.
- No line under a tool result: the user was shown none of the values.
- `audit-record: no tool result held CLM-1001 within the log retention`: no user received CLM-1001 within the log retention.
- `<caller>` is the `sub` attribute of the user in the user pool; the user name is `unknown`
  when your profile may not read the pool.

Review of restores, after the alarm `restores-unusual` or periodically:

1. List the answers and look for `"replacements"` above 20:

   ```
   make logs ENV=<env> GROUP=restorer DIRECTION=agent-response SINCE=1440
   ```

2. Find the record a token of such an entry came from:

   ```
   make logs ENV=<env> GROUP=tokenizer PATTERN=<token> SINCE=1440
   ```

   The earliest `tool-response` line names the record in `records`. No such line: the user typed
   the value in a question.

- Entries older than `LOG_RETENTION_DAYS` are gone.
- `records` names a record only for the fields listed in `recordIdFields` (`claimId`,
  `policyId`).

## Change a key policy

`prod` release stage: give a new function access to a data key, or change `ERASER_PRINCIPALS`.

1. Pull request (developer): the function; in `infra/stacks/keys.py` its role and its statement
   in the key policy; in `infra/bootstrap/account.yaml` the role's name in `VaultRoles` and
   `VaultRolesLifecycle`.
2. Review of `infra/stacks/keys.py` by the key administrator.
3. After the merge:

   ```
   make bootstrap ACCOUNT=<name>          # account administrator
   make keys ENV=<env>                    # key administrator
   make deploy ENV=<env> APPROVE=never    # pipeline
   ```

A change of `ERASER_PRINCIPALS` alone: `make keys ENV=<env>`. In the `test` release stage
`make deploy` does all of it.

## Unauthorised use of the HMAC key

The HMAC key alone discloses no stored value. The key combined with read access to the vault
allows a caller to test whether the vault holds a candidate value.

1. Find the callers and count their calls (account administrator; CloudTrail keeps 90 days):

   ```
   make key-use ENV=<env>                # the last 24 hours
   make key-use ENV=<env> SINCE=10080    # the last 7 days, in minutes
   ```

   Expected: `key-use: <n> call(s) by <role ARN>` per caller. A caller other than
   `pii-token-<env>-tokenizer` and `pii-token-<env>-eraser` is marked `(UNEXPECTED)`.
2. Remove the access. A changed key policy: deploy the `Keys` stack from the reviewed commit. A
   changed function: deploy the previous commit. A principal of the eraser role: remove it from
   `ERASER_PRINCIPALS`, then `make deploy` (`test`) or `make keys` (`prod`).
3. Run step 1 again: the call count of the unauthorised caller is the upper bound of the values it
   could test.
4. Report the period, the caller and the count to the data controller.

Do not replace the key: erasure depends on it.

## Change the model

```
# local.toml, [env.<env>]: MODEL = "<Bedrock model id>"
make deploy ENV=<env> STACK=Agent
make eval-agent ENV=<env> PILOT=20
make eval-agent ENV=<env>
```

Keep the model only if `eval-agent` passes.

## Vault Lock

Not configured, and no role of the project may configure it. Enabling it is the organisation's
decision: add `backup:PutBackupVaultLockConfiguration` for the backup administrator in
`infra/bootstrap/account.yaml`, run `make bootstrap`, then as the backup administrator:

```
aws backup put-backup-vault-lock-configuration --backup-vault-name pii-token-<env>-backup \
    --min-retention-days 35 --max-retention-days 35
```

- This is governance mode: it can be removed again.
- `--changeable-for-days <n>` (at least 3) makes it compliance mode. After those days nobody,
  AWS included, can remove the lock or delete a recovery point early, and `make backup-destroy`
  cannot finish until the last recovery point expires. **Do not use compliance mode on a test account.**
- Retention limits other than 35 make every backup job fail.

## Troubleshoot

Deployment and removal:

- **`'<target>' needs the test release stage`**: the account is `prod`; the checks, `run` and
  `mcp` exist in `test` only.
- **`account settings missing`**: run `make account-observability ACCOUNT=<name>`.
- **`the change would replace or remove data`**: the named stack was not changed. If the data is
  not needed, remove the environment with `PURGE=1` and deploy again; otherwise migrate the data.
- **A stack in `ROLLBACK_COMPLETE`**: `make destroy ENV=<env> STACK=<part>` (in `prod` with
  `PROFILE=<admin profile>`), then `make deploy ENV=<env> STACK=<part>`. For the `Keys` stack in
  `prod`: `make keys-destroy`, then `make keys`.
- **A deploy fails because a resource with the same name exists**: an earlier failed creation
  kept the user pool, the table or Memory. If it holds no data, the account administrator
  deletes it and you deploy again; if it holds data,
  [rebuild](#rebuild-after-a-removal-that-kept-the-data).
- **`AccessDenied` for `pii-token-pipeline-sso`**: add the one missing action, limited to the
  project, in `infra/bootstrap/account.yaml` and run `make bootstrap`.
- **`AccessDenied` for `cdk-piitoken-cfn-exec-role` in a stack event**: the same in
  `infra/bootstrap/execution-policies.yaml`.
- **`AccessDenied` for `cdk-piitoken-lookup-role` during `make deploy`**: run `make bootstrap`.
- **Explicit deny for the pipeline in `prod`**: intended. Delete with
  `PROFILE=<admin profile>`; change keys with `make keys`.
- **`AccessDeniedException` on a key for the account administrator**: intended. Keys are managed
  by the key administrator.
- **A failed CodeDeploy deployment**: the stack is rolled back automatically. The cause is in the
  CodeDeploy console, application `pii-token-<env>-functions`.
- **The Agent stack rolls back on `AllowAgent` ("that listing failed")**: an interceptor refused
  the gateway's `tools/list`. Its log has an entry with `direction` `mcp-refused` or
  `interceptor-failed`. Fix, then `make destroy ENV=<env> STACK=Agent` and deploy again.
- **The Gateway stack rolls back: "Protocol type cannot be updated"**: remove the environment
  with `PURGE=1` and deploy again.
- **"no resource policy lets X-Ray put log events"**, or `make run` stops on a missing `spans`
  log stream: delete the Agent stack and deploy it again.
- **`AccessDeniedException` from `DescribeBackupVault`**: the vault does not exist. Confirm with
  `aws backup list-backup-vaults`.
- **A backup job `FAILED` with a KMS error**: deploy the `Keys` stack (`make deploy` in `test`,
  `make keys` in `prod`) and repeat the backup.
- **No notification for an alarm**: check for a confirmed subscription with
  `aws sns list-subscriptions-by-topic --topic-arn <AlertsTopic>`. For key changes, check that a
  trail logs management events: `aws cloudtrail describe-trails`, `get-trail-status`.

Logins:

- **`the saved login of '<user>' is for an earlier deployment`**: `make login ENV=<env>
  USER=<user>`.
- **HTTP 401 `Ineffectual token`, HTTP 403 `insufficient_scope` or `Unauthorized inbound
  token`, or HTTP 400, for a user in the group**: the token expires within a minute. Refresh it.
  A client refreshes a token before its remaining validity falls below one minute plus the
  duration of its longest call.

Answers:

- **HTTP 503 `tokenization unavailable`**: the tokenizer could not replace the personal data,
  and the question was not passed on. Its log entry names the error. Check its permission
  `bedrock:InvokeGuardrailChecks`, the HMAC key and the vault table. `AttributeError` on every
  question: delete `build/lambda` and run `make deploy`.
- **HTTP 500 `request failed`, or JSON-RPC error -32603**: a function failed on the request;
  nothing was passed on. The log entry with `direction` `interceptor-failed` names the error.
  `ValueError` on every request of one gateway: the gateway is configured with the other function.
- **HTTP 502 `answer unavailable`**: the restorer could not read the vault, or the agent returned
  no answer text (`"error": "AnswerShape"`: read the agent's log). Otherwise check the
  restorer's permissions on the vault table and the vault key. `VaultReadIncomplete`: check the
  table's `ReadThrottleEvents`.
- **A status other than 200 with `{"error": "request failed"}`**: the agent, the Runtime or the
  gateway failed. Read the agent's log group and the entry gateway's application log.
- **HTTP 400 `question refused`**: the question holds an instruction to the model. A legitimate
  question is rephrased and recorded as a false detection.
- **HTTP 413 `question too long`**: more than 2000 characters. Shorten or split it.
- **`{"error": "result_withheld"}`**: the tokenizer's log entry names the cause. `ValueError`: a
  result field is in none of the three lists of `identifiers.json` (`fields`, `freeTextFields`,
  `plainFields`), or a record identifier has the wrong form;
  [classify it](../README.md#change-a-tool) and deploy. `PromptAttack`: the result holds an instruction to the
  model; examine the record at its source. Another error: check the tokenizer's permissions.
- **`{"error": "invalid_arguments", …}`**: the model sent an argument the tool does not declare,
  a token where its kind is not accepted, or a token with other text. The error is returned to the
  model as the tool result; for a new argument see [README, Change a tool](../README.md#change-a-tool), step 3.
- **JSON-RPC error -32601 "Method not found"**: an MCP method the interceptor does not pass.
  Add it to `PASSED_METHODS` in `lambdas/interceptor.py` only if it carries no tool argument
  and no tool result.
- **`[link removed]`, `[image removed]` or `[markup removed]` in an answer**: intended; see the
  alarm `links-removed`.
- **`The question was not answered: the agent reached its limit of steps.`**: ask again in a new
  session.
- **`ValueError: an event with neither 'http' nor 'mcp'` in a function's log**: the function was
  invoked directly, not by a gateway.
