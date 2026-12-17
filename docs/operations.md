# Operations reference

Roles and their permissions, effects of the release stage of an account, and production
requirements outside this repository. The commands are in the [runbook](runbook.md).

## Roles

Each kind of change belongs to one role. The pipeline, the key administrator, the backup
administrator and the restore operator cannot remove what another of them manages, with one
exception: the key administrator removes the keys of every environment.

| Role | May | May not |
| --- | --- | --- |
| Account administrator (a person, IAM Identity Center) | Prepare and remove the account; create users; delete retained application data; verify a removal | Manage the HMAC, vault and Memory keys of an environment in the `prod` release stage |
| Pipeline, `pii-token-pipeline-sso` | Deploy and remove environments; run the smoke test of a pull request environment | Create IAM resources; administer keys; search the account by tag. In the `prod` release stage: delete any stack, change a `Keys` or `Backup` stack |
| Key administrator, `pii-token-key-admin` | Deploy the `Keys` stack in the `prod` release stage; remove the keys of any environment | Read data; use a key to encrypt, decrypt or compute a MAC |
| Backup administrator, `pii-token-backup-admin` | Deploy and remove the `Backup` stack; administer the backup key and the access policy of the backup vault; start a backup | Restore or copy a recovery point; reach the vault table or the HMAC, vault and Memory keys |
| Restore operator, `pii-token-restore` | Start a restore of the vault table, from a recovery point or to a point in time | Read or change items of the vault; manage backups, keys or stacks |
| Eraser, `pii-token-<env>-eraser` (a person appointed by the data controller) | Delete the vault entries of one value and record the erasure; repeat recorded erasures after a restore | Read a value or a token entry; change anything else |

The backup administrator and the restore operator exist in both release stages.

The pipeline creates IAM roles and keys only through the CloudFormation execution role, inside
the permissions boundary `PiiTokenCdkPermissionsBoundary`. Every role of an environment carries
that boundary.

## Default profile of each command

Each command uses the profile of its role from `local.toml`. `PROFILE=<profile>` on the command
line overrides it.

| Profile | Commands |
| --- | --- |
| `PIPELINE_PROFILE` | `deploy`, `destroy`, `import`, `smoke-interceptor` |
| `KEY_ADMIN_PROFILE` | `keys`, `keys-destroy`; within `test-env`, `test_key_policy_change_reaches_a_subscriber`, which writes a key policy back |
| `BACKUP_ADMIN_PROFILE` | `backup`, `backup-now`, `backups`, `backup-destroy` |
| `RESTORE_PROFILE` | `restore` |
| `ADMIN_PROFILE` | The account commands (`preflight`, `bootstrap`, `account-observability`, `unbootstrap`, `verify-unbootstrapped`, `test-account`) and every other environment command: `status`, `logs`, `audit-record`, `key-use`, `import-plan`, `users`, `login`, `refresh-login`, `run`, `run-direct`, `mcp`, `test-env`, the `verify-*`, `eval-*`, `measure-*` and `probe-*` commands, `whoami` |
| `PROFILE=<profile>` of the person who erases | `erase`, `erase-replay`, `test-erasure` |

`destroy` with `PURGE=1`, and any `destroy` in the `prod` release stage, needs
`PROFILE=<admin profile>`.

## Release stage

Each account is `test` or `prod`: `BOOTSTRAP_RELEASE_STAGE` in its table of `local.toml`. The
value applies to every environment of the account. After changing it, run
`make bootstrap ACCOUNT=<name>` before any deployment.

| | `test` | `prod` |
| --- | --- | --- |
| Pipeline | May create, update and delete every stack of an environment | May not delete any stack and may not change a `Keys` or `Backup` stack |
| `Keys` stack | Deployed by `make deploy` | Deployed by the key administrator with `make keys`; `make deploy` requires it to exist |
| Key policies | The CloudFormation execution role may manage the keys | Only `pii-token-key-admin` may change a policy, schedule a deletion, disable a key or its rotation, change the description or tags, revoke a grant, or create a grant other than for an AWS service |
| Roles and settings of the checks | `pii-token-<env>-tester`, `pii-token-<env>-probe` and `SCRIPTED_MODEL = 1` are available | Not deployed; `SCRIPTED_MODEL = 1` is refused |
| Checks and evaluations | Available | Refused before any AWS call: `test-env`, `test-erasure`, `eval-detector`, `eval-agent`, `measure-token-arguments`, the `probe-*` commands, `verify-regex-engines`, `verify-client-id`, `verify-policy-order`, `mcp`, `run`, `run-direct` |
| `make destroy` | By the pipeline; `KEEP_KEYS=1` leaves the `Keys` stack | By the account administrator; the `Keys` stack always stays |

Whether data survives `make destroy` does not depend on the release stage: a pull request environment (`pr-<n>`)
deletes its data with its stacks; every other environment keeps its data.

## Production deployment

| Production requires | The repository provides | The organisation adds |
| --- | --- | --- |
| One account per environment | The `prod` release stage. Environments of one account are not isolated from each other. | The accounts; service control policies and IAM Identity Center assignments that restrict the account administrator. |
| Separation of duties | One role per kind of change ([Roles](#roles)). `make test-account` checks the four account roles against the profiles of `SEPARATION_PROFILES`; the eraser role is not part of that check. | Principal lists in `local.toml` in which nobody is named for two roles. |
| Keys out of reach of the pipeline | The key policies and pipeline permissions of the `prod` release stage ([Release stage](#release-stage)); the backup key is administered by `pii-token-backup-admin` only, in both stages. | Nothing further. |
| Notification of incidents | Alarms and key changes are published to the topic `pii-token-<env>-alerts` ([runbook, Alerts](runbook.md#alerts)). | Subscriptions of the people who respond; a trail that logs management events, kept running. |
| Backups that survive the account administrator | A daily backup kept 35 days, a backup key of its own, a restore only by `pii-token-restore`. | A backup account with a copy rule, and Vault Lock ([runbook, Vault Lock](runbook.md#vault-lock)). |
| Deployment by a pipeline | CI runs `make check` and `make audit`. Environments are deployed by a person with the pipeline's profile. | A role for the pipeline with federated credentials, and an approval before a deployment to `prod`. |
| Sign-in of users | Test users with passwords, without a second factor. | Sign-in through the organisation's identity provider, which enforces the second factor. |
| Access to records | Rules that decide by group, audience and client. | Authorisation per record in the tools. |
| Gradual release of a function | CodeDeploy shifts all requests at once and rolls back on a failed deployment or an alarm of the function. | A canary configuration, once traffic is steady. |
| Retention | Settings per environment and per account ([runbook, Retention](runbook.md#retention)). | Values from the retention schedule of the organisation. |
| Erasure of a person's data | `make erase`, the register of erasures, and `make erase-replay` after a restore ([runbook, Erase a person's data](runbook.md#erase-a-persons-data)). | The controller's register of requests; erasures are repeated from it only when the register of erasures itself is lost. |
| An audit record that outlasts its administrators | Log entries that name the user and the tokens of every tool result and of every restore, and the record for the fields of `recordIdFields`; an alarm on an answer with more than 20 restored values ([runbook, Find who received a record](runbook.md#find-who-received-a-record)). Kept 30 days by default. | Storage that the account administrator cannot change, with the retention the audit requires. |

## Cost and capacity

Cost of one question with Amazon Nova Micro, measured on 2026-12-16 at the prices of
[evaluation method, section 8](evaluation-method.md#8-cost):

| Item | Per question | USD |
| --- | --- | --- |
| AgentCore Runtime | 0.0016 vCPU-hours, 0.043 GB-hours | 0.00094 |
| Detector | 2 calls, both checks | 0.00036 |
| Model | 1,968 input tokens, 206 output tokens | 0.00010 |
| AgentCore Policy | 2 decisions | 0.00005 |
| AgentCore Gateway | 4 invocations | 0.00002 |
| KMS and Lambda | 2.85 `GenerateMac` calls; 7.9 interceptor invocations (tokenizer and restorer, 3.95 each), plus the tools function | below 0.00002 |
| Total | | about 0.0015 |

Sources: Runtime from the CloudWatch metrics `CPUUsed-vCPUHours` and `MemoryUsed-GBHours` over
270 sessions, one per question, each idle for 60 seconds before it ends; model tokens from the
320 local runs of [`docs/evidence/agent-eval.json`](evidence/agent-eval.json); the other rows from [`docs/evidence/latency.json`](evidence/latency.json).
Keys, storage and logs are not included.

| Questions per month | USD |
| --- | --- |
| 1,000 | 1.5 |
| 10,000 | 15 |
| 100,000 | 150 |

Capacity: 10 simultaneous questions used the reserved concurrency of 10 on the tokenizer without
a throttle; median answer time 5.4 to 5.6 seconds, 10.8 seconds with cold starts. A higher load
is not measured.

## Operator actions for the limitations

The limitations themselves, with their consequences:
[threat model, section 10](threat-model.md#10-limitations-of-the-deployment).

| Limitation | Operator action |
| --- | --- |
| Environments of one account are not isolated from each other. | Deploy a production environment in an account of its own. |
| The pipeline can invoke the interceptor functions of pull request environments directly. | Check a production environment through the gateways only. |
| No environment is deployed or removed by CI. | Deploy and remove environments with the pipeline's profile. |
| `make deploy` does not find data kept by an earlier removal. | Use [runbook, Rebuild after a removal that kept the data](runbook.md#rebuild-after-a-removal-that-kept-the-data). |
| A recovery point that AWS Backup cannot remove stays billed. | Check the backup vault for `EXPIRED` recovery points ([runbook, Back up the vault](runbook.md#back-up-the-vault)). |
| In the `prod` release stage the key administrator decides who may erase. | Apply a change of `ERASER_PRINCIPALS` with `make keys`. |
| The alerts topic has no subscription after a deployment. | Subscribe the people who respond ([runbook, Alerts](runbook.md#alerts)). |
| Key changes are reported only while a trail logs management events. | Keep the account's trail, or `pii-token-management-events`, running. |
| The bound of the alarm `restores-unusual` is fixed at 20. | Set `RESTORES_IN_ONE_ANSWER` in `infra/stacks/alerts.py` from the environment's own traffic. |
| Each function serves at most 10 requests at a time. | Raise `CONCURRENCY` in `infra/stacks/vault.py` to the expected peak. |
| Log entries, the audit record included, are kept for the retention of their log group. | Set `LOG_RETENTION_DAYS` and `INVOCATION_LOG_RETENTION_DAYS` from the audit requirements. |
| The scripted model is part of the Runtime package of every environment. | None in the `prod` release stage: `SCRIPTED_MODEL = 1` is refused. |
| Detection in free text covers English and Polish only. | Add labelled samples of a new language and run `make eval-detector`. |
| The prompt attack check can refuse a legitimate text. | Record each such text as a false detection. |
| The interceptor recognises two answers of the tools gateway by their wording. | Run `make verify-client-id` and `make verify-policy-order` after an update of the service. |
