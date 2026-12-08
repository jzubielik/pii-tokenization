# Runbook

All commands run from the repository root. Targets that touch AWS take `ENV=<name>`
on the command line; the rest of the settings come from `local.mk`.

## Before you start

- Docker, AWS CLI v2 and Python 3 on the host (the browser login runs on the host).
- An AWS profile with SSO: `aws sso login --profile <profile>`.
- `cp local.mk.example local.mk`, then set `PROFILE`, `REGION`, `ACCOUNT_<env>` and
  `LOGIN_SUFFIX_<env>` (the random end of the Cognito login domain).
- Optional per environment in `local.mk`: `MEMORY_EXPIRY_DAYS_<env>` (3-3650, default 7),
  how long Memory keeps session events.
- `make image` builds the tools image; `make whoami ENV=dev` shows the account and Region.

## Prepare the account (once per account and Region)

    make preflight ENV=dev              # records the account settings before the project
    make bootstrap ENV=dev              # CDK bootstrap without AdministratorAccess
    make account-observability ENV=dev  # model invocation log, Transaction Search

`preflight` writes `state/account/preflight.json` once; `make unbootstrap` restores
the account from it. Run `make bootstrap` again after any change in `infra/bootstrap/`.

## Deploy

    make deploy ENV=dev

Deploys, with the operator's credentials, the permissions boundary and the key stack
(`pii-token-<env>-vault-key`: the vault, HMAC and Memory keys, administered by the operator,
and the interceptor role their policies name), then the five CDK stacks (Masking, Users,
Vault, Gateway, Agent) and the agent log group with data protection, before the agent's
first call. Each stack goes through a change set; a change that would replace or remove
data (keys, vault table, user pool and group, Memory) stops the deploy and nothing changes.
Both functions run behind the alias `live`; CodeDeploy shifts it to a new version at once
and rolls back when the deployment fails or the function's error alarm fires. After a full
deploy the three newest guardrail versions stay and older ones are deleted (Bedrock allows
20 per guardrail).
cdk asks before IAM changes; `APPROVE=never` deploys without asking.
`STACK=<part>` deploys one stack when the stacks it imports from exist.

    make smoke-interceptor ENV=dev      # tokens out, values back, before any user call

## Users and a first question

    make users ENV=dev                          # adjuster and intern; passwords shown once
    make login ENV=dev USER=adjuster            # browser login (PKCE)
    make login ENV=dev USER=intern PRINT=1      # prints the address for a private window
    make run ENV=dev USER=adjuster MODE=scripted
    make run ENV=dev USER=adjuster MODE=model
    make run ENV=dev USER=intern MODE=scripted  # expected: 403, no access to the agent
    make run-direct ENV=dev USER=adjuster       # expected: 401, Runtime only via the Gateway

The adjuster gets the answer with plain values. An expired login:
`make refresh-login ENV=dev USER=<user>`.

## Verify

Every check of the project, in this order: `verify-span-values` puts a matching number into the
spans, so it goes last.

    make verify-regex-engines ENV=dev  # the identifier pattern: Python vs CloudWatch masking
    make verify-free-text ENV=dev      # the guardrail on free-text samples, three runs each
    make verify-gateway-logs ENV=dev   # gateway logs without request or response bodies
    make verify-client-id ENV=dev      # Cedar reads client_id; redeploys the Gateway stack
    make verify-policy-order ENV=dev   # Policy sees the restored value; redeploys the Gateway stack
    make verify-read-access ENV=dev    # who can read what: users, people's roles, agent role
    make verify-model-log ENV=dev      # spans, invocation log, Memory; after make run ... MODE=model
    make verify-key ENV=dev            # KMS HMAC key, GenerateMac only by the interceptor
    make verify-span-values ENV=dev    # up to 3 paid model calls until the number is in a span

`verify-client-id` and `verify-policy-order` deploy rule variants of the Gateway stack
(cdk asks before IAM changes) and end with the variant the project runs with.
Each check writes `results/<check>.json` (counts and statuses, never an event body) and exits
with 1 only on a real problem.

## Deploy from CI

The pipeline assumes its own IAM role (OIDC) and runs without a terminal:

    make bootstrap ENV=<env> CI_ROLE=<ci-role-arn>     # once, by a person: CDK roles trust it
    make deploy ENV=<env> APPROVE=never
    make destroy ENV=<env> PURGE=1 CONFIRM=pii-token-<env>
    make verify-clean ENV=<env>

The role that creates an environment's keys administers them, and deploy never changes
that. An environment a person created stays out of the pipeline's reach: its deploys find
the key stack unchanged, and the pipeline's role cannot read, change or delete those keys.
Test environments the pipeline creates are administered by its role, so it can also purge
them; run verify-clean for them with the same role. Policy rule names carry the
environment, so several environments share one account.

## Teardown

    make destroy ENV=dev            # every stack; the data is retained
    make destroy ENV=dev PURGE=1    # every stack and the data
    make unbootstrap ENV=dev        # once no environment is left
    make verify-clean ENV=dev       # expects "verify-clean: left: 0"

Without `PURGE` the keys, the vault table, the user pool with its group and Memory stay
(DeletionPolicy Retain). `PURGE=1` (whole environment only) deletes them with the operator's
credentials. Deleted keys stay in `PendingDeletion` for 7 days: unusable and not billed;
`verify-clean` accepts them.

## Deploy again after a teardown

After a destroy without `PURGE`:

    make import ENV=dev     # adopts the retained data into new stacks
    make deploy ENV=dev     # adds everything else

`deploy` refuses to create a stack while its retained data is left over. The users keep
their passwords and the tokens stay valid: the HMAC key is the same.
After `PURGE=1`: `make deploy` and `make users`; a new key means new tokens, and tokens from
the previous environment match nothing.
Run "Prepare the account" again only after `make unbootstrap`.

## Troubleshoot

- A stack in `ROLLBACK_COMPLETE`: `make destroy ENV=dev STACK=<part>`, then
  `make deploy ENV=dev STACK=<part>`.
- A missing action in a deploy error: the CDK execution policy
  (`infra/bootstrap/execution-policies.yaml`) lacks it; add that one action, scoped to
  the project, then `make bootstrap`.
- "the change would replace or remove data": the deploy stopped before any change. If the
  data does not matter, `make destroy ENV=dev PURGE=1` and deploy again; otherwise migrate it.
- A CodeDeploy deployment failed: the stack rolls back and the alias returns to the previous
  version; the reason is in the CodeDeploy console (application `pii-token-<env>-functions`).
- `account settings missing`: `make account-observability ENV=dev` first.
