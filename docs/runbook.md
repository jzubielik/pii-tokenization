# Runbook

All commands run from the repository root. Targets that touch AWS take `ENV=<name>`
on the command line; the rest of the settings come from `local.mk`.

## Before you start

- Docker, AWS CLI v2 and Python 3 on the host (the browser login runs on the host).
- An AWS profile with SSO: `aws sso login --profile <profile>`.
- `cp local.mk.example local.mk`, then set `PROFILE`, `REGION`, `ACCOUNT_<env>` and
  `LOGIN_SUFFIX_<env>` (the random end of the Cognito login domain).
- `make image` builds the tools image; `make whoami ENV=dev` shows the account and Region.

## Prepare the account (once per account and Region)

    make preflight ENV=dev              # records the account settings before the project
    make bootstrap ENV=dev              # CDK bootstrap without AdministratorAccess
    make account-observability ENV=dev  # model invocation log, Transaction Search

`preflight` writes `state/account/preflight.json` once; `make unbootstrap` restores
the account from it. Run `make bootstrap` again after any change in `infra/bootstrap/`.

## Deploy

    make deploy ENV=dev

Deploys, with the operator's credentials, the permissions boundary and the vault key stack
(`pii-token-dev-vault-key`: the vault table's key, administered by the operator, and the
interceptor role its policy names), then the five CDK stacks (Masking, Users, Vault, Gateway,
Agent) and the agent log group with data protection, before the agent's first call. The CDK
execution role uses the vault key only through DynamoDB and cannot change its policy.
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

## Teardown

    make destroy ENV=dev        # every stack, then the Runtime log groups
    make unbootstrap ENV=dev    # once no environment is left
    make verify-clean ENV=dev   # expects "verify-clean: left: 0"

The HMAC key (Vault stack) and the vault key (vault key stack) are scheduled for deletion and
stay in `PendingDeletion` for 7 days: unusable and not billed. `verify-clean` accepts them.

## Deploy again after a teardown

Run "Prepare the account" again only after `make unbootstrap`; otherwise `make deploy`
and `make users`. A new key means new tokens: tokens from the previous environment
match nothing.

## Troubleshoot

- A stack in `ROLLBACK_COMPLETE`: `make destroy ENV=dev STACK=<part>`, then
  `make deploy ENV=dev STACK=<part>`.
- A missing action in a deploy error: the CDK execution policy
  (`infra/bootstrap/execution-policies.yaml`) lacks it; add that one action, scoped to
  the project, then `make bootstrap`.
- A new guardrail version: Vault and Agent import it, Gateway imports from Vault.
  Destroy Agent, Gateway, Vault in that order, then `make deploy ENV=dev`.
- `account settings missing`: `make account-observability ENV=dev` first.
