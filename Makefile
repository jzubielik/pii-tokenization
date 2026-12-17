# pii-tokenization. The host needs make, docker and GNU xargs; Python and the project's tools
# run in the tools image (make image). Targets that touch AWS read an account table and an
# environment table from local.toml (gitignored; copy local.toml.example); account targets take
# ACCOUNT=<name>, the others ENV=<env>:
# make bootstrap ACCOUNT=sandbox, make whoami ENV=dev
#
# Each target runs in two containers of the tools image. The plan (python -m ops plan, ops/)
# has no network, no credentials and the repository read-only except logs/: it reads local.toml,
# checks the settings and prints the arguments of the target's docker run, separated by NUL.
# xargs passes them to docker; that container runs python -m ops exec, which runs the target's
# commands and writes logs/<UTC start>-<target>[-<env>].log.

IMAGE := pii-tokenization-tools

# Settings come from the make command line or from local.toml, never from the shell environment:
# only the variables of the command line reach the plan (their names with --set, their values
# with -e NAME). ENV, ACCOUNT or PROFILE set only in the shell, common in other tooling, are
# reported by name and refused: ACCOUNT and PROFILE by every AWS target, ENV by the environment
# targets.
COMMAND_LINE := $(strip $(foreach v,$(.VARIABLES),$(if $(filter command line,$(origin $(v))),$(v))))
SHELL_ONLY := $(strip $(foreach v,ENV ACCOUNT PROFILE,$(if $(filter environment%,$(origin $(v))),$(v))))
# A terminal only when there is one: CI runs without, and docker -t fails there.
TTY := $(shell [ -t 0 ] && echo 1)
TOKENS := $(HOME)/.config/pii-tokenization

PLAN := docker run --rm --memory 4g --memory-swap 4g \
	--user $(shell id -u):$(shell id -g) --cap-drop ALL --security-opt no-new-privileges \
	-e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 --network none \
	-v $(CURDIR):/work:ro -v $(CURDIR)/logs:/work/logs $(foreach v,$(COMMAND_LINE),-e $(v)) \
	$(IMAGE) python -m ops plan

# $(call ops,<target>,<directories it mounts>,<private directories it mounts>): the plan into a
# file of our own, the mounted directories created once the plan passed (docker would create
# them as root), then the target's container. xargs -o gives that container the terminal;
# without one, -o fails, and the container keeps make's standard input (a value piped to make
# erase).
ops = @mkdir -m 700 -p logs && plan=$$(mktemp) && trap 'rm -f "$$plan"' EXIT && \
	$(PLAN) $(1) --image $(IMAGE) --repo $(CURDIR) --home $(HOME) \
		--uid $(shell id -u) --gid $(shell id -g) $(if $(TTY),--tty) \
		$(foreach v,$(COMMAND_LINE),--set $(v)) $(foreach v,$(SHELL_ONLY),--shell $(v)) \
		>"$$plan" && \
	$(if $(strip $(2)),mkdir -p $(2) && )$(if $(strip $(3)),mkdir -m 700 -p $(3) && )\
	xargs -0 -r -x -a "$$plan" $(if $(TTY),-o) docker

.PHONY: image lock check secrets lint types test test-evals audit outdated eval-detector eval-agent measure-latency measure-token-arguments flow injection synth checkov package regex-ref whoami model-route test-env test-erasure test-account \
	preflight bootstrap unbootstrap deploy keys keys-destroy backup backup-now backup-destroy restore users erase erase-replay login smoke-interceptor destroy mcp verify-destroyed verify-unbootstrapped refresh-login verify-client-id verify-policy-order verify-regex-engines account-observability observability run run-direct probe-patterns probe-mcp-protocol probe-guardrail-checks import import-plan status logs audit-record backups key-use

image:
	docker build -t $(IMAGE) .

# Every dependency is pinned by version and by the hash of each of its files: the *.in files
# name the direct dependencies, make lock resolves them into the *.txt files (pip-compile) and
# cdk-cli/package-lock.json (npm), and the image, the agent package and the functions' package
# install only those files. Run after changing a *.in file or cdk-cli/package.json, with network.
PYTHON_IMAGE := python:3.14.11-slim-trixie@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e
NODE_IMAGE := node:26.15.0-trixie-slim@sha256:d1bc497dd8ceb2b022365a924f667bca16d1cfe64079911ede70f426a8346818
PIP_TOOLS := pip-tools==7.7.0
COMPILE := /tmp/.local/bin/pip-compile --quiet --generate-hashes --allow-unsafe --strip-extras \
	--no-emit-index-url
# A file of the functions' package (make package), the target that rebuilds it.
LAMBDA_PACKAGE := build/lambda/lambdas/interceptor.py
lock:
	docker run --rm --user $(shell id -u):$(shell id -g) -e HOME=/tmp -v $(CURDIR):/work -w /work \
		$(PYTHON_IMAGE) sh -c 'rm -f requirements-dev.txt agent/requirements.txt lambdas/requirements.txt checkov.txt evals.txt && \
		pip install --quiet --user $(PIP_TOOLS) && \
		$(COMPILE) --output-file requirements-dev.txt requirements-dev.in && \
		$(COMPILE) --output-file agent/requirements.txt agent/requirements.in && \
		$(COMPILE) --output-file lambdas/requirements.txt lambdas/requirements.in && \
		$(COMPILE) --output-file checkov.txt checkov.in && \
		$(COMPILE) --output-file evals.txt evals.in'
	docker run --rm --user $(shell id -u):$(shell id -g) -e HOME=/tmp -v $(CURDIR)/cdk-cli:/work \
		-w /work $(NODE_IMAGE) npm install --package-lock-only --ignore-scripts --no-audit --no-fund

# Every check CI runs without network, in this order (CI also runs make audit); each also runs
# alone. The checks have no network, no AWS
# credentials and the repository read-only (ops/plan.py).
check: secrets lint types test test-evals synth checkov

# Keys and secrets in the history and in the working tree, files not committed yet included.
secrets:
	$(call ops,secrets)

# ruff with the bandit rules (S) of pyproject.toml.
lint:
	$(call ops,lint)

# mypy in strict mode on every package but the tests (pyproject.toml).
types:
	$(call ops,types)

# The infrastructure tests synthesize the stacks, which need the Runtime package and the
# functions' package.
test: build/agent/main.py $(LAMBDA_PACKAGE)
	$(call ops,test)

# pip-audit on every file make lock writes and npm audit on cdk-cli/package-lock.json. Needs
# the network (the advisory databases), so it runs beside make check, not in it.
audit:
	$(call ops,audit)

# A newer release of any installed package or of the CDK CLI that outdated-exceptions.txt does
# not list. Needs the network (the package indexes); run before a deployment.
outdated:
	$(call ops,outdated)

# The evaluation tasks on a fake detector, in the evals environment of the image (evals.in).
test-evals:
	$(call ops,test-evals)

flow:
	$(call ops,flow)

# Prompt injection scenarios with a model that obeys the instruction in the data, and the
# barrier that stops each (scripts/injection.py, docs/threat-model.md). No AWS.
injection:
	$(call ops,injection)

# Both release stages, then cfn-lint; cdk.out is the only writable mount. cdk-nag (AwsSolutions,
# infra/app.py) fails the synth on a finding not acknowledged on its resource.
synth: build/agent/main.py $(LAMBDA_PACKAGE)
	$(call ops,synth,cdk.out)

# checkov on the templates of both release stages and on the bootstrap templates; a finding is
# skipped only on its resource, with a reason (checkov metadata), never in a config file.
checkov: synth
	$(call ops,checkov)

# The Runtime package and the functions' package for arm64 Linux (ops/plan.py); build/ is the
# only writable mount.
package: build/agent/main.py $(LAMBDA_PACKAGE)

# Rebuilt only when the agent code or its pinned dependencies change.
build/agent/main.py: agent/requirements.txt agent/__init__.py agent/app.py agent/logs.py agent/memory.py agent/scripted_model.py agent/entry.py
	$(call ops,package,build)

# The interceptor and tools functions with their pinned SDK; rebuilt when a file of piitoken or
# lambdas changes.
$(LAMBDA_PACKAGE): $(shell find piitoken lambdas -type f -not -path '*/__pycache__/*' 2>/dev/null)
	$(call ops,package-lambda,build)

# tests/data is mounted read-write for this target only.
regex-ref:
	$(call ops,regex-ref)

# ---- AWS -----------------------------------------------------------------------------------
# Every target that touches AWS first checks, in its container, that the profile has a session.
# The profile of each target: docs/operations.md, Default profile of each command; PROFILE= on
# the command line overrides it.

# Who and where: the settings in effect and a check that the profile is in the account of the
# environment.
whoami:
	$(call ops,whoami)

# How the agent reaches the model in REGION (read-only): in-Region or a geographic profile,
# with the destination Regions the account reports. A deploy passes this as modelRoute.
model-route:
	$(call ops,model-route)

# Read-only: the account settings make account-observability changes and make unbootstrap
# restores (scripts/bootstrap.py). state/ is the only writable mount.
preflight:
	$(call ops,preflight,state)

# This project's CDK bootstrap in REGION: pii-token-cdk-policies, pii-token-account (boundary,
# key administrator and pipeline role pii-token-pipeline-sso, each trusting only the principals
# of its own setting, KEY_ADMIN_PRINCIPALS and PIPELINE_PRINCIPALS of the account) and
# PiiTokenToolkit, without AdministratorAccess. Once per account and Region; shared by every
# environment. The account's BOOTSTRAP_RELEASE_STAGE is the release stage it serves: prod keeps
# the pipeline off the key stacks (make keys deploys them). Every account gets the backup roles
# (BACKUP_ADMIN_PRINCIPALS, RESTORE_PRINCIPALS) and, where make preflight recorded none, the
# service-linked roles of AWS Backup and AgentCore and a trail of management events.
bootstrap:
	$(call ops,bootstrap)

# Account settings shared by every environment: the model invocation log and Transaction Search
# (scripts/account_observability.py). Once per account and Region, after make preflight;
# restored only by make unbootstrap.
account-observability:
	$(call ops,account-observability)

# The environment's agent log group with retention and data protection
# (scripts/observability.py); make deploy runs it after the Agent stack.
observability:
	$(call ops,observability)

# Deletes the bootstrap after you type its stack name, once no environment is left.
unbootstrap:
	$(call ops,unbootstrap)

# The environment (scripts/deploy.py): Keys, Masking, Users, Vault, Gateway and Agent, then the
# agent log group; on a prod account without Keys, which make keys deploys.
# STACK=<Keys|Masking|Users|Vault|Gateway|Agent> deploys that stack alone. Interactive: cdk
# asks before IAM changes; APPROVE=never deploys without asking. Builds the Runtime package
# and the functions' package first when their code changed.
deploy: build/agent/main.py $(LAMBDA_PACKAGE)
	$(call ops,deploy)

# The Keys stack of a prod release stage environment, as the key administrator
# (scripts/keys.py): changes shown, a key replacement refused, applied after "yes"
# (APPROVE=never without asking), the keys checked. Before make deploy.
keys: build/agent/main.py
	$(call ops,keys)

# Schedules the deletion (7 days) of an environment's retained keys, and deletes its Keys stack
# if it still exists, as the key administrator, on every account; after make destroy and the
# typed stack name (CONFIRM without a terminal). make destroy PURGE=1 never deletes keys.
keys-destroy:
	$(call ops,keys-destroy)

# The Backup stack of an environment other than pr-<n>, as the backup administrator
# (scripts/backup.py): backup key, backup vault with its access policy, daily plan for the vault
# table. Changes shown, a replacement of the key or the vault refused, applied after "yes"
# (APPROVE=never without asking), the result checked.
backup: build/agent/main.py
	$(call ops,backup)

# One backup of the vault table on demand, kept DAYS days (the plan's retention by default);
# waits for the job and prints the recovery point.
backup-now:
	$(call ops,backup-now)

# Deletes the environment's backups for good, after the typed stack name (CONFIRM without a
# terminal): the Backup stack, the vault's access policy, every recovery point, the vault, and
# the backup key scheduled for deletion (7 days).
backup-destroy:
	$(call ops,backup-destroy)

# The vault table restored from a backup, as the restore operator (scripts/restore.py):
# RECOVERY_POINT=<arn>, or the latest completed one of the vault. The table must not exist; it
# is restored under its fixed name with the vault key, then checked and tagged. make
# import-plan, make import and make deploy adopt it.
restore:
	$(call ops,restore)

# adjuster (in the group) and intern with permanent passwords (scripts/users.py), written to
# state/users/<env>.txt (0600), never to the screen or the log; an existing user gets a new
# password.
users:
	$(call ops,users,state)

# Deletes every vault entry of one value of KIND, as pii-token-<env>-eraser (scripts/erase.py):
# the value is typed without echo, or piped on standard input; never on the command line.
erase:
	$(call ops,erase)

# Deletes again the vault entries of every erasure in the register (scripts/erase.py), after a
# restore of the vault returned them.
erase-replay:
	$(call ops,erase-replay)

# Browser login of USER with PKCE (scripts/auth.py), in a container whose listener is published
# on 127.0.0.1:8976 only: the address to open is printed, the browser on this machine comes
# back to http://localhost:8976/callback.
login:
	$(call ops,login,,$(TOKENS))

# The deployed interceptor functions called directly, a tool response to the tokenizer and a
# tool request to the restorer (scripts/smoke_interceptor.py): key, vault and detector before
# the gateways exist.
smoke-interceptor:
	$(call ops,smoke-interceptor)

# Whether CloudWatch Logs masks what the tokenizer replaces (scripts/verify_regex_engines.py).
verify-regex-engines:
	$(call ops,verify-regex-engines,results)

# Deletes STACK=<part>, or every stack of the environment, after you type the name
# (scripts/destroy.py). The data (keys, vault table, register of erasures, user pool, Memory) is
# retained, except in a pull request's environment; PURGE=1 deletes it too, except the keys, which
# make keys-destroy deletes. The bootstrap stays. A prod account denies the pipeline any stack
# deletion: a person runs it there with PROFILE=<admin profile>.
destroy:
	$(call ops,destroy)

# Rebuilding an environment whose data an earlier destroy retained (scripts/adopt.py):
# make import-plan (admin profile: finds the data by tag, writes state/import/<env>.json),
# make keys in the prod release stage (imports the keys), make import (the pipeline: imports by
# the plan), then make deploy adds the rest.
import-plan: build/agent/main.py
	$(call ops,import-plan,state)

import: build/agent/main.py
	$(call ops,import)

# The saved logins (~/.config/pii-tokenization) are refreshed in the target's container
# before its script, which reads them read-only under /tokens.

# One tool call through the tools gateway as USER with TOKEN=<exchanged|login|none> and TOOL
# (scripts/mcp_call.py); ARGS='<json>' overrides the arguments.
mcp:
	$(call ops,mcp,,$(TOKENS))

# One question to the agent through the entry gateway's Agent target as USER, MODE=scripted|model
# (scripts/run.py); run-direct sends the same request straight to the Runtime. PROMPT='<question>'
# asks a question of your own and prints it as the agent received it; SESSION=<id> continues
# the conversation of an earlier run, which prints its session id.
run:
	$(call ops,run,results,$(TOKENS))

run-direct:
	$(call ops,run-direct,results,$(TOKENS))

# The acceptance tests (acceptance/, docs/runbook.md, Check the environment): pytest against a
# deployed environment. Each target writes the record of its run to
# docs/evidence/<name>-tests.json and a JUnit report to results/.
#
# test-env: the questions to the agent, the access matrix, the keys, the logs and the alerts,
# after make deploy, make users and make login of both users. Both logins are refreshed first.
# Up to five questions answered by the model; PAID=0 leaves out the tests that make them. Two of its
# questions raise alarms of the environment, which notify the subscribers of its alerts topic.
test-env:
	$(call ops,test-env,docs/evidence results,$(TOKENS))

# test-erasure: records the example's name in the register of erasures and deletes its vault
# entries as the eraser role, then replays the register, after make test-env; PROFILE names a
# profile of the eraser's principals.
test-erasure:
	$(call ops,test-erasure,docs/evidence results)

# Read-only reports of a deployed environment (scripts/report.py; docs/runbook.md):
#   status   its stacks with their status and its alarms in the state ALARM
#   logs     GROUP=tokenizer|restorer|tools|agent|gateway-entry|gateway-tools|invocations, the
#            entries of the last SINCE minutes (60), filtered by one of PATTERN=<text>,
#            DIRECTION=<direction> or ERRORS=1; read as the role that may read the group
#            (tools: the caller's own profile)
#   audit-record  RECORD=<id>: who received the record and whether its values were shown to them
#   backups  the recovery points of its backup vault (backup administrator)
#   key-use  who called GenerateMac with the HMAC key in the last SINCE minutes (1440)
status:
	$(call ops,status)

logs:
	$(call ops,logs)

audit-record:
	$(call ops,audit-record)

backups:
	$(call ops,backups)

key-use:
	$(call ops,key-use)

# After make destroy: nothing of the environment remains (scripts/verify_clean.py). Lists the
# whole account, so it runs with the account's admin profile, not the pipeline's.
verify-destroyed:
	$(call ops,verify-destroyed)

# After make unbootstrap: nothing of the project, of any environment, and the account settings
# as before it (state/account/preflight.json).
verify-unbootstrapped:
	$(call ops,verify-unbootstrapped)

# test-account, after make bootstrap: every profile of the account's SEPARATION_PROFILES tries
# to assume every account role; each must be let in exactly where the role's principals setting
# names it, and into one role at most (scripts/verify_role_separation.py). The sessions
# obtained are not used.
test-account:
	$(call ops,test-account,docs/evidence results)

refresh-login:
	$(call ops,refresh-login,,$(TOKENS))

# Probes (README.md, Other checks): a service's behaviour measured on temporary
# resources, deleted at the end; the record goes to docs/evidence/<probe>.json, committed with the
# change.
# Candidate identifier patterns on temporary guardrails and log groups
# (scripts/probe_patterns.py).
probe-patterns:
	$(call ops,probe-patterns,docs/evidence)

# The tools gateway's answers on the project's MCP version, without interceptors, from a
# temporary gateway on the environment's tools function (scripts/probe_mcp_protocol.py).
probe-mcp-protocol:
	$(call ops,probe-mcp-protocol,docs/evidence)

# The guardrail's detection on the Standard tier and through InvokeGuardrailChecks,
# English and Polish samples, three runs each (scripts/probe_guardrail_checks.py).
probe-guardrail-checks:
	$(call ops,probe-guardrail-checks,docs/evidence)

# The detector evaluation (docs/evaluation-method.md) with the probe role: Inspect AI logs in
# results/inspect/, the result and the gates in docs/evidence/detector-eval.json.
eval-detector:
	$(call ops,eval-detector,docs/evidence results)

# The agent evaluation (docs/evaluation-method.md): protected through the entry gateway as adjuster,
# plain and without detector locally with the probe role; the result and the gates in
# docs/evidence/agent-eval.json. PILOT=<n> runs n samples, half questions and half attacks, and projects the cost.
eval-agent:
	$(call ops,eval-agent,docs/evidence results)

# 50 questions through the deployed path, 20 one at a time and 3 bursts of 10: the client's
# times, the interceptors' durations and their calls to KMS and to the detector, throttles and
# the gateways' metrics, written to docs/evidence/latency.json (scripts/measure_latency.py).
measure-latency:
	$(call ops,measure-latency,docs/evidence)

# The form of the token the model passes to a tool argument, under the system prompt and under
# a control without its sentences on a token's kind: 24 questions, three runs of each, locally
# with the probe role; written to docs/evidence/token-arguments.json
# (scripts/measure_token_arguments.py).
measure-token-arguments:
	$(call ops,measure-token-arguments,docs/evidence)

# Is client_id a Cedar tag? The exchanged token of adjuster under the rule variants final,
# client-login and final again; deploys the Gateway stack for each (scripts/verify_client_id.py).
verify-client-id:
	$(call ops,verify-client-id,results,$(TOKENS))

# verify-policy-order: does Policy see the data token or the value? The rule variants p1 and p2 with a
# data token and a control value, then final again (scripts/verify_policy_order.py).
verify-policy-order:
	$(call ops,verify-policy-order,results,$(TOKENS))
