# pii-tokenization. Local targets need nothing but Docker. Targets that touch AWS
# need an account block and an environment block in local.mk (gitignored; copy
# local.mk.example); account targets take ACCOUNT=<name>, the others ENV=<env>:
# make bootstrap ACCOUNT=sandbox, make whoami ENV=dev

IMAGE := pii-tokenization-tools

# ---- Operator settings ----------------------------------------------------------------------
# Settings come from the make command line or from local.mk, never from the shell environment:
# a shell variable named ENV, PROFILE, REGION or ACCOUNT, common in other tooling, must never
# pick the target account.
-include local.mk

ENV_ORIGIN := $(origin ENV)
ifneq ($(ENV_ORIGIN),command line)
ENV :=
endif
# local.mk has account blocks and environment blocks (local.mk.example):
# - account <name>: ACCOUNT_ID_<name>, REGION_<name>, ADMIN_PROFILE_<name> (account targets),
#   PIPELINE_PROFILE_<name> (environment targets), KEY_ADMIN_PROFILE_<name> (make keys),
#   BACKUP_ADMIN_PROFILE_<name> (make backup, prod release stage), RESTORE_PROFILE_<name>
#   (make restore, prod release stage),
#   BOOTSTRAP_RELEASE_STAGE_<name>, and the principals each account role trusts,
#   KEY_ADMIN_PRINCIPALS_<name> and PIPELINE_PRINCIPALS_<name>, in the prod release stage also
#   BACKUP_ADMIN_PRINCIPALS_<name> and RESTORE_PRINCIPALS_<name> (make bootstrap), and the
#   principals each reader role of an environment trusts, DEVELOPER_PRINCIPALS_<name>,
#   GW_OPERATOR_PRINCIPALS_<name> and AUDITOR_PRINCIPALS_<name> (make deploy), and those the
#   eraser role trusts, ERASER_PRINCIPALS_<name> (make deploy; make keys in the prod stage);
#   optional INVOCATION_LOG_RETENTION_DAYS_<name> (make account-observability; default 1);
# - environment <env>: ACCOUNT_<env> (an account name), LOGIN_SUFFIX_<env>, optional
#   retention periods MEMORY_EXPIRY_DAYS_<env>, LOG_RETENTION_DAYS_<env>,
#   VAULT_RETENTION_DAYS_<env>, RUNTIME_IDLE_SECONDS_<env>, RUNTIME_MAX_LIFETIME_SECONDS_<env>
#   (limits and defaults in infra/retention.py).
# Account targets take ACCOUNT=<name> on the command line; environment targets take ENV and
# find the account through ACCOUNT_<env>. PROFILE on the command line overrides the profile
# (targets a person runs, e.g. make users); nothing is shared between accounts or environments.
ACCOUNT_VARS := ACCOUNT_ID REGION ADMIN_PROFILE PIPELINE_PROFILE KEY_ADMIN_PROFILE \
	BACKUP_ADMIN_PROFILE RESTORE_PROFILE \
	BOOTSTRAP_RELEASE_STAGE KEY_ADMIN_PRINCIPALS PIPELINE_PRINCIPALS BACKUP_ADMIN_PRINCIPALS \
	RESTORE_PRINCIPALS SEPARATION_PROFILES DEVELOPER_PRINCIPALS GW_OPERATOR_PRINCIPALS \
	AUDITOR_PRINCIPALS ERASER_PRINCIPALS INVOCATION_LOG_RETENTION_DAYS
RETENTION_VARS := MEMORY_EXPIRY_DAYS LOG_RETENTION_DAYS VAULT_RETENTION_DAYS RUNTIME_IDLE_SECONDS \
	RUNTIME_MAX_LIFETIME_SECONDS
ENV_VARS := ACCOUNT LOGIN_SUFFIX $(RETENTION_VARS)
SHELL_CONFIG := $(strip $(foreach v,ACCOUNT PROFILE,$(if $(filter environment%,$(origin $(v))),$(v))))
$(foreach v,$(SHELL_CONFIG),$(eval $(v) :=))
# A setting without its _<account> or _<env> in local.mk would apply everywhere: refused.
SHARED_CONFIG := $(strip $(foreach v,$(ACCOUNT_VARS) $(ENV_VARS) PROFILE,\
	$(if $(filter file,$(origin $(v))),$(v))))
ACCOUNT_ORIGIN := $(origin ACCOUNT)
$(foreach v,$(ENV_VARS),$(if $(filter command line,$(origin $(v))),,\
	$(if $(and $(ENV),$(filter file,$(origin $(v)_$(ENV)))),$(eval $(v) := $$($(v)_$(ENV))))))
$(foreach v,$(ACCOUNT_VARS),$(if $(and $(ACCOUNT),$(filter file,$(origin $(v)_$(ACCOUNT)))),\
	$(eval $(v) := $$($(v)_$(ACCOUNT)))))
ACCOUNT_TARGETS := preflight bootstrap account-observability unbootstrap verify-unbootstrapped \
	verify-role-separation
# Environment targets a person runs, with the admin profile: they create users, read Memory,
# logs, keys and roles, or search the whole account, none of which the pipeline may do. The
# pipeline profile is the default only for deploy, destroy, import and smoke-interceptor.
ADMIN_TARGETS := $(ACCOUNT_TARGETS) verify-destroyed import-plan users erase login refresh-login \
	run run-direct mcp verify-free-text verify-regex-engines verify-gateway-logs verify-client-id \
	verify-policy-order verify-read-access verify-model-log verify-key verify-kms-deny \
	verify-span-values probe-patterns observability whoami model-route
ifeq ($(filter command line,$(origin PROFILE)),)
PROFILE := $(strip $(if $(filter $(ADMIN_TARGETS),$(MAKECMDGOALS)),$(ADMIN_PROFILE),\
	$(if $(filter keys keys-destroy,$(MAKECMDGOALS)),$(KEY_ADMIN_PROFILE),\
	$(if $(filter backup backup-now backup-destroy,$(MAKECMDGOALS)),$(BACKUP_ADMIN_PROFILE),\
	$(if $(filter restore,$(MAKECMDGOALS)),$(RESTORE_PROFILE),$(PIPELINE_PROFILE))))))
endif
USER_NAME := $(if $(filter command line,$(origin USER)),$(USER))
unexport AWS_PROFILE AWS_DEFAULT_PROFILE AWS_REGION AWS_DEFAULT_REGION

# Guards, at the start of every recipe that touches AWS; $(error ...) stops make before any command runs.
require_config = $(if $(SHELL_CONFIG),$(error $(SHELL_CONFIG) set only in your shell \
	environment; '$@' takes them only from the make command line or local.mk))\
	$(if $(SHARED_CONFIG),$(error $(SHARED_CONFIG) in local.mk without an account or \
	environment: write them per account or environment (local.mk.example)))\
	$(foreach v,ACCOUNT_ID REGION PROFILE BOOTSTRAP_RELEASE_STAGE,$(if $($(v)),,$(error $(v) for \
	account '$(ACCOUNT)' is missing for '$@': see local.mk.example)))
require_env = $(if $(filter environment%,$(ENV_ORIGIN)),$(error ENV comes from your shell \
	environment; '$@' accepts ENV only on the make command line, e.g. make $@ ENV=dev))\
	$(if $(ENV),,$(error ENV is required for '$@', e.g. make $@ ENV=dev))\
	$(if $(shell printf '%s' '$(ENV)' | grep -Ex '[a-z][a-z0-9]*(-[a-z0-9]+)*' | grep -Ex '.{1,15}'),,\
	$(error invalid ENV '$(ENV)': lowercase letters and digits with single inner hyphens, \
	starting with a letter, at most 15 characters (infra/naming.py)))\
	$(if $(filter command line,$(ACCOUNT_ORIGIN)),$(error '$@' takes the account from \
	ACCOUNT_$(ENV) in local.mk, not from the command line))\
	$(if $(ACCOUNT),,$(error ACCOUNT_$(ENV) (an account name) is missing in local.mk))\
	$(if $(LOGIN_SUFFIX),,$(error LOGIN_SUFFIX_$(ENV) is missing in local.mk))\
	$(require_config)
require_account = $(if $(ENV),$(error '$@' is an account target: ACCOUNT=<name>, not ENV))\
	$(if $(filter command line,$(ACCOUNT_ORIGIN)),,$(error '$@' needs ACCOUNT=<name> on the \
	command line (an account block in local.mk), e.g. make $@ ACCOUNT=sandbox))\
	$(require_config)

# ---- Containers ----------------------------------------------------------------------------
# A terminal only when there is one: CI runs without, and docker -t fails there.
TTY := $(shell [ -t 0 ] && echo -it || echo -i)
# A memory limit without swap: a check that runs away is stopped, not the workstation.
DOCKER := docker run --rm --memory 4g --memory-swap 4g \
	--user $(shell id -u):$(shell id -g) --cap-drop ALL --security-opt no-new-privileges \
	-e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 -e RUFF_CACHE_DIR=/tmp/ruff \
	-e CDK_DISABLE_CLI_TELEMETRY=true
RUN := $(DOCKER) -v $(CURDIR):/work:ro $(IMAGE)
# The checks: no network, no AWS credentials, the repository read-only.
CHECK := $(DOCKER) --network none -v $(CURDIR):/work:ro $(IMAGE)
# AWS targets: the profile and region by name, ~/.aws read-only except the SSO token cache:
# botocore refreshes the token within 15 minutes of expiry and writes ~/.aws/sso/cache, while
# the host CLI refreshes it later, so the host check alone does not keep the container's
# token fresh.
AWS_DOCKER = aws sts get-caller-identity --profile $(PROFILE) >/dev/null && $(DOCKER) -e AWS_PROFILE=$(PROFILE) -e AWS_REGION=$(REGION) \
	-e ENV=$(ENV) -e ACCOUNT=$(ACCOUNT_ID) -e ACCOUNT_NAME=$(ACCOUNT) -e LOGIN_SUFFIX=$(LOGIN_SUFFIX) \
	-e STACK=$(STACK) -e VARIANT=$(VARIANT) -e APPROVE=$(APPROVE) -e PURGE=$(PURGE) \
	$(foreach v,$(RETENTION_VARS),-e $(v)=$($(v))) \
	-e CONFIRM=$(CONFIRM) -e BOOTSTRAP_RELEASE_STAGE=$(BOOTSTRAP_RELEASE_STAGE) -e DAYS=$(DAYS) \
	-e RECOVERY_POINT=$(RECOVERY_POINT) -e INVOCATION_LOG_RETENTION_DAYS=$(INVOCATION_LOG_RETENTION_DAYS) \
	-e 'KEY_ADMIN_PRINCIPALS=$(KEY_ADMIN_PRINCIPALS)' -e 'PIPELINE_PRINCIPALS=$(PIPELINE_PRINCIPALS)' \
	-e 'BACKUP_ADMIN_PRINCIPALS=$(BACKUP_ADMIN_PRINCIPALS)' -e 'RESTORE_PRINCIPALS=$(RESTORE_PRINCIPALS)' \
	-e 'SEPARATION_PROFILES=$(SEPARATION_PROFILES)' \
	-e 'DEVELOPER_PRINCIPALS=$(DEVELOPER_PRINCIPALS)' \
	-e 'GW_OPERATOR_PRINCIPALS=$(GW_OPERATOR_PRINCIPALS)' \
	-e 'AUDITOR_PRINCIPALS=$(AUDITOR_PRINCIPALS)' \
	-e 'ERASER_PRINCIPALS=$(ERASER_PRINCIPALS)' -e KIND=$(KIND) \
	-v $(HOME)/.aws:/tmp/.aws:ro \
	-v $(HOME)/.aws/sso/cache:/tmp/.aws/sso/cache
AWS_RUN = $(AWS_DOCKER) -v $(CURDIR):/work:ro $(IMAGE)

# Context of the CDK app (infra/app.py).
cdk_context = -c env=$(1) -c account=$(2) -c region=$(3) -c loginSuffix=$(4) -c 'modelRoute=$(5)' \
	-c releaseStage=$(6)
# `make synth` checks the templates without an account or a Region: placeholder values that
# only pass the naming rules; a deploy passes REGION and the route found there.
CHECK_ROUTE := {"modelId":"check-model","profileArn":null,"modelArns":["arn:aws:bedrock:check-region::foundation-model/check-model"]}
CHECK_READER := ["arn:aws:iam::000000000000:role/check"]
CHECK_READERS := {"developer":$(CHECK_READER),"gw-operator":$(CHECK_READER),"auditor":$(CHECK_READER),"eraser":$(CHECK_READER)}
CHECK_CONTEXT := $(call cdk_context,check,000000000000,check-region,00000000,$(CHECK_ROUTE),test) \
	-c guardrailVersion=1 -c 'readerPrincipals=$(CHECK_READERS)'
# The prod release stage has its own key policies and the Backup stack: checked as well.
CHECK_CONTEXT_PROD := $(call cdk_context,check,000000000000,check-region,00000000,$(CHECK_ROUTE),prod) \
	-c guardrailVersion=1 -c 'readerPrincipals=$(CHECK_READERS)'

.PHONY: image lock check secrets lint test flow injection synth checkov package regex-ref whoami model-route verify-role-separation \
	preflight bootstrap unbootstrap deploy keys keys-destroy backup backup-now backup-destroy restore users erase login smoke-interceptor verify-free-text destroy mcp verify-read-access verify-model-log verify-key verify-kms-deny verify-span-values verify-destroyed verify-unbootstrapped refresh-login verify-client-id verify-policy-order verify-regex-engines account-observability observability run run-direct verify-gateway-logs probe-patterns import import-plan

image:
	docker build -t $(IMAGE) .

# Every dependency is pinned by version and by the hash of each of its files: the *.in files
# name the direct dependencies, make lock resolves them into the *.txt files (pip-compile) and
# cdk-cli/package-lock.json (npm), and the image and the agent package install only those
# files. Run after changing a *.in file or cdk-cli/package.json, with network.
PYTHON_IMAGE := python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
NODE_IMAGE := node:24.22.2-trixie-slim@sha256:0820eaa85e07d0490446dd01d14707e17e6108a36988cf374899cd057eb3812d
PIP_TOOLS := pip-tools==7.7.0
COMPILE := /tmp/.local/bin/pip-compile --quiet --generate-hashes --allow-unsafe --strip-extras \
	--no-emit-index-url
lock:
	docker run --rm --user $(shell id -u):$(shell id -g) -e HOME=/tmp -v $(CURDIR):/work -w /work \
		$(PYTHON_IMAGE) sh -c 'rm -f requirements-dev.txt agent/requirements.txt checkov.txt && \
		pip install --quiet --user $(PIP_TOOLS) && \
		$(COMPILE) --output-file requirements-dev.txt requirements-dev.in && \
		$(COMPILE) --output-file agent/requirements.txt agent/requirements.in && \
		$(COMPILE) --output-file checkov.txt checkov.in'
	docker run --rm --user $(shell id -u):$(shell id -g) -e HOME=/tmp -v $(CURDIR)/cdk-cli:/work \
		-w /work $(NODE_IMAGE) npm install --package-lock-only --ignore-scripts --no-audit --no-fund

# Every check CI runs, in this order; each also runs alone.
check: secrets lint test synth checkov

# Keys and secrets in the history and in the working tree, files not committed yet included.
secrets:
	$(CHECK) sh -c 'gitleaks git --no-banner --redact --config .gitleaks.toml . && \
		gitleaks dir --no-banner --redact --config .gitleaks.toml .'

# ruff with the bandit rules (S) of pyproject.toml.
lint:
	$(CHECK) sh -c 'ruff check . && ruff format --check .'

# The infrastructure tests synthesize the agent stack, which needs the agent package.
test: build/agent/main.py
	$(CHECK) pytest -p no:cacheprovider -q

flow:
	$(RUN) python -m scripts.flow

# Prompt injection scenarios with a model that obeys the instruction in the data, and the
# barrier that stops each (scripts/injection.py, docs/threat-model.md). No AWS.
injection:
	$(CHECK) python -m scripts.injection

# cdk.out is the only writable mount; no AWS credentials are passed, synth needs none. cdk-nag
# (AwsSolutions, infra/app.py) fails the synth on a finding not acknowledged on its resource.
synth: build/agent/main.py
	mkdir -p cdk.out
	$(DOCKER) --network none -v $(CURDIR):/work:ro -v $(CURDIR)/cdk.out:/work/cdk.out $(IMAGE) \
		cdk synth --quiet --no-notices $(CHECK_CONTEXT)
	$(DOCKER) --network none -v $(CURDIR):/work:ro -v $(CURDIR)/cdk.out:/work/cdk.out $(IMAGE) \
		cdk synth --quiet --no-notices --output cdk.out/prod $(CHECK_CONTEXT_PROD)
	$(CHECK) sh -c 'cfn-lint cdk.out/*.template.json cdk.out/prod/*.template.json infra/bootstrap/*.yaml'

# checkov on the templates of both release stages and on the bootstrap templates; a finding is
# skipped only on its resource, with a reason (checkov metadata), never in a config file.
checkov: synth
	$(CHECK) sh -c 'test ! -e .checkov.yaml && test ! -e .checkov.yml && \
		checkov --quiet --compact --skip-download --framework cloudformation \
			-d cdk.out -d infra/bootstrap'

# The Runtime package: dependencies for arm64 Linux, the agent package and main.py
# at the root. build/ is the only writable mount. Runtime refuses Python cache files, and a
# direct code deployment may not exceed 250 MB.
package: build/agent/main.py

# Rebuilt only when the agent code or its pinned dependencies change.
build/agent/main.py: agent/requirements.txt agent/__init__.py agent/app.py agent/scripted_model.py agent/entry.py
	mkdir -p build
	$(DOCKER) -v $(CURDIR):/work:ro -v $(CURDIR)/build:/work/build $(IMAGE) \
		sh -c 'set -e; rm -rf build/agent; \
			pip install --quiet --no-cache-dir --no-compile --target build/agent \
				--platform manylinux2014_aarch64 --implementation cp --python-version 3.13 \
				--only-binary=:all: --require-hashes -r agent/requirements.txt; \
			mkdir build/agent/agent; \
			cp agent/__init__.py agent/app.py agent/scripted_model.py build/agent/agent/; \
			cp agent/entry.py build/agent/main.py; \
			find build/agent \( -name __pycache__ -o -name "*.pyc" \) -prune -exec rm -rf {} +; \
			size=$$(du -sm build/agent | cut -f1); echo "agent package: $${size} MB"; \
			test $$size -lt 250'

# tests/data is mounted read-write for this target only.
regex-ref:
	$(DOCKER) -v $(CURDIR):/work:ro -v $(CURDIR)/tests/data:/work/tests/data $(IMAGE) \
		python -m scripts.regex_ref

# ---- AWS -----------------------------------------------------------------------------------
# Who and where: the settings in effect and a check that the profile is in the account of the
# environment (ACCOUNT_<env>, its ACCOUNT_ID_<name>).
# Every other target that touches AWS starts with the same check, except login and
# refresh-login, which read one stack's outputs.
whoami:
	$(require_env)
	@echo "ENV=$(ENV) ACCOUNT=$(ACCOUNT) PROFILE=$(PROFILE) REGION=$(REGION) LOGIN_SUFFIX=<set>"
	@$(AWS_RUN) sh -c 'actual=$$(aws sts get-caller-identity --query Account --output text) && \
		if [ "$$actual" = "$(ACCOUNT_ID)" ]; then echo "account check: the profile is in $(ACCOUNT)"; \
		else echo "error: profile $(PROFILE) is not in $(ACCOUNT); nothing done" >&2; exit 1; fi'

# How the agent reaches the model in REGION (read-only): in-Region or a geographic profile,
# with the destination Regions the account reports. A deploy passes this as modelRoute.
model-route:
	$(require_env)
	@$(AWS_RUN) python -m scripts.model_route

# Read-only: the account settings the deploy changes and the teardown restores
# (scripts/bootstrap.py). state/ is the only writable mount.
preflight:
	$(require_account)
	@mkdir -p state
	@$(AWS_DOCKER) -v $(CURDIR):/work:ro \
		-v $(CURDIR)/state:/work/state $(IMAGE) python -m scripts.bootstrap preflight

# This project's CDK bootstrap in REGION: pii-token-cdk-policies, pii-token-account (boundary,
# key administrator and pipeline role pii-token-pipeline-sso, each trusting only the principals
# of its own setting, KEY_ADMIN_PRINCIPALS_<account> and PIPELINE_PRINCIPALS_<account>) and
# PiiTokenToolkit, without AdministratorAccess. Once per account and Region; shared by every
# environment. BOOTSTRAP_RELEASE_STAGE_<account> is the release stage the account serves: prod
# keeps the pipeline off the key stacks (make keys deploys them) and adds the backup roles
# (BACKUP_ADMIN_PRINCIPALS_<account>, RESTORE_PRINCIPALS_<account>) and, when make preflight
# recorded none, AWS Backup's service-linked role.
bootstrap:
	$(require_account)
	$(foreach v,KEY_ADMIN_PRINCIPALS PIPELINE_PRINCIPALS $(if $(filter prod,$(BOOTSTRAP_RELEASE_STAGE)),\
	BACKUP_ADMIN_PRINCIPALS RESTORE_PRINCIPALS),$(if $($(v)),,$(error $(v)_$(ACCOUNT) is \
	missing in local.mk: the principals the role trusts (local.mk.example))))
	$(if $(filter test prod,$(BOOTSTRAP_RELEASE_STAGE)),,$(error BOOTSTRAP_RELEASE_STAGE_$(ACCOUNT) \
	must be test or prod in local.mk))
	@$(AWS_RUN) python -m scripts.bootstrap bootstrap

# Account settings shared by every environment: the model invocation log and Transaction Search
# (scripts/account_observability.py). Once per account and Region, after make preflight;
# restored only by make unbootstrap.
account-observability:
	$(require_account)
	@$(AWS_RUN) python -m scripts.account_observability apply

# The environment's agent log group with retention and data protection
# (scripts/observability.py); make deploy runs it after the Agent stack.
observability:
	$(require_env)
	@$(AWS_RUN) python -m scripts.observability

# Deletes the bootstrap after you type its stack name, once no environment is left.
unbootstrap:
	$(require_account)
	@$(AWS_DOCKER) $(TTY) -v $(CURDIR):/work:ro $(IMAGE) python -m scripts.bootstrap unbootstrap

# The environment (scripts/deploy.py): Keys, Masking, Users, Vault, Gateway and Agent, then the
# agent log group; on a prod account without Keys, which make keys deploys.
# STACK=<Keys|Masking|Users|Vault|Gateway|Agent> deploys that stack alone. Interactive: cdk
# asks before IAM changes; APPROVE=never deploys without asking. Builds the Runtime package
# first when the agent code changed.
deploy: build/agent/main.py
	$(require_env)
	@$(AWS_DOCKER) $(TTY) -v $(CURDIR):/work:ro $(IMAGE) python -m scripts.deploy

# The Keys stack of a prod release stage environment, as the key administrator
# (KEY_ADMIN_PROFILE_<account>, scripts/keys.py): changes shown, a key replacement refused,
# applied after "yes" (APPROVE=never without asking), the keys checked. Before make deploy.
keys: build/agent/main.py
	$(require_env)
	@$(AWS_DOCKER) $(TTY) -v $(CURDIR):/work:ro $(IMAGE) python -m scripts.keys deploy

# Schedules the deletion (7 days) of an environment's retained keys, and deletes its Keys stack
# if it still exists, as the key administrator, on every account; after make destroy and the
# typed stack name (CONFIRM without a terminal). make destroy PURGE=1 never deletes keys.
keys-destroy:
	$(require_env)
	@$(AWS_DOCKER) $(TTY) -v $(CURDIR):/work:ro $(IMAGE) python -m scripts.keys destroy

# The Backup stack of a prod release stage environment, as the backup administrator
# (BACKUP_ADMIN_PROFILE_<account>, scripts/backup.py): backup key, backup vault with its access
# policy, daily plan for the vault table. Changes shown, a replacement of the key or the vault
# refused, applied after "yes" (APPROVE=never without asking), the result checked.
backup: build/agent/main.py
	$(require_env)
	@$(AWS_DOCKER) $(TTY) -v $(CURDIR):/work:ro $(IMAGE) python -m scripts.backup deploy

# One backup of the vault table on demand, kept DAYS days (the plan's retention by default);
# waits for the job and prints the recovery point.
backup-now:
	$(require_env)
	@$(AWS_RUN) python -m scripts.backup now

# Deletes the environment's backups for good, after the typed stack name (CONFIRM without a
# terminal): the Backup stack, the vault's access policy, every recovery point, the vault, and
# the backup key scheduled for deletion (7 days).
backup-destroy:
	$(require_env)
	@$(AWS_DOCKER) $(TTY) -v $(CURDIR):/work:ro $(IMAGE) python -m scripts.backup destroy

# The vault table restored from a backup, as the restore operator (RESTORE_PROFILE_<account>,
# scripts/restore.py): RECOVERY_POINT=<arn>, or the latest completed one of the vault. The table
# must not exist; it is restored under its fixed name with the vault key, then checked and
# tagged. make import-plan, make import and make deploy adopt it.
restore:
	$(require_env)
	@$(AWS_RUN) python -m scripts.restore

# adjuster (in the group) and intern with permanent passwords shown once (scripts/users.py);
# an existing user gets a new password.
users:
	$(require_env)
	@$(AWS_RUN) python -m scripts.users

# Deletes every vault entry of one value of KIND, as pii-token-<env>-eraser (scripts/erase.py):
# the value is typed without echo, or piped on standard input; never on the command line.
erase:
	$(require_env)
	@$(AWS_DOCKER) $(TTY) -v $(CURDIR):/work:ro $(IMAGE) python -m scripts.erase

# Browser login of USER with PKCE (scripts/auth.py). Runs on the host, not in Docker: the
# browser and the listener on localhost:8976 must be on the same machine; standard library
# only. PRINT=1 prints the address instead of opening the browser (for a private window).
login:
	$(require_env)
	$(if $(USER_NAME),,$(error USER is required for 'login', e.g. make login ENV=$(ENV) USER=adjuster))
	@out() { aws cloudformation describe-stacks --profile $(PROFILE) --region $(REGION) \
		--stack-name PiiToken-$(ENV)-Users --output text \
		--query "Stacks[0].Outputs[?OutputKey=='$$1'].OutputValue"; } && \
	PYTHONDONTWRITEBYTECODE=1 python3 scripts/auth.py --login-domain "$$(out LoginDomain)" \
		--client-id "$$(out LoginClientId)" --audience https://pii-token-$(ENV).invalid/agent \
		--env $(ENV) --user $(USER_NAME) $(if $(PRINT),--print-url)

# The deployed interceptor functions called directly, a tool response to the tokenizer and a
# tool request to the restorer (scripts/smoke_interceptor.py): key, vault and guardrail before
# the gateways exist.
smoke-interceptor:
	$(require_env)
	@$(AWS_RUN) python -m scripts.smoke_interceptor

# verify-free-text: every free-text sample three times through the guardrail with the probe role
# (scripts/verify_free_text.py). results/ is the only writable mount.
verify-free-text:
	$(require_env)
	@mkdir -p results
	@$(AWS_DOCKER) -v $(CURDIR):/work:ro -v $(CURDIR)/results:/work/results $(IMAGE) \
		python -m scripts.verify_free_text

# Whether CloudWatch Logs masks what the tokenizer replaces (scripts/verify_regex_engines.py).
verify-regex-engines:
	$(require_env)
	@mkdir -p results
	@$(AWS_DOCKER) -v $(CURDIR):/work:ro -v $(CURDIR)/results:/work/results $(IMAGE) \
		python -m scripts.verify_regex_engines

# Deletes STACK=<part>, or every stack of the environment, after you type the name
# (scripts/destroy.py). The data (keys, vault table, user pool, Memory) is retained, except in a
# pull request's environment; PURGE=1 deletes it too, except the keys, which make keys-destroy
# deletes. The bootstrap stays. A prod account denies the pipeline any
# stack deletion: a person runs it there with PROFILE=<admin profile>.
destroy:
	$(require_env)
	@$(AWS_DOCKER) $(TTY) -v $(CURDIR):/work:ro $(IMAGE) python -m scripts.destroy

# Rebuilding an environment whose data an earlier destroy retained (scripts/adopt.py):
# make import-plan (admin profile: finds the data by tag, writes state/import/<env>.json),
# make keys in the prod release stage (imports the keys), make import (the pipeline: imports by
# the plan), then make deploy adds the rest.
import-plan: build/agent/main.py
	$(require_env)
	@mkdir -p state
	@$(AWS_DOCKER) -v $(CURDIR):/work:ro -v $(CURDIR)/state:/work/state $(IMAGE) \
		python -m scripts.adopt plan

import: build/agent/main.py
	$(require_env)
	@$(AWS_DOCKER) $(TTY) -v $(CURDIR):/work:ro $(IMAGE) python -m scripts.adopt apply

# One tool call through the tools gateway as USER with TOKEN=<exchanged|login|none> and TOOL
# (scripts/mcp_call.py); ARGS='<json>' overrides the arguments. The saved login is refreshed on
# the host first (the containers see ~/.config/pii-tokenization read-only).
mcp:
	$(require_env)
	$(if $(USER_NAME),,$(error USER is required for 'mcp', e.g. make mcp ENV=$(ENV) USER=adjuster TOKEN=exchanged TOOL=Claims___get_claim))
	$(if $(filter exchanged login none,$(TOKEN)),,$(error TOKEN must be exchanged, login or none))
	$(if $(TOOL),,$(error TOOL is required for 'mcp', e.g. TOOL=Claims___get_claim))
	@$(if $(filter none,$(TOKEN)),,out() { aws cloudformation describe-stacks --profile $(PROFILE) \
		--region $(REGION) --stack-name PiiToken-$(ENV)-Users --output text \
		--query "Stacks[0].Outputs[?OutputKey=='$$1'].OutputValue"; } && \
	PYTHONDONTWRITEBYTECODE=1 python3 scripts/auth.py --refresh --login-domain "$$(out LoginDomain)" \
		--client-id "$$(out LoginClientId)" --audience https://pii-token-$(ENV).invalid/agent \
		--env $(ENV) --user $(USER_NAME) && )\
	$(AWS_DOCKER) -e MCP_USER=$(USER_NAME) -e TOKEN=$(TOKEN) -e TOOL=$(TOOL) -e ARGS='$(ARGS)' \
		-v $(HOME)/.config/pii-tokenization:/tokens:ro -v $(CURDIR):/work:ro $(IMAGE) \
		python -m scripts.mcp_call

# One question to the agent through the entry gateway's Agent target as USER, MODE=scripted|model
# (scripts/run.py); run-direct sends the same request straight to the Runtime. The saved login
# is refreshed on the host first. PROMPT='<question>' asks a question of your own and prints it
# as the agent received it.
refresh_login = out() { aws cloudformation describe-stacks --profile $(PROFILE) \
		--region $(REGION) --stack-name PiiToken-$(ENV)-Users --output text \
		--query "Stacks[0].Outputs[?OutputKey=='$$1'].OutputValue"; } && \
	PYTHONDONTWRITEBYTECODE=1 python3 scripts/auth.py --refresh --login-domain "$$(out LoginDomain)" \
		--client-id "$$(out LoginClientId)" --audience https://pii-token-$(ENV).invalid/agent \
		--env $(ENV) --user $(USER_NAME)
RUN_AGENT = $(AWS_DOCKER) -e RUN_USER=$(USER_NAME) -e MODE=$(1) -e DIRECT=$(2) -e PROMPT \
	-v $(HOME)/.config/pii-tokenization:/tokens:ro -v $(CURDIR):/work:ro \
	-v $(CURDIR)/results:/work/results $(IMAGE) python -m scripts.run

run:
	$(require_env)
	$(if $(USER_NAME),,$(error USER is required for 'run', e.g. make run ENV=$(ENV) USER=adjuster MODE=scripted))
	$(if $(filter scripted model,$(MODE)),,$(error MODE must be scripted or model))
	@mkdir -p results
	@$(refresh_login) && $(call RUN_AGENT,$(MODE),0)

run-direct:
	$(require_env)
	$(if $(USER_NAME),,$(error USER is required for 'run-direct', e.g. make run-direct ENV=$(ENV) USER=adjuster))
	@mkdir -p results
	@$(refresh_login) && $(call RUN_AGENT,scripted,1)

# Plain values in the gateways' application logs? One scripted run as adjuster, then both logs
# read by the auditor with unmask (scripts/verify_gateway_logs.py).
verify-gateway-logs: USER_NAME := adjuster
verify-gateway-logs:
	$(require_env)
	@mkdir -p results
	@$(refresh_login) && $(AWS_DOCKER) -v $(HOME)/.config/pii-tokenization:/tokens:ro \
		-v $(CURDIR):/work:ro -v $(CURDIR)/results:/work/results $(IMAGE) \
		python -m scripts.verify_gateway_logs

# verify-read-access: who can do what; users through real requests, people's roles assumed, the
# agent's role simulated (scripts/verify_read_access.py). Both logins are refreshed first.
verify-read-access:
	$(require_env)
	@mkdir -p results
	@$(MAKE) --no-print-directory refresh-login USER=adjuster && \
		$(MAKE) --no-print-directory refresh-login USER=intern && \
		$(AWS_DOCKER) -v $(HOME)/.config/pii-tokenization:/tokens:ro -v $(CURDIR):/work:ro \
		-v $(CURDIR)/results:/work/results $(IMAGE) python -m scripts.verify_read_access

# The HMAC key in KMS and its callers in CloudTrail (scripts/verify_key.py), after make run.
verify-key:
	$(require_env)
	@mkdir -p results
	@$(AWS_DOCKER) -v $(CURDIR):/work:ro -v $(CURDIR)/results:/work/results $(IMAGE) \
		python -m scripts.verify_key

# The Runtime role on the project key and the Memory key outside its services, by the IAM
# policy simulator (scripts/verify_kms_deny.py); KMS is asked only for the keys' tags.
verify-kms-deny:
	$(require_env)
	@mkdir -p results
	@$(AWS_DOCKER) -v $(CURDIR):/work:ro -v $(CURDIR)/results:/work/results $(IMAGE) \
		python -m scripts.verify_kms_deny

# verify-model-log: plain values after make run USER=adjuster MODE=model, in the agent's log group,
# the invocation log and Memory (scripts/verify_model_log.py); no model call of its own.
verify-model-log:
	$(require_env)
	@mkdir -p results
	@$(AWS_DOCKER) -v $(CURDIR):/work:ro -v $(CURDIR)/results:/work/results $(IMAGE) \
		python -m scripts.verify_model_log

# verify-span-values: is a national ID the model writes masked in the Runtime's spans? Up to three paid
# model calls as adjuster (scripts/verify_span_values.py).
verify-span-values: USER_NAME := adjuster
verify-span-values:
	$(require_env)
	@mkdir -p results
	@$(refresh_login) && $(AWS_DOCKER) -v $(HOME)/.config/pii-tokenization:/tokens:ro \
		-v $(CURDIR):/work:ro -v $(CURDIR)/results:/work/results $(IMAGE) \
		python -m scripts.verify_span_values

# After make destroy: nothing of the environment remains (scripts/verify_clean.py). Lists the
# whole account, so it runs with the account's admin profile, not the pipeline's.
verify-destroyed:
	$(require_env)
	@$(AWS_RUN) python -m scripts.verify_clean destroyed

# After make unbootstrap: nothing of the project, of any environment, and the account settings
# as before it (state/account/preflight.json).
verify-unbootstrapped:
	$(require_account)
	@$(AWS_DOCKER) -v $(CURDIR):/work:ro $(IMAGE) python -m scripts.verify_clean unbootstrapped

# After make bootstrap: every profile of SEPARATION_PROFILES_<account> tries to assume every
# account role; each must be let in exactly where the role's principals setting names it, and
# into one role at most (scripts/verify_role_separation.py). The sessions obtained are not used.
verify-role-separation:
	$(require_account)
	@mkdir -p results
	@$(AWS_DOCKER) -v $(CURDIR):/work:ro -v $(CURDIR)/results:/work/results $(IMAGE) \
		python -m scripts.verify_role_separation

refresh-login:
	$(require_env)
	@$(refresh_login)

# Candidate identifier patterns measured on a temporary guardrail and log group, both deleted
# at the end (scripts/probe_patterns.py).
probe-patterns:
	$(require_env)
	@mkdir -p results
	@$(AWS_DOCKER) -v $(CURDIR):/work:ro -v $(CURDIR)/results:/work/results $(IMAGE) \
		python -m scripts.probe_patterns

# Is client_id a Cedar tag? The exchanged token of adjuster under the rule variants final,
# client-login and final again; redeploys the Gateway stack twice (scripts/verify_client_id.py).
verify-client-id:
	$(require_env)
	@mkdir -p results
	@out() { aws cloudformation describe-stacks --profile $(PROFILE) --region $(REGION) \
		--stack-name PiiToken-$(ENV)-Users --output text \
		--query "Stacks[0].Outputs[?OutputKey=='$$1'].OutputValue"; } && \
	PYTHONDONTWRITEBYTECODE=1 python3 scripts/auth.py --refresh --login-domain "$$(out LoginDomain)" \
		--client-id "$$(out LoginClientId)" --audience https://pii-token-$(ENV).invalid/agent \
		--env $(ENV) --user adjuster && \
	$(AWS_DOCKER) $(TTY) -v $(HOME)/.config/pii-tokenization:/tokens:ro -v $(CURDIR):/work:ro \
		-v $(CURDIR)/results:/work/results $(IMAGE) python -m scripts.verify_client_id

# verify-policy-order: does Policy see the data token or the value? The rule variants p1 and p2 with a
# data token and a control value, then final again (scripts/verify_policy_order.py).
verify-policy-order:
	$(require_env)
	@mkdir -p results
	@out() { aws cloudformation describe-stacks --profile $(PROFILE) --region $(REGION) \
		--stack-name PiiToken-$(ENV)-Users --output text \
		--query "Stacks[0].Outputs[?OutputKey=='$$1'].OutputValue"; } && \
	PYTHONDONTWRITEBYTECODE=1 python3 scripts/auth.py --refresh --login-domain "$$(out LoginDomain)" \
		--client-id "$$(out LoginClientId)" --audience https://pii-token-$(ENV).invalid/agent \
		--env $(ENV) --user adjuster && \
	$(AWS_DOCKER) $(TTY) -v $(HOME)/.config/pii-tokenization:/tokens:ro -v $(CURDIR):/work:ro \
		-v $(CURDIR)/results:/work/results $(IMAGE) python -m scripts.verify_policy_order
