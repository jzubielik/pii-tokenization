# pii-tokenization. Local targets need nothing but Docker. Targets that touch AWS
# need ENV (an environment name, e.g. dev) on the command line, and PROFILE_<env>,
# REGION_<env>, ACCOUNT_<env> and LOGIN_SUFFIX_<env> in local.mk (gitignored; copy
# local.mk.example): make whoami ENV=dev

IMAGE := pii-tokenization-tools

# ---- Operator settings -----------------------------------------
# Settings come from the make command line or from local.mk, never from the shell environment:
# a shell variable named ENV, PROFILE, REGION or ACCOUNT, common in other tooling, must never
# pick the target account.
-include local.mk

ENV_ORIGIN := $(origin ENV)
ifneq ($(ENV_ORIGIN),command line)
ENV :=
endif
CONFIG_VARS := PROFILE REGION ACCOUNT LOGIN_SUFFIX
# Every setting is per environment (<var>_<env> in local.mk), none is shared: each environment
# names its own account, profile and Region. Optional: MEMORY_EXPIRY_DAYS (3-3650);
# BOOTSTRAP_RELEASE_STAGE (test or prod) is required by make bootstrap only.
PER_ENV_VARS := $(CONFIG_VARS) MEMORY_EXPIRY_DAYS BOOTSTRAP_RELEASE_STAGE
SHELL_CONFIG := $(strip $(foreach v,$(CONFIG_VARS),$(if $(filter environment%,$(origin $(v))),$(v))))
$(foreach v,$(SHELL_CONFIG),$(eval $(v) :=))
# A setting without _<env> in local.mk would apply to every environment: refused.
SHARED_CONFIG := $(strip $(foreach v,$(PER_ENV_VARS),$(if $(filter file,$(origin $(v))),$(v))))
# <var> := <var>_<env> from local.mk unless <var> is on the command line.
$(foreach v,$(PER_ENV_VARS),$(if $(filter command line,$(origin $(v))),,\
	$(if $(and $(ENV),$(filter file,$(origin $(v)_$(ENV)))),$(eval $(v) := $$($(v)_$(ENV))))))
USER_NAME := $(if $(filter command line,$(origin USER)),$(USER))
unexport AWS_PROFILE AWS_DEFAULT_PROFILE AWS_REGION AWS_DEFAULT_REGION

# Guards, at the start of every recipe that touches AWS; $(error ...) stops make before any command runs.
require_env = $(if $(filter environment%,$(ENV_ORIGIN)),$(error ENV comes from your shell \
	environment; '$@' accepts ENV only on the make command line, e.g. make $@ ENV=dev))\
	$(if $(ENV),,$(error ENV is required for '$@', e.g. make $@ ENV=dev))\
	$(if $(shell printf '%s' '$(ENV)' | grep -Ex '[a-z][a-z0-9]*(-[a-z0-9]+)*' | grep -Ex '.{1,15}'),,\
	$(error invalid ENV '$(ENV)': lowercase letters and digits with single inner hyphens, \
	starting with a letter, at most 15 characters (infra/naming.py)))\
	$(if $(SHELL_CONFIG),$(error $(SHELL_CONFIG) set only in your shell environment; '$@' takes \
	them only from the make command line or local.mk))\
	$(if $(SHARED_CONFIG),$(error $(SHARED_CONFIG) in local.mk without an environment: \
	write $(SHARED_CONFIG:%=%_<env>) for each environment))\
	$(foreach v,$(CONFIG_VARS),$(if $($(v)),,$(error $(v)_$(ENV) is required for '$@': \
	set it in local.mk (cp local.mk.example local.mk) or $(v) on the command line)))

# ---- Containers ----------------------------------------------------------------------------
# A terminal only when there is one: CI runs without, and docker -t fails there.
TTY := $(shell [ -t 0 ] && echo -it || echo -i)
DOCKER := docker run --rm \
	--user $(shell id -u):$(shell id -g) --cap-drop ALL --security-opt no-new-privileges \
	-e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 -e RUFF_CACHE_DIR=/tmp/ruff \
	-e CDK_DISABLE_CLI_TELEMETRY=true
RUN := $(DOCKER) -v $(CURDIR):/work:ro $(IMAGE)
# AWS targets: the profile and region by name, ~/.aws read-only except the SSO token cache:
# botocore refreshes the token within 15 minutes of expiry and writes ~/.aws/sso/cache, while
# the host CLI refreshes it later, so the host check alone does not keep the container's
# token fresh.
AWS_DOCKER = aws sts get-caller-identity --profile $(PROFILE) >/dev/null && $(DOCKER) -e AWS_PROFILE=$(PROFILE) -e AWS_REGION=$(REGION) \
	-e ENV=$(ENV) -e ACCOUNT=$(ACCOUNT) -e LOGIN_SUFFIX=$(LOGIN_SUFFIX) \
	-e STACK=$(STACK) -e VARIANT=$(VARIANT) -e APPROVE=$(APPROVE) -e PURGE=$(PURGE) -e MEMORY_EXPIRY_DAYS=$(MEMORY_EXPIRY_DAYS) \
	-e CONFIRM=$(CONFIRM) -e BOOTSTRAP_RELEASE_STAGE=$(BOOTSTRAP_RELEASE_STAGE) \
	-v $(HOME)/.aws:/tmp/.aws:ro \
	-v $(HOME)/.aws/sso/cache:/tmp/.aws/sso/cache
AWS_RUN = $(AWS_DOCKER) -v $(CURDIR):/work:ro $(IMAGE)

# Context of the CDK app (infra/app.py).
cdk_context = -c env=$(1) -c account=$(2) -c region=$(3) -c loginSuffix=$(4) -c 'modelRoute=$(5)'
# `make synth` checks the templates without an account or a Region: placeholder values that
# only pass the naming rules; a deploy passes REGION and the route found there.
CHECK_ROUTE := {"modelId":"check-model","profileArn":null,"modelArns":["arn:aws:bedrock:check-region::foundation-model/check-model"]}
CHECK_CONTEXT := $(call cdk_context,check,000000000000,check-region,00000000,$(CHECK_ROUTE)) \
	-c guardrailVersion=1

.PHONY: image lint test flow synth package regex-ref whoami model-route \
	preflight bootstrap unbootstrap deploy users login smoke-interceptor verify-free-text destroy mcp verify-read-access verify-model-log verify-key verify-kms-deny verify-span-values verify-clean refresh-login verify-client-id verify-policy-order verify-regex-engines account-observability observability run run-direct verify-gateway-logs probe-patterns import

image:
	docker build -t $(IMAGE) .

lint:
	$(RUN) sh -c 'ruff check . && ruff format --check .'

# The infrastructure tests synthesize the agent stack, which needs the agent package.
test: build/agent/main.py
	$(RUN) pytest -p no:cacheprovider -q

flow:
	$(RUN) python -m scripts.flow

# cdk.out is the only writable mount; no AWS credentials are passed, synth needs none.
synth: build/agent/main.py
	mkdir -p cdk.out
	$(DOCKER) -v $(CURDIR):/work:ro -v $(CURDIR)/cdk.out:/work/cdk.out $(IMAGE) \
		cdk synth --quiet --no-notices $(CHECK_CONTEXT)
	$(RUN) sh -c 'cfn-lint cdk.out/*.template.json infra/bootstrap/*.yaml'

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
				--only-binary=:all: -r agent/requirements.txt; \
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
# Who and where: the settings in effect and a check that the profile's account is ACCOUNT_<env>.
# Every other target that touches AWS starts with the same check.
whoami:
	$(require_env)
	@echo "ENV=$(ENV) PROFILE=$(PROFILE) REGION=$(REGION) ACCOUNT=<set> LOGIN_SUFFIX=<set>"
	@$(AWS_RUN) sh -c 'actual=$$(aws sts get-caller-identity --query Account --output text) && \
		if [ "$$actual" = "$(ACCOUNT)" ]; then echo "account check: the profile is ACCOUNT_$(ENV)"; \
		else echo "error: profile $(PROFILE) is not ACCOUNT_$(ENV); nothing done" >&2; exit 1; fi'

# How the agent reaches the model in REGION (read-only): in-Region or a geographic profile,
# with the destination Regions the account reports. A deploy passes this as modelRoute.
model-route:
	$(require_env)
	@$(AWS_RUN) python -m scripts.model_route

# Read-only: the account settings the deploy changes and the teardown restores
# (scripts/bootstrap.py). state/ is the only writable mount.
preflight:
	$(require_env)
	@mkdir -p state
	@$(AWS_DOCKER) -v $(CURDIR):/work:ro \
		-v $(CURDIR)/state:/work/state $(IMAGE) python -m scripts.bootstrap preflight

# This project's CDK bootstrap in REGION: pii-token-cdk-policies, pii-token-account (boundary,
# key administrator and pipeline role pii-token-pipeline-sso, both trusted by you) and
# PiiTokenToolkit, without AdministratorAccess. Once per account and Region; shared by every
# environment. BOOTSTRAP_RELEASE_STAGE_<env> is the release stage the account serves: prod
# keeps the pipeline off the key stacks (make keys deploys them).
bootstrap:
	$(require_env)
	$(if $(filter test prod,$(BOOTSTRAP_RELEASE_STAGE)),,$(error BOOTSTRAP_RELEASE_STAGE_$(ENV) \
	must be test or prod in local.mk))
	@$(AWS_RUN) python -m scripts.bootstrap bootstrap

# Account settings shared by every environment: the model invocation log and Transaction Search
# (scripts/account_observability.py). Once per account and Region, after make preflight;
# restored only by make unbootstrap. ENV only selects the account check.
account-observability:
	$(require_env)
	@$(AWS_RUN) python -m scripts.account_observability apply

# The environment's agent log group with retention and data protection
# (scripts/observability.py); make deploy runs it after the Agent stack.
observability:
	$(require_env)
	@$(AWS_RUN) python -m scripts.observability

# Deletes the bootstrap after you type its stack name, once no environment is left.
unbootstrap:
	$(require_env)
	@$(AWS_DOCKER) $(TTY) -v $(CURDIR):/work:ro $(IMAGE) python -m scripts.bootstrap unbootstrap

# The environment (scripts/deploy.py): the boundary stack, all five stacks, then the agent log
# group. STACK=<Masking|Users|Vault|Gateway|Agent> deploys that stack alone. Interactive: cdk
# asks before IAM changes; APPROVE=never deploys without asking. Builds the Runtime package
# first when the agent code changed.
deploy: build/agent/main.py
	$(require_env)
	@$(AWS_DOCKER) $(TTY) -v $(CURDIR):/work:ro $(IMAGE) python -m scripts.deploy

# adjuster (in the group) and intern with permanent passwords shown once (scripts/users.py);
# an existing user gets a new password.
users:
	$(require_env)
	@$(AWS_RUN) python -m scripts.users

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

# The deployed interceptor called directly with a tool response and a tool request
# (scripts/smoke_interceptor.py): key, vault and guardrail before the gateway exists.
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

# The identifier pattern in Python, Guardrails and CloudWatch Logs masking
verify-regex-engines:
	$(require_env)
	@mkdir -p results
	@$(AWS_DOCKER) -v $(CURDIR):/work:ro -v $(CURDIR)/results:/work/results $(IMAGE) \
		python -m scripts.verify_regex_engines

# Deletes STACK=<part>, or every stack of the environment and its boundary, after you type the
# name (scripts/destroy.py). The data (keys, vault table, user pool, Memory) is retained;
# PURGE=1 deletes it too. The bootstrap stays.
destroy:
	$(require_env)
	@$(AWS_DOCKER) $(TTY) -v $(CURDIR):/work:ro $(IMAGE) python -m scripts.destroy

# Adopts the data an earlier destroy retained into new stacks (scripts/adopt.py); make deploy
# then adds the rest. deploy refuses to create a stack while its retained data is left over.
import: build/agent/main.py
	$(require_env)
	@$(AWS_DOCKER) $(TTY) -v $(CURDIR):/work:ro $(IMAGE) python -m scripts.adopt

# One tool call through the gateway as USER with TOKEN=<exchanged|login|none> and TOOL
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

# One question to the agent through the gateway's Agent target as USER, MODE=scripted|model
# (scripts/run.py); run-direct sends the same request straight to the Runtime. The saved login
# is refreshed on the host first.
refresh_login = out() { aws cloudformation describe-stacks --profile $(PROFILE) \
		--region $(REGION) --stack-name PiiToken-$(ENV)-Users --output text \
		--query "Stacks[0].Outputs[?OutputKey=='$$1'].OutputValue"; } && \
	PYTHONDONTWRITEBYTECODE=1 python3 scripts/auth.py --refresh --login-domain "$$(out LoginDomain)" \
		--client-id "$$(out LoginClientId)" --audience https://pii-token-$(ENV).invalid/agent \
		--env $(ENV) --user $(USER_NAME)
RUN_AGENT = $(AWS_DOCKER) -e RUN_USER=$(USER_NAME) -e MODE=$(1) -e DIRECT=$(2) \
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

# Plain values in the gateway's application log? One scripted run as adjuster, then the log read
# by the auditor with unmask (scripts/verify_gateway_logs.py).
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

# verify-model-log: plain values after make run USER=adjuster MODE=model, in the agent's log group,
# the invocation log and Memory (scripts/verify_model_log.py); no model call of its own.
# The HMAC key in KMS and its callers in CloudTrail (scripts/verify_key.py), after make run.
verify-key:
	$(require_env)
	@mkdir -p results
	@$(AWS_DOCKER) -v $(CURDIR):/work:ro -v $(CURDIR)/results:/work/results $(IMAGE) \
		python -m scripts.verify_key

# The Runtime role and the project key outside its services, by the IAM policy simulator
# (scripts/verify_kms_deny.py); no KMS call.
verify-kms-deny:
	$(require_env)
	@mkdir -p results
	@$(AWS_DOCKER) -v $(CURDIR):/work:ro -v $(CURDIR)/results:/work/results $(IMAGE) \
		python -m scripts.verify_kms_deny

verify-model-log:
	$(require_env)
	@mkdir -p results
	@$(AWS_DOCKER) -v $(CURDIR):/work:ro -v $(CURDIR)/results:/work/results $(IMAGE) \
		python -m scripts.verify_model_log

# verify-span-values: is a national ID the model writes masked in the Runtime's spans? One paid model
# call as adjuster (scripts/verify_span_values.py).
verify-span-values: USER_NAME := adjuster
verify-span-values:
	$(require_env)
	@mkdir -p results
	@$(refresh_login) && $(AWS_DOCKER) -v $(HOME)/.config/pii-tokenization:/tokens:ro \
		-v $(CURDIR):/work:ro -v $(CURDIR)/results:/work/results $(IMAGE) \
		python -m scripts.verify_span_values

# Nothing of the environment (and, with no environment left, of the account) remains
# (scripts/verify_clean.py).
verify-clean:
	$(require_env)
	@$(AWS_RUN) python -m scripts.verify_clean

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
