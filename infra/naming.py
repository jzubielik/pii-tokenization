"""Every physical name of an environment, in one place.

Convention: ``pii-token-<env>-<component>``, adapted where a service forbids hyphens or limits
the length:

- Stacks PiiToken-<env>-<Part>: ^[A-Za-z][A-Za-z0-9-]*$, <= 128 (CloudFormation).
- Runtime, Memory, Policy engine pii_token_<env with - as _>_<part>:
  ^[a-zA-Z][a-zA-Z0-9_]{0,47}$ (aws-bedrockagentcore construct validation).
- Gateways pii-token-<env>-gateway-entry and -gateway-tools: ^([0-9a-zA-Z][-]?){1,48}$, no two
  hyphens in a row (AWS::BedrockAgentCore::Gateway schema).
- Cognito prefix domain pii-token-<env>-<login suffix>: ^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$,
  unique in the region across all of AWS; the random suffix (LOGIN_SUFFIX in [env.<env>] of
  local.toml) makes it unique without the account id, which a browser would show in the login
  address.
- Audiences https://pii-token-<env>.invalid/agent and /internal: Cognito binds a token only to
  a URL-formatted resource; nothing is served there.

The CDK bootstrap (qualifier piitoken, stack PiiTokenToolkit) is shared by every environment
of an account and Region. Its CloudFormation execution role holds the managed policies
PiiTokenCdkExecution* (stack pii-token-cdk-policies), not AdministratorAccess. IAM is global,
so these policies serve every Region of the account: their ARNs use * for the Region.
Every IAM role of an environment lives under the path /pii-token/ and carries the permissions
boundary PiiTokenCdkPermissionsBoundary, one per account (stack pii-token-account).
Managed policy names: [\\w+=,.@-]+, <= 128 (IAM CreatePolicy).

Environment names: lowercase letters and digits with single inner hyphens,
starting with a letter, at most 15 characters, which keeps the snake-case names at 40.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

PROJECT = "pii-tokenization"
PREFIX = "pii-token"
BOOTSTRAP_QUALIFIER = "piitoken"
TOOLKIT_STACK = "PiiTokenToolkit"
STACK_PARTS = ("Keys", "Masking", "Users", "Vault", "Gateway", "Agent")
POLICIES_STACK = f"{PREFIX}-cdk-policies"
EXECUTION_POLICIES = (
    "PiiTokenCdkExecution",
    "PiiTokenCdkExecutionRoles",
    "PiiTokenCdkExecutionAgentCore",
    "PiiTokenCdkExecutionKeys",
)
ROLE_PATH = f"/{PREFIX}/"
# Account roles and boundary (infra/bootstrap/account.yaml), made by make bootstrap.
ACCOUNT_ROLES_STACK = f"{PREFIX}-account"
BOUNDARY_POLICY = "PiiTokenCdkPermissionsBoundary"
KEY_ADMIN_ROLE = f"{PREFIX}-key-admin"
# The trail of the account's management events and its bucket, made only on an account that
# had no such trail (make preflight): the rule on key changes receives its events through one.
ACCOUNT_TRAIL = f"{PREFIX}-management-events"
TRAIL_BUCKET_PREFIX = f"{PREFIX}-trail-"
# Backups, on every account (docs/adr/0018). The administrator owns the backup
# vault, its plan and its key and can restore nothing; the restore operator can only restore.
# AWS Backup assumes one service role to back up and another to restore, so each person can
# pass only the role of their own duty.
BACKUP_ADMIN_ROLE = f"{PREFIX}-backup-admin"
RESTORE_ROLE = f"{PREFIX}-restore"
BACKUP_SERVICE_ROLE = f"{PREFIX}-backup-service"
RESTORE_SERVICE_ROLE = f"{PREFIX}-restore-service"
# A restore to a point in time: the restore operator runs the AWS-owned runbook below, at the
# version reviewed, with this role, which DynamoDB requires to read and write the restored
# table; the operator reads no item (docs/adr/0016).
PITR_AUTOMATION_ROLE = f"{PREFIX}-pitr-automation"
PITR_DOCUMENT, PITR_DOCUMENT_VERSION = "AWS-RestoreDynamoDbTable", "1"
BACKUP_ROLES = (
    BACKUP_ADMIN_ROLE,
    RESTORE_ROLE,
    BACKUP_SERVICE_ROLE,
    RESTORE_SERVICE_ROLE,
    PITR_AUTOMATION_ROLE,
)
# PiiToken-<env>-Backup: not one of STACK_PARTS, which the pipeline deploys (Keys in the
# test release stage only); the backup administrator deploys it (make backup).
BACKUP_STACK_PART = "Backup"
# Every component of the names pii-token-<env>-<component> and pii_token_<env>_<component>
# (Names.owns). A name in a synthesized template that is not listed fails tests/test_naming.py.
COMPONENTS = (
    "agent-log-findings", "alerts", "answer-unavailable", "arguments-refused", "auditor",
    "backup", "codedeploy", "developer", "eraser", "erasures", "exchange", "external",
    "functions",
    "gateway-entry",
    "gateway-logs-entry", "gateway-logs-tools", "gateway-tools", "gw-operator",
    "internal", "key-changes", "links-removed", "login", "memory", "model", "probe",
    "prompt-attack",
    "restorer", "restorer-errors", "restorer-failed", "restores-unusual", "result-withheld",
    "tester",
    "tokenization-unavailable",
    "tokenizer", "tokenizer-errors", "tokenizer-failed", "tools", "tools-errors", "users",
    "vault", "vault-pitr",
)  # fmt: skip
# The functions whose log entries are the audit record (runbook, Find who received a record).
AUDITED_FUNCTIONS = ("tokenizer", "restorer")
SNAKE_COMPONENTS = ("agent", "allow_agent", "allow_claims", "allow_policies", "memory", "policy")
# The temporary resources of the probes (scripts/probe_*.py) and of the acceptance tests
# (the queue of scripts/verify_alerts.py, the table of scripts/verify_vault_table.py),
# pii-token-<env>-<component>: owned by the environment, so make verify-destroyed reports one
# that was not deleted.
PROBE_COMPONENTS = (
    "checks-probe-standard", "mcp-probe", "pattern-probe-candidate", "pattern-probe-control",
    "alerts-test", "vault-writers-test",
)  # fmt: skip
# AWS Backup's service-linked role: one per account, shared with other applications.
BACKUP_LINKED_ROLE = "AWSServiceRoleForBackup"
# AgentCore's, for the workload identities of Runtimes and gateways: also one per account.
AGENTCORE_LINKED_ROLE = "AWSServiceRoleForBedrockAgentCoreRuntimeIdentity"
# The pipeline: one policy and the role of the bootstrap's SSO principals; the GitHub OIDC role
# is named in the trusts and not created yet (account.yaml).
PIPELINE_POLICY = "PiiTokenPipeline"
# An account's release stage (BOOTSTRAP_RELEASE_STAGE in [account.<name>]): its bootstrap's IAM
# and its environments' key policies.
RELEASE_STAGES = ("test", "prod")
PIPELINE_ROLES = (f"{PREFIX}-pipeline-github", f"{PREFIX}-pipeline-sso")
BOOTSTRAP_PARAMETER = f"/cdk-bootstrap/{BOOTSTRAP_QUALIFIER}/version"
# Account layer (scripts/account_observability.py): one per account and Region, no environment,
# because the model invocation log it serves is a single account setting.
ACCOUNT_STACK = f"{PREFIX}-account-observability"
INVOCATION_LOG_GROUP = f"/{PREFIX}/bedrock-invocations"
INVOCATION_ROLE = f"{PREFIX}-bedrock-logging"

_ENV = re.compile(r"[a-z][a-z0-9]*(-[a-z0-9]+)*")
_ENV_MAX = 15
_ACCOUNT = re.compile(r"[0-9]{12}")
# Made once per environment by the operator: openssl rand -hex 4.
_LOGIN_SUFFIX = re.compile(r"[0-9a-f]{8}")


def trail_bucket(account: str, region: str) -> str:
    return f"{TRAIL_BUCKET_PREFIX}{account}-{region}"


def validate_env(env: str) -> str:
    if not _ENV.fullmatch(env) or len(env) > _ENV_MAX:
        raise ValueError(
            f"invalid ENV '{env}': lowercase letters and digits with single inner hyphens, "
            f"starting with a letter, at most {_ENV_MAX} characters (e.g. dev, qa-2)"
        )
    return env


@dataclass(frozen=True)
class Names:
    env: str
    account: str
    region: str
    login_suffix: str
    # The account's release stage (BOOTSTRAP_RELEASE_STAGE in [account.<name>]), the same value make
    # bootstrap applies to the account's IAM: prod makes the keys the key administrator's.
    release_stage: str = ""

    @property
    def checks(self) -> bool:
        """The roles, log group and settings that serve only the checks and the evaluations
        (the tester and probe roles, the regex probe log group, the scripted model, the policy
        variants) exist in the test release stage only."""
        return self.release_stage != "prod"

    @property
    def _snake(self) -> str:
        return f"pii_token_{self.env.replace('-', '_')}"

    def stack(self, part: str) -> str:
        if part not in (*STACK_PARTS, BACKUP_STACK_PART):
            raise ValueError(f"unknown stack part {part!r}")
        return f"PiiToken-{self.env}-{part}"

    def owns(self, name: str) -> bool:
        """Whether a physical name is one of this environment's, and of no other: one of its
        fixed names, or a fixed name with the ending a service or CDK adds."""
        parts = (*STACK_PARTS, BACKUP_STACK_PART)
        fixed = {
            *(self.stack(part) for part in parts),
            *(self.resource(component) for component in COMPONENTS + PROBE_COMPONENTS),
            *(f"{self._snake}_{component}" for component in SNAKE_COMPONENTS),
        }
        generated = (
            f"{re.escape(self.memory)}-[A-Za-z0-9]+",  # the id of the Memory
            f"{re.escape(self.runtime)}-[A-Za-z0-9]+(-DEFAULT)?",  # the Runtime, its log group
            f"PiiToken-{re.escape(self.env)}-({'|'.join(parts)})-.+",  # roles CDK names
        )
        return name in fixed or any(re.fullmatch(pattern, name) for pattern in generated)

    def owns_gateway_id(self, ident: str) -> bool:
        """A gateway's id is its name and an ending without hyphens. Asked only where gateway
        ids are listed: another environment's fixed name can have the same shape."""
        names = "|".join(re.escape(g) for g in (self.entry_gateway, self.tools_gateway))
        return re.fullmatch(f"({names})-[a-z0-9]+", ident) is not None

    def resource(self, component: str) -> str:
        """pii-token-<env>-<component>: roles, functions, tables, pool, clients, gateways."""
        return f"{PREFIX}-{self.env}-{component}"

    @property
    def ephemeral(self) -> bool:
        """A pull request's environment: its data and keys go with its stacks."""
        return self.env.startswith("pr-")

    @property
    def runtime(self) -> str:
        return f"{self._snake}_agent"

    @property
    def memory(self) -> str:
        return f"{self._snake}_memory"

    @property
    def policy_engine(self) -> str:
        return f"{self._snake}_policy"

    def policy(self, rule: str) -> str:
        """A Policy rule's name: unique within the account (CreatePolicy), so it carries the
        environment; at most 48 characters, so rule is at most 22."""
        return f"{self._snake}_{rule}"

    @property
    def gateway(self) -> str:
        """The prefix of both gateways' names, and so of their ids and workload identities."""
        return self.resource("gateway")

    @property
    def entry_gateway(self) -> str:
        """The user's way in, in front of the Agent target."""
        return self.resource("gateway-entry")

    @property
    def tools_gateway(self) -> str:
        """The agent's way to the tools."""
        return self.resource("gateway-tools")

    @property
    def domain_prefix(self) -> str:
        return f"{PREFIX}-{self.env}-{self.login_suffix}"

    @property
    def probe_group(self) -> str:
        return f"/{PREFIX}/{self.env}/regex-probe"

    @property
    def invocation_log_group(self) -> str:
        return INVOCATION_LOG_GROUP

    @property
    def exchange_secret(self) -> str:
        return f"{PREFIX}/{self.env}/exchange-client"

    @property
    def audience_external(self) -> str:
        return f"https://{PREFIX}-{self.env}.invalid/agent"

    @property
    def audience_internal(self) -> str:
        return f"https://{PREFIX}-{self.env}.invalid/internal"


def names(env: str, account: str, region: str, login_suffix: str, release_stage: str) -> Names:
    validate_env(env)
    if release_stage not in RELEASE_STAGES:
        raise ValueError(
            f"invalid release stage {release_stage!r}: test or prod "
            "(BOOTSTRAP_RELEASE_STAGE in [account.<name>] of local.toml)"
        )
    if not _ACCOUNT.fullmatch(account):
        raise ValueError("invalid account: expected 12 digits")
    if not _LOGIN_SUFFIX.fullmatch(login_suffix):
        raise ValueError(
            "invalid login suffix: expected 8 lowercase hexadecimal characters "
            "(LOGIN_SUFFIX in [env.<env>] of local.toml; make one with: openssl rand -hex 4)"
        )
    return Names(env=env, account=account, region=region, login_suffix=login_suffix,
                 release_stage=release_stage)  # fmt: skip
