"""The CDK app of one environment. make passes the environment, account, Region, login suffix,
release stage and the model route found in that Region as context (-c env=... -c account=...
-c region=... -c loginSuffix=... -c releaseStage=... -c modelRoute=<json>), and who may assume
each reader role
(-c readerPrincipals=<json>)."""

import json
from pathlib import Path
from typing import Any

import jsii
from aws_cdk import (
    App,
    Aspects,
    Aws,
    DefaultStackSynthesizer,
    Environment,
    Fn,
    IAspect,
    Tags,
    Validations,
)
from aws_cdk import aws_iam as iam
from cdk_nag import AwsSolutionsChecks
from constructs import IConstruct

from infra.bootstrap_template import role_principals
from infra.config import SCRIPTED_MODEL_CONTEXT, reader_roles, scripted_model
from infra.naming import (
    BACKUP_STACK_PART,
    BOOTSTRAP_QUALIFIER,
    BOUNDARY_POLICY,
    PROJECT,
    ROLE_PATH,
    Names,
    names,
)
from infra.retention import from_context
from infra.stacks.agent import AgentStack
from infra.stacks.backup import BackupStack
from infra.stacks.gateway import GatewayStack
from infra.stacks.keys import KeysStack
from infra.stacks.masking import MaskingStack
from infra.stacks.users import UsersStack
from infra.stacks.vault import VaultStack

REQUIRED_CONTEXT = (
    "env", "account", "region", "loginSuffix", "releaseStage", "modelRoute", "readerPrincipals",
)  # fmt: skip


def model_route(app: App) -> dict[str, Any]:
    """How the agent reaches the model in this Region (scripts/model_route.py)."""
    value = app.node.try_get_context("modelRoute")
    route: dict[str, Any] = json.loads(value) if isinstance(value, str) else value
    if not route.get("modelId") or not route.get("modelArns"):
        raise ValueError("modelRoute needs modelId and modelArns")
    return route


def reader_principals(app: App, n: Names) -> dict[str, list[str]]:
    """The ARN patterns each reader role trusts ({role: [pattern]}), checked like those of the
    account roles: IAM roles or users of this account, never the account as a whole. The roles
    of the checks are left out in the prod release stage (Names.checks)."""
    value = app.node.try_get_context("readerPrincipals")
    given = json.loads(value) if isinstance(value, str) else value
    return {
        role: role_principals(setting, ",".join(given.get(role) or []), n.account)
        for role, setting in reader_roles(n.checks).items()
    }


def environment(app: App) -> Names:
    missing = [k for k in REQUIRED_CONTEXT if not app.node.try_get_context(k)]
    if missing:
        raise ValueError(f"context missing: {', '.join(missing)} (run through make, with ENV=)")
    get = app.node.try_get_context
    return names(get("env"), get("account"), get("region"), get("loginSuffix"),
                 get("releaseStage"))  # fmt: skip


@jsii.implements(IAspect)
class RoleRules:
    """Every role of the environment under ROLE_PATH with the account's boundary: the
    execution role may create roles only there and only with it (infra/bootstrap)."""

    def __init__(self, boundary_arn: str):
        self.boundary_arn = boundary_arn

    def visit(self, node: IConstruct) -> None:
        if isinstance(node, iam.CfnRole):
            node.path = ROLE_PATH
            node.permissions_boundary = self.boundary_arn


CDK_JSON = Path(__file__).resolve().parents[1] / "cdk.json"


def feature_flags() -> dict[str, Any]:
    """The feature flags of cdk.json. The CDK CLI passes them to the app it runs; build() adds
    them itself, so a test builds the templates the CLI synthesizes."""
    flags: dict[str, Any] = json.loads(CDK_JSON.read_text())["context"]
    return flags


def build(context: dict[str, Any] | None = None) -> App:
    app = App(context={**feature_flags(), **(context or {})})
    n = environment(app)
    periods = from_context(app.node.try_get_context)
    scripted = scripted_model(app.node.try_get_context(SCRIPTED_MODEL_CONTEXT))
    if scripted and not n.checks:
        raise ValueError(f"{SCRIPTED_MODEL_CONTEXT}: no scripted model in the prod release stage")

    def common() -> dict[str, Any]:
        # One synthesizer per stack: the project's own bootstrap.
        return {
            "env": Environment(account=n.account, region=n.region),
            "synthesizer": DefaultStackSynthesizer(qualifier=BOOTSTRAP_QUALIFIER),
            "n": n,
        }

    principals = reader_principals(app, n)
    keys = KeysStack(app, n.stack("Keys"), **common(), eraser_principals=principals["eraser"])
    masking = MaskingStack(
        app,
        n.stack("Masking"),
        **common(),
        watched_keys=[k.key_arn for k in (keys.vault_key, keys.hmac_key, keys.memory_key)],
        periods=periods,
        probe_principals=principals.get("probe"),
    )
    users = UsersStack(
        app,
        n.stack("Users"),
        **common(),
        key=masking.key,
        tester_principals=principals.get("tester"),
    )
    vault = VaultStack(
        app,
        n.stack("Vault"),
        **common(),
        project_key=masking.key,
        vault_key_arn=keys.vault_key.key_arn,
        hmac_key_arn=keys.hmac_key.key_arn,
        alerts=masking.alerts,
        periods=periods,
        scripted_model=scripted,
    )
    vault.add_stack_dependency(keys)  # the tokenizer, restorer and eraser roles, named by ARN
    gateway = GatewayStack(
        app,
        n.stack("Gateway"),
        **common(),
        discovery_url=users.discovery_url,
        login_client_id=users.login_client.user_pool_client_id,
        exchange_client_id=users.exchange_client.user_pool_client_id,
        tokenizer=vault.tokenizer_live,
        restorer=vault.restorer_live,
        tools=vault.tools_live,
        key=masking.key,
        periods=periods,
    )
    AgentStack(
        app,
        n.stack("Agent"),
        **common(),
        user_pool=users.pool,
        login_client_id=users.login_client.user_pool_client_id,
        exchange_client=users.exchange_client,
        exchange_secret=users.exchange_secret,
        discovery_url=users.discovery_url,
        entry_gateway=gateway.entry.resource,
        entry_gateway_role=gateway.entry.role,
        tools_gateway_url=gateway.tools.url,
        gateway_log_group_names=[
            Fn.import_value(g.log_group_export) for g in (gateway.entry, gateway.tools)
        ],
        policy_engine_id=gateway.engine.attr_policy_engine_id,
        model_route=model_route(app),
        probe_role=masking.probe_role,
        reader_principals=principals,
        key=masking.key,
        memory_key_arn=keys.memory_key.key_arn,
        alerts=masking.alerts,
        periods=periods,
        scripted_model=scripted,
    )
    if not n.ephemeral:
        # A pull request's environment deletes its data with its stacks: nothing to back up.
        BackupStack(app, n.stack(BACKUP_STACK_PART), **common())
    boundary = f"arn:{Aws.PARTITION}:iam::{n.account}:policy/{BOUNDARY_POLICY}"
    Aspects.of(app).add(RoleRules(boundary))
    Tags.of(app).add("project", PROJECT)
    Tags.of(app).add("env", n.env)
    return app


if __name__ == "__main__":
    app = build()
    # A finding fails the synth unless it is acknowledged on its resource with a reason.
    Validations.of(app).add_plugins(AwsSolutionsChecks(app))
    app.synth()
