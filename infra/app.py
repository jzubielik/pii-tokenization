"""The CDK app of one environment. make passes the environment, account, region and login
suffix as context (-c env=... -c account=... -c region=... -c loginSuffix=...)."""

from aws_cdk import App, DefaultStackSynthesizer, Environment, Tags

from infra.naming import BOOTSTRAP_QUALIFIER, PROJECT, Names, names
from infra.stacks.agent import AgentStack
from infra.stacks.gateway import GatewayStack
from infra.stacks.masking import MaskingStack
from infra.stacks.users import UsersStack
from infra.stacks.vault import VaultStack

REQUIRED_CONTEXT = ("env", "account", "region", "loginSuffix")


def environment(app: App) -> Names:
    missing = [k for k in REQUIRED_CONTEXT if not app.node.try_get_context(k)]
    if missing:
        raise ValueError(f"context missing: {', '.join(missing)} (run through make, with ENV=)")
    get = app.node.try_get_context
    return names(get("env"), get("account"), get("region"), get("loginSuffix"))


def build(context: dict | None = None) -> App:
    app = App(context=context)
    n = environment(app)

    def common() -> dict:
        # One synthesizer per stack: the project's own bootstrap.
        return {
            "env": Environment(account=n.account, region=n.region),
            "synthesizer": DefaultStackSynthesizer(qualifier=BOOTSTRAP_QUALIFIER),
            "n": n,
        }

    masking = MaskingStack(app, n.stack("Masking"), **common())
    users = UsersStack(app, n.stack("Users"), **common())
    vault = VaultStack(
        app,
        n.stack("Vault"),
        **common(),
        guardrail_arn=masking.guardrail.attr_guardrail_arn,
        guardrail_id=masking.guardrail.attr_guardrail_id,
        guardrail_version=masking.version.attr_version,
    )
    gateway = GatewayStack(
        app,
        n.stack("Gateway"),
        **common(),
        discovery_url=users.discovery_url,
        login_client_id=users.login_client.user_pool_client_id,
        exchange_client_id=users.exchange_client.user_pool_client_id,
        interceptor=vault.interceptor,
        tools=vault.tools,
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
        gateway=gateway.gateway,
        gateway_role=gateway.role,
        gateway_url=gateway.gateway_url,
        gateway_log_group_name=gateway.log_group_name,
        policy_engine_id=gateway.engine.attr_policy_engine_id,
        guardrail_arn=masking.guardrail.attr_guardrail_arn,
        guardrail_id=masking.guardrail.attr_guardrail_id,
        guardrail_version=masking.version.attr_version,
    )
    Tags.of(app).add("project", PROJECT)
    Tags.of(app).add("env", n.env)
    return app


if __name__ == "__main__":
    build().synth()
