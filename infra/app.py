from aws_cdk import App, DefaultStackSynthesizer, Environment, Tags

from infra.config import BOOTSTRAP_QUALIFIER, PROJECT, REGION
from infra.stacks.agent import AgentStack
from infra.stacks.gateway import GatewayStack
from infra.stacks.masking import MaskingStack
from infra.stacks.users import UsersStack
from infra.stacks.vault import VaultStack


def build(context: dict | None = None) -> App:
    app = App(context=context)
    env = Environment(region=REGION)

    def own_bootstrap() -> DefaultStackSynthesizer:
        """The project's own bootstrap; one synthesizer per stack."""
        return DefaultStackSynthesizer(qualifier=BOOTSTRAP_QUALIFIER)

    masking = MaskingStack(app, "PiiTokenMasking", env=env, synthesizer=own_bootstrap())
    users = UsersStack(app, "PiiTokenUsers", env=env, synthesizer=own_bootstrap())
    vault = VaultStack(
        app,
        "PiiTokenVault",
        env=env,
        synthesizer=own_bootstrap(),
        guardrail_arn=masking.guardrail.attr_guardrail_arn,
        guardrail_id=masking.guardrail.attr_guardrail_id,
        guardrail_version=masking.version.attr_version,
    )
    gateway = GatewayStack(
        app,
        "PiiTokenGateway",
        env=env,
        synthesizer=own_bootstrap(),
        discovery_url=users.discovery_url,
        login_client_id=users.login_client.user_pool_client_id,
        exchange_client_id=users.exchange_client.user_pool_client_id,
        interceptor=vault.interceptor,
        tools=vault.tools,
    )
    AgentStack(
        app,
        "PiiTokenAgent",
        env=env,
        synthesizer=own_bootstrap(),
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
    return app


if __name__ == "__main__":
    build().synth()
