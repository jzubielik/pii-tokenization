from aws_cdk import App, Environment, Tags

from infra.config import PROJECT, REGION
from infra.stacks.gateway import GatewayStack
from infra.stacks.masking import MaskingStack
from infra.stacks.users import UsersStack
from infra.stacks.vault import VaultStack


def build(context: dict | None = None) -> App:
    app = App(context=context)
    env = Environment(region=REGION)
    masking = MaskingStack(app, "PiiTokenMasking", env=env)
    users = UsersStack(app, "PiiTokenUsers", env=env)
    vault = VaultStack(
        app,
        "PiiTokenVault",
        env=env,
        guardrail_arn=masking.guardrail.attr_guardrail_arn,
        guardrail_id=masking.guardrail.attr_guardrail_id,
        guardrail_version=masking.version.attr_version,
    )
    GatewayStack(
        app,
        "PiiTokenGateway",
        env=env,
        discovery_url=users.discovery_url,
        login_client_id=users.login_client.user_pool_client_id,
        exchange_client_id=users.exchange_client.user_pool_client_id,
        interceptor=vault.interceptor,
        tools=vault.tools,
    )
    Tags.of(app).add("project", PROJECT)
    return app


if __name__ == "__main__":
    build().synth()
