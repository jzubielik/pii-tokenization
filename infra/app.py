from aws_cdk import App, Environment, Tags

from infra.config import PROJECT, REGION
from infra.stacks.masking import MaskingStack
from infra.stacks.users import UsersStack
from infra.stacks.vault import VaultStack


def build() -> App:
    app = App()
    env = Environment(region=REGION)
    masking = MaskingStack(app, "PiiTokenMasking", env=env)
    UsersStack(app, "PiiTokenUsers", env=env)
    VaultStack(
        app,
        "PiiTokenVault",
        env=env,
        guardrail_arn=masking.guardrail.attr_guardrail_arn,
        guardrail_id=masking.guardrail.attr_guardrail_id,
        guardrail_version=masking.version.attr_version,
    )
    Tags.of(app).add("project", PROJECT)
    return app


if __name__ == "__main__":
    build().synth()
