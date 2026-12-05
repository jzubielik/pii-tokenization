from aws_cdk import App, Environment, Tags

from infra.config import PROJECT, REGION
from infra.stacks.masking import MaskingStack


def build() -> App:
    app = App()
    env = Environment(region=REGION)
    MaskingStack(app, "PiiTokenMasking", env=env)
    Tags.of(app).add("project", PROJECT)
    return app


if __name__ == "__main__":
    build().synth()
