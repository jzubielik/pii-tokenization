"""Acknowledgments of cdk-nag findings that do not apply, each on its own resource with the reason.
A wildcard is acknowledged by its exact finding ID, so a new wildcard still fails the synth."""

from __future__ import annotations

from typing import Any

from aws_cdk import Acknowledgment, Stack, Validations
from constructs import IConstruct

CHECKS_HAS_NO_RESOURCE = (
    "bedrock:InvokeGuardrailChecks has no resource to name (Amazon Bedrock User Guide, "
    "'Set up permissions' of InvokeGuardrailChecks); the statement holds this action only."
)


def nag_text(scope: IConstruct, value: str) -> str:
    """A value as cdk-nag prints it in a finding ID: a Ref as <LogicalId>, a GetAtt as
    <LogicalId.Attribute>, an import by its export name."""

    def render(part: Any) -> str:
        if isinstance(part, str):
            return part
        if "Ref" in part:
            return f"<{part['Ref']}>"
        if "Fn::GetAtt" in part:
            return "<" + ".".join(part["Fn::GetAtt"]) + ">"
        if "Fn::Join" in part:
            separator, parts = part["Fn::Join"]
            return str(separator).join(render(p) for p in parts)
        if "Fn::ImportValue" in part:
            return render(part["Fn::ImportValue"])
        raise ValueError(f"cannot render {part}")

    return render(Stack.of(scope).resolve(value))


def acknowledge_wildcard(scope: IConstruct, arn: str, reason: str) -> None:
    Validations.of(scope).acknowledge(
        Acknowledgment(
            id=f"AwsSolutions::AwsSolutions-IAM5[Resource::{nag_text(scope, arn)}]", reason=reason
        )
    )


def acknowledge(scope: IConstruct, rule: str, reason: str) -> None:
    Validations.of(scope).acknowledge(Acknowledgment(id=f"AwsSolutions::{rule}", reason=reason))
