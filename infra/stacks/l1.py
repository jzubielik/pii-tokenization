"""The CloudFormation resource behind a construct, for a property the construct does not set."""

from __future__ import annotations

from aws_cdk import CfnResource
from constructs import IConstruct


def l1[T: CfnResource](construct: IConstruct, kind: type[T]) -> T:
    child = construct.node.default_child
    if not isinstance(child, kind):
        raise TypeError(f"{construct.node.path} is not backed by {kind.__name__}")
    return child
