import json

import pytest
from aws_cdk import App
from aws_cdk.assertions import Match, Template

from infra.app import feature_flags
from infra.config import cloudwatch_identifiers, cloudwatch_managed_identifiers
from infra.naming import names
from infra.stacks.masking import MaskingStack
from tests.conftest import TEST_CONTEXT


@pytest.fixture(scope="module")
def template() -> Template:
    c = TEST_CONTEXT
    n = names(c["env"], c["account"], c["region"], c["loginSuffix"], c["releaseStage"])
    keys = [f"arn:aws:kms:us-east-2:123456789012:key/{i}" for i in ("vault", "hmac", "memory")]
    app = App(context=feature_flags())
    return Template.from_stack(
        MaskingStack(
            app,
            n.stack("Masking"),
            n=n,
            watched_keys=keys,
            probe_principals=["arn:aws:iam::123456789012:role/team/testers"],
        )
    )


def test_the_stack_has_no_guardrail(template):
    """The detector is called without a guardrail resource, and the agent's model calls carry
    none (ADR 0010, ADR 0012)."""
    template.resource_count_is("AWS::Bedrock::Guardrail", 0)
    template.resource_count_is("AWS::Bedrock::GuardrailVersion", 0)


def test_probe_group_masks_the_same_patterns(template):
    [group] = template.find_resources("AWS::Logs::LogGroup").values()
    props = group["Properties"]
    assert props["RetentionInDays"] == 30
    assert group["DeletionPolicy"] == "Delete"
    policy = json.dumps(props["DataProtectionPolicy"])
    for rule in cloudwatch_identifiers():
        assert json.dumps(rule["regex"])[1:-1] in policy
    assert cloudwatch_managed_identifiers() == ["Name", "Address", "EmailAddress", "PhoneNumber-US"]
    for name in cloudwatch_managed_identifiers():
        assert f':dataprotection::aws:data-identifier/{name}"' in policy


def test_probe_role_is_narrow(template):
    [policy] = template.find_resources("AWS::IAM::Policy").values()
    statements = policy["Properties"]["PolicyDocument"]["Statement"]
    assert sorted(str(s["Action"]) for s in statements) == [
        "bedrock:InvokeGuardrailChecks",
        "logs:PutLogEvents",
    ]
    # InvokeGuardrailChecks has no resource (ADR 0010); every other statement names one.
    assert [s["Action"] for s in statements if s["Resource"] == "*"] == [
        "bedrock:InvokeGuardrailChecks"
    ]
    template.has_resource_properties("AWS::IAM::Role", {"RoleName": "pii-token-test-probe"})
    template.has_resource_properties(
        "AWS::Logs::LogStream", {"LogStreamName": Match.exact("probe")}
    )
