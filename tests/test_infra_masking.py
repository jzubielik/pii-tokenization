import json

import pytest
from aws_cdk import App
from aws_cdk.assertions import Match, Template

from infra.config import cloudwatch_identifiers
from infra.naming import names
from infra.stacks.masking import MaskingStack
from tests.conftest import TEST_CONTEXT


@pytest.fixture(scope="module")
def template() -> Template:
    c = TEST_CONTEXT
    n = names(c["env"], c["account"], c["region"], c["loginSuffix"])
    return Template.from_stack(MaskingStack(App(), n.stack("Masking"), n=n))


BOTH = {
    "Action": "ANONYMIZE",
    "InputAction": "ANONYMIZE",
    "InputEnabled": True,
    "OutputAction": "ANONYMIZE",
    "OutputEnabled": True,
}


def test_guardrail_has_builtin_types_and_no_regex(template):
    template.has_resource_properties(
        "AWS::Bedrock::Guardrail",
        {
            "SensitiveInformationPolicyConfig": {
                "PiiEntitiesConfig": [
                    {"Type": t, **BOTH} for t in ["PHONE", "EMAIL", "NAME", "ADDRESS"]
                ],
            }
        },
    )
    [guardrail] = template.find_resources("AWS::Bedrock::Guardrail").values()
    assert "RegexesConfig" not in guardrail["Properties"]["SensitiveInformationPolicyConfig"]
    template.resource_count_is("AWS::Bedrock::GuardrailVersion", 1)


def test_probe_group_masks_the_same_patterns(template):
    [group] = template.find_resources("AWS::Logs::LogGroup").values()
    props = group["Properties"]
    assert props["RetentionInDays"] == 1
    assert group["DeletionPolicy"] == "Delete"
    policy = json.dumps(props["DataProtectionPolicy"])
    for rule in cloudwatch_identifiers():
        assert json.dumps(rule["regex"])[1:-1] in policy


def test_probe_role_is_narrow(template):
    [policy] = template.find_resources("AWS::IAM::Policy").values()
    statements = policy["Properties"]["PolicyDocument"]["Statement"]
    assert sorted(str(s["Action"]) for s in statements) == [
        "bedrock:ApplyGuardrail",
        "kms:Decrypt",
        "logs:PutLogEvents",
    ]
    [key] = [s for s in statements if s.get("Sid") == "GuardrailKey"]
    assert list(key["Condition"]["StringEquals"]) == ["kms:ViaService"]
    assert all(s["Resource"] != "*" for s in statements)
    template.has_resource_properties("AWS::IAM::Role", {"RoleName": "pii-token-test-probe"})
    template.has_resource_properties(
        "AWS::Logs::LogStream", {"LogStreamName": Match.exact("probe")}
    )
