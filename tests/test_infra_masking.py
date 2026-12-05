import json

import pytest
from aws_cdk import App
from aws_cdk.assertions import Match, Template

from infra.config import identifier_patterns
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


def test_guardrail_has_builtin_types_and_identifier_patterns(template):
    template.has_resource_properties(
        "AWS::Bedrock::Guardrail",
        {
            "SensitiveInformationPolicyConfig": {
                "PiiEntitiesConfig": [
                    {"Type": t, **BOTH} for t in ["PHONE", "EMAIL", "NAME", "ADDRESS"]
                ],
                "RegexesConfig": [
                    {"Name": p["name"], "Pattern": p["regex"], **BOTH}
                    for p in identifier_patterns()
                ],
            }
        },
    )
    template.resource_count_is("AWS::Bedrock::Guardrail", 1)
    template.resource_count_is("AWS::Bedrock::GuardrailVersion", 1)


def test_probe_group_masks_the_same_patterns(template):
    [group] = template.find_resources("AWS::Logs::LogGroup").values()
    props = group["Properties"]
    assert props["RetentionInDays"] == 1
    assert group["DeletionPolicy"] == "Delete"
    policy = json.dumps(props["DataProtectionPolicy"])
    for p in identifier_patterns():
        assert p["regex"] in policy


def test_probe_role_is_narrow(template):
    [policy] = template.find_resources("AWS::IAM::Policy").values()
    statements = policy["Properties"]["PolicyDocument"]["Statement"]
    assert sorted(s["Action"] for s in statements) == [
        "bedrock:ApplyGuardrail",
        "logs:PutLogEvents",
    ]
    assert all(s["Resource"] != "*" for s in statements)
    template.has_resource_properties("AWS::IAM::Role", {"RoleName": "pii-token-test-probe"})
    template.has_resource_properties(
        "AWS::Logs::LogStream", {"LogStreamName": Match.exact("probe")}
    )
