import json

import pytest
from aws_cdk import App
from aws_cdk.assertions import Match, Template

from infra.app import build, feature_flags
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
    return Template.from_stack(MaskingStack(app, n.stack("Masking"), n=n, watched_keys=keys))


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


def test_the_guardrail_detects_prompt_attacks_on_input_without_blocking(template):
    """Detection only: the interceptor refuses the question or withholds the tool result, and
    the agent's own model calls are not blocked by the filter."""
    [guardrail] = template.find_resources("AWS::Bedrock::Guardrail").values()
    assert guardrail["Properties"]["ContentPolicyConfig"]["FiltersConfig"] == [
        {
            "Type": "PROMPT_ATTACK",
            "InputStrength": "HIGH",
            "InputAction": "NONE",
            "InputEnabled": True,
            "InputModalities": ["TEXT"],
            "OutputStrength": "NONE",
            "OutputEnabled": False,
        }
    ]


def test_probe_group_masks_the_same_patterns(template):
    [group] = template.find_resources("AWS::Logs::LogGroup").values()
    props = group["Properties"]
    assert props["RetentionInDays"] == 1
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


def test_guardrail_version_reaches_consumers_through_deploy_not_an_export(test_context):
    app = build(test_context)
    stacks = {s.stack_name: s.template for s in app.synth().stacks}
    masking = stacks["PiiToken-test-Masking"]
    version_outputs = [o for o in masking.get("Outputs", {}).values()
                       if "Export" in o and "Version" in json.dumps(o["Value"])]  # fmt: skip
    assert not version_outputs
    for name in ("PiiToken-test-Vault", "PiiToken-test-Agent"):
        text = json.dumps(stacks[name])
        assert '"GUARDRAIL_VERSION": "3"' in text


def test_old_guardrail_versions_stay_when_a_new_one_replaces_them(test_context):
    masking = {s.stack_name: s.template for s in build(test_context).synth().stacks}[
        "PiiToken-test-Masking"
    ]
    [version] = [r for r in masking["Resources"].values()
                 if r["Type"] == "AWS::Bedrock::GuardrailVersion"]  # fmt: skip
    assert version["UpdateReplacePolicy"] == "Retain"
