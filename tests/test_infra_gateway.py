import json

import pytest
from aws_cdk.assertions import Template

from infra.app import build
from infra.config import cloudwatch_identifiers
from infra.stacks.gateway import tool_policy
from tests.conftest import TEST_CONTEXT

INTERNAL = "https://pii-token-test.invalid/internal"


def gateway_template(variant: str | None = None) -> Template:
    context = dict(TEST_CONTEXT, **({"policyVariant": variant} if variant else {}))
    return Template.from_stack(build(context).node.find_child("PiiToken-test-Gateway"))


@pytest.fixture(scope="module")
def t() -> Template:
    return gateway_template()


def resources(t: Template, kind: str) -> dict:
    return t.find_resources(kind)


def test_gateway_without_protocol_type_and_with_jwt(t):
    [gateway] = resources(t, "AWS::BedrockAgentCore::Gateway").values()
    props = gateway["Properties"]
    assert "ProtocolType" not in props
    assert props["AuthorizerType"] == "CUSTOM_JWT"
    jwt = props["AuthorizerConfiguration"]["CustomJWTAuthorizer"]
    assert jwt["AllowedAudience"] == [
        "https://pii-token-test.invalid/agent",
        "https://pii-token-test.invalid/internal",
    ]
    assert len(jwt["AllowedClients"]) == 2
    assert props["PolicyEngineConfiguration"]["Mode"] == "ENFORCE"
    configured = props["InterceptorConfigurations"]
    assert [c["InterceptionPoints"] for c in configured] == [["REQUEST"], ["RESPONSE"]]
    for interceptor in configured:
        # The interceptor reads the caller's groups from the Authorization header.
        assert interceptor["InputConfiguration"] == {"PassRequestHeaders": True}


def test_gateway_waits_for_engine_access(t):
    [(gateway_id, gateway)] = resources(t, "AWS::BedrockAgentCore::Gateway").items()
    [engine_access] = [
        k
        for k, v in resources(t, "AWS::IAM::Policy").items()
        if "bedrock-agentcore:GetPolicyEngine" in json.dumps(v)
    ]
    assert engine_access in gateway["DependsOn"]


def test_rules_wait_for_the_targets(t):
    targets = set(resources(t, "AWS::BedrockAgentCore::GatewayTarget"))
    assert len(targets) == 2
    policies = resources(t, "AWS::BedrockAgentCore::Policy")
    assert len(policies) == 2
    for policy in policies.values():
        assert targets <= set(policy["DependsOn"])
    names = {p["Properties"]["Name"] for p in policies.values()}
    assert names == {"pii_token_test_allow_claims", "pii_token_test_allow_policies"}


def test_role_is_narrow(t):
    [role] = resources(t, "AWS::IAM::Role").values()
    condition = role["Properties"]["AssumeRolePolicyDocument"]["Statement"][0]["Condition"]
    assert "aws:SourceArn" in condition["ArnLike"]
    for policy in resources(t, "AWS::IAM::Policy").values():
        for statement in policy["Properties"]["PolicyDocument"]["Statement"]:
            assert statement["Resource"] != "*"


def key_statements(t: Template) -> dict:
    return {
        s.get("Sid"): s
        for p in resources(t, "AWS::IAM::Policy").values()
        for s in p["Properties"]["PolicyDocument"]["Statement"]
    }


def test_gateway_data_keys_by_context_without_via_service(t):
    s = key_statements(t)["DataKeys"]
    assert list(s["Condition"]) == ["StringLike"]
    assert list(s["Condition"]["StringLike"]) == [
        "kms:EncryptionContext:aws:bedrock-agentcore-gateway:arn"
    ]


def test_target_data_keys_bound_to_this_projects_gateways(t):
    s = key_statements(t)["TargetDataKeys"]
    assert s["Action"] == ["kms:Decrypt", "kms:GenerateDataKey"]
    assert list(s["Condition"]["StringEquals"]) == ["kms:EncryptionContext:accountId"]
    assert s["Condition"]["StringLike"] == {
        "kms:EncryptionContext:gatewayId": "pii-token-test-gateway-*"
    }


def test_log_delivery_data_key_bound_to_the_accounts_logs(t):
    s = key_statements(t)["LogDeliveryDataKey"]
    assert s["Action"] == "kms:GenerateDataKey"
    assert set(s["Condition"]["StringEquals"]) == {
        "kms:EncryptionContext:SourceAccount",
        "kms:EncryptionContext:SourceArn",
    }
    assert "TargetDataKeyUnmeasured" not in key_statements(t)


def test_application_logs(t):
    [group] = resources(t, "AWS::Logs::LogGroup").values()
    assert group["Properties"]["RetentionInDays"] == 1
    policy = json.dumps(group["Properties"]["DataProtectionPolicy"])
    assert all(json.dumps(r["regex"])[1:-1] in policy for r in cloudwatch_identifiers())
    t.has_resource_properties("AWS::Logs::DeliverySource", {"LogType": "APPLICATION_LOGS"})
    t.resource_count_is("AWS::Logs::Delivery", 1)
    [delivery] = t.find_resources("AWS::Logs::Delivery").values()
    fields = delivery["Properties"]["RecordFields"]
    assert "body" not in fields
    assert {"resource_arn", "event_timestamp", "request_id", "trace_id"} <= set(fields)


def test_tool_rule_requires_group_audience_and_exchange_client():
    rule = tool_policy("Claims___get_claim", "arn:gw", "exchange-id", INTERNAL)
    assert 'action == AgentCore::Action::"Claims___get_claim"' in rule
    assert 'resource == AgentCore::Gateway::"arn:gw"' in rule
    assert 'like "*\\"adjusters\\"*"' in rule
    assert 'getTag("aud") == "https://pii-token-test.invalid/internal"' in rule
    assert 'getTag("client_id") == "exchange-id"' in rule
    assert "nationalId" not in rule


@pytest.mark.parametrize(
    "variant, expected",
    [
        ("final", None),
        ("p1", '&& context.input.nationalId like "NATIONAL_ID_*" }'),
        ("p2", '&& !(context.input.nationalId like "NATIONAL_ID_*") }'),
    ],
)
def test_t4_variants_change_only_the_national_id_rule(variant, expected):
    rule = tool_policy("Policies___find_by_national_id", "arn:gw", "x", INTERNAL, variant)
    if expected is None:
        assert "nationalId" not in rule
    else:
        assert expected in rule
    assert "nationalId" not in tool_policy("Claims___get_claim", "arn:gw", "x", INTERNAL, variant)


def test_variant_reaches_the_template():
    rules = json.dumps(resources(gateway_template("p2"), "AWS::BedrockAgentCore::Policy"))
    assert "!(context.input.nationalId" in rules


def test_unknown_variant_is_refused():
    with pytest.raises(ValueError):
        gateway_template("p3")


def test_client_login_variant_swaps_only_the_client_condition():
    final = json.dumps(resources(gateway_template(), "AWS::BedrockAgentCore::Policy"))
    swapped = json.dumps(
        resources(gateway_template("client-login"), "AWS::BedrockAgentCore::Policy")
    )
    assert "ExchangeClient" in final and "LoginClient" not in final
    assert "LoginClient" in swapped and "ExchangeClient" not in swapped
    assert "nationalId" not in swapped
