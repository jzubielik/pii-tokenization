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


KINDS = ("Entry", "Tools")


def gateways(t: Template) -> dict[str, dict]:
    """The two gateways by kind (Entry, Tools), from their names."""
    found = resources(t, "AWS::BedrockAgentCore::Gateway").values()
    by_name = {g["Properties"]["Name"]: g for g in found}
    assert sorted(by_name) == ["pii-token-test-gateway-entry", "pii-token-test-gateway-tools"]
    return {kind: by_name[f"pii-token-test-gateway-{kind.lower()}"] for kind in KINDS}


def logical(t: Template, kind: str, name: str) -> str:
    (found,) = [k for k, v in resources(t, kind).items() if v["Properties"].get("Name") == name]
    return found


def test_the_entry_gateway_has_no_protocol_type(t):
    """A gateway with a Runtime target must have no protocol type."""
    props = gateways(t)["Entry"]["Properties"]
    assert "ProtocolType" not in props
    assert "ProtocolConfiguration" not in props


def test_the_tools_gateway_accepts_only_mcp_2026_07_28(t):
    """Without a protocol configuration the gateway speaks only the handshake versions, and
    the agent's client probes server/discover first: HTTP 400 on every connection."""
    props = gateways(t)["Tools"]["Properties"]
    assert props["ProtocolType"] == "MCP"
    assert props["ProtocolConfiguration"] == {"Mcp": {"SupportedVersions": ["2026-07-28"]}}


def test_two_gateways_on_one_policy_engine(t):
    (engine,) = resources(t, "AWS::BedrockAgentCore::PolicyEngine")
    for gateway in gateways(t).values():
        props = gateway["Properties"]
        assert props["AuthorizerType"] == "CUSTOM_JWT"
        assert props["PolicyEngineConfiguration"] == {
            "Arn": {"Fn::GetAtt": [engine, "PolicyEngineArn"]},
            "Mode": "ENFORCE",
        }


def test_each_gateway_accepts_only_the_token_of_its_side(t):
    """The entry gateway takes the user's token, the tools gateway the exchanged one: a token
    for one side is refused by the other gateway's authorizer."""
    jwt = {k: g["Properties"]["AuthorizerConfiguration"]["CustomJWTAuthorizer"]
           for k, g in gateways(t).items()}  # fmt: skip
    assert jwt["Entry"]["AllowedAudience"] == ["https://pii-token-test.invalid/agent"]
    assert jwt["Tools"]["AllowedAudience"] == [INTERNAL]
    assert "LoginClient" in json.dumps(jwt["Entry"]["AllowedClients"])
    assert "ExchangeClient" in json.dumps(jwt["Tools"]["AllowedClients"])
    for side in jwt.values():
        assert len(side["AllowedClients"]) == 1


def test_each_interception_point_calls_the_function_of_its_direction(t):
    """Toward the agent values become tokens (tokenizer), away from it tokens become values
    (restorer); only a request carries the caller's groups."""
    expected = {
        "Entry": [("REQUEST", "TokenizerLive"), ("RESPONSE", "RestorerLive")],
        "Tools": [("REQUEST", "RestorerLive"), ("RESPONSE", "TokenizerLive")],
    }
    for kind, gateway in gateways(t).items():
        configured = gateway["Properties"]["InterceptorConfigurations"]
        found = []
        for c in configured:
            (point,) = c["InterceptionPoints"]
            (alias,) = [a for a in ("TokenizerLive", "RestorerLive")
                        if a in json.dumps(c["Interceptor"])]  # fmt: skip
            found.append((point, alias))
            # The restorer names the caller in its record: it reads the headers at both of
            # its points, the tokenizer at its request only.
            restores = (kind, point) == ("Entry", "RESPONSE")
            headers = {"PassRequestHeaders": True} if point == "REQUEST" or restores else None
            assert c.get("InputConfiguration") == headers, (kind, point)
        assert found == expected[kind]


def test_each_gateway_waits_for_its_engine_access(t):
    for kind, gateway in gateways(t).items():
        assert f"{kind}EngineAccess" in " ".join(gateway["DependsOn"])


def test_tool_targets_and_their_rules_are_on_the_tools_gateway(t):
    tools = logical(t, "AWS::BedrockAgentCore::Gateway", "pii-token-test-gateway-tools")
    targets = resources(t, "AWS::BedrockAgentCore::GatewayTarget")
    assert len(targets) == 2
    for target in targets.values():
        assert target["Properties"]["GatewayIdentifier"] == {
            "Fn::GetAtt": [tools, "GatewayIdentifier"]
        }
    policies = resources(t, "AWS::BedrockAgentCore::Policy")
    assert len(policies) == 2
    for policy in policies.values():
        assert set(targets) <= set(policy["DependsOn"])
        statement = json.dumps(policy["Properties"]["Definition"])
        assert tools in statement
        assert "gateway-entry" not in statement
    names = {p["Properties"]["Name"] for p in policies.values()}
    assert names == {"pii_token_test_allow_claims", "pii_token_test_allow_policies"}


def role_statements(t: Template, role_id: str) -> list[dict]:
    return [
        s
        for p in resources(t, "AWS::IAM::Policy").values()
        if {"Ref": role_id} in p["Properties"]["Roles"]
        for s in p["Properties"]["PolicyDocument"]["Statement"]
    ]


def test_each_gateway_has_its_own_narrow_role(t):
    roles = {r["Properties"]["RoleName"]: (k, r) for k, r in resources(t, "AWS::IAM::Role").items()}
    assert sorted(roles) == ["pii-token-test-gateway-entry", "pii-token-test-gateway-tools"]
    invoked = {}
    for name, (role_id, role) in roles.items():
        trust = role["Properties"]["AssumeRolePolicyDocument"]["Statement"][0]["Condition"]
        assert f":gateway/{name}-*" in json.dumps(trust["ArnLike"]["aws:SourceArn"])
        statements = role_statements(t, role_id)
        for statement in statements:
            assert statement["Resource"] != "*"
        (invoke,) = [s for s in statements if s["Action"] == "lambda:InvokeFunction"]
        invoked[name] = json.dumps(invoke["Resource"])
    # The entry gateway reaches no tool, the tools gateway both interceptor functions.
    assert "ToolsLive" not in invoked["pii-token-test-gateway-entry"]
    assert "ToolsLive" in invoked["pii-token-test-gateway-tools"]
    for resources_ in invoked.values():
        assert "TokenizerLive" in resources_ and "RestorerLive" in resources_


def key_statements(t: Template, kind: str) -> dict:
    role_id = logical_role(t, kind)
    return {s.get("Sid"): s for s in role_statements(t, role_id)}


def logical_role(t: Template, kind: str) -> str:
    name = f"pii-token-test-gateway-{kind.lower()}"
    (found,) = [k for k, r in resources(t, "AWS::IAM::Role").items()
                if r["Properties"]["RoleName"] == name]  # fmt: skip
    return found


@pytest.mark.parametrize("kind", KINDS)
def test_gateway_data_keys_by_context_without_via_service(t, kind):
    s = key_statements(t, kind)["DataKeys"]
    assert list(s["Condition"]) == ["StringLike"]
    context = s["Condition"]["StringLike"]
    assert list(context) == ["kms:EncryptionContext:aws:bedrock-agentcore-gateway:arn"]
    assert f":gateway/pii-token-test-gateway-{kind.lower()}-*" in json.dumps(context)


@pytest.mark.parametrize("kind", KINDS)
def test_target_data_keys_bound_to_its_own_gateway(t, kind):
    s = key_statements(t, kind)["TargetDataKeys"]
    assert s["Action"] == ["kms:Decrypt", "kms:GenerateDataKey"]
    assert list(s["Condition"]["StringEquals"]) == ["kms:EncryptionContext:accountId"]
    assert s["Condition"]["StringLike"] == {
        "kms:EncryptionContext:gatewayId": f"pii-token-test-gateway-{kind.lower()}-*"
    }


@pytest.mark.parametrize("kind", KINDS)
def test_log_delivery_data_key_bound_to_the_accounts_logs(t, kind):
    statements = key_statements(t, kind)
    s = statements["LogDeliveryDataKey"]
    assert s["Action"] == "kms:GenerateDataKey"
    assert set(s["Condition"]["StringEquals"]) == {
        "kms:EncryptionContext:SourceAccount",
        "kms:EncryptionContext:SourceArn",
    }
    assert "TargetDataKeyUnmeasured" not in statements


def test_application_logs_of_both_gateways(t):
    groups = resources(t, "AWS::Logs::LogGroup").values()
    assert len(groups) == 2
    for group in groups:
        assert group["Properties"]["RetentionInDays"] == 30
        policy = json.dumps(group["Properties"]["DataProtectionPolicy"])
        assert all(json.dumps(r["regex"])[1:-1] in policy for r in cloudwatch_identifiers())
    sources = resources(t, "AWS::Logs::DeliverySource").values()
    assert sorted(s["Properties"]["Name"] for s in sources) == [
        "pii-token-test-gateway-logs-entry",
        "pii-token-test-gateway-logs-tools",
    ]
    assert {s["Properties"]["LogType"] for s in sources} == {"APPLICATION_LOGS"}
    deliveries = resources(t, "AWS::Logs::Delivery").values()
    assert len(deliveries) == 2
    for delivery in deliveries:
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
