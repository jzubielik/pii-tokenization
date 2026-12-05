import json

import pytest
from aws_cdk.assertions import Template

from infra.app import build


@pytest.fixture(scope="module")
def app():
    return build()


def template(app, name: str) -> Template:
    return Template.from_stack(app.node.find_child(name))


def clients(t: Template) -> dict[str, dict]:
    return {
        c["Properties"]["ClientName"]: c["Properties"]
        for c in t.find_resources("AWS::Cognito::UserPoolClient").values()
    }


def test_user_pool(app):
    t = template(app, "PiiTokenUsers")
    t.has_resource_properties(
        "AWS::Cognito::UserPool",
        {
            "UserPoolName": "pii-token-users",
            "UserPoolTier": "ESSENTIALS",
            "DeletionProtection": "INACTIVE",
        },
    )
    [pool] = t.find_resources("AWS::Cognito::UserPool").values()
    assert pool["DeletionPolicy"] == "Delete"
    t.has_resource_properties("AWS::Cognito::UserPoolDomain", {"ManagedLoginVersion": 2})
    t.resource_count_is("AWS::Cognito::ManagedLoginBranding", 1)
    t.has_resource_properties("AWS::Cognito::UserPoolGroup", {"GroupName": "adjusters"})
    servers = {
        r["Properties"]["Identifier"]
        for r in t.find_resources("AWS::Cognito::UserPoolResourceServer").values()
    }
    assert servers == {"https://pii-token.invalid/agent", "https://pii-token.invalid/internal"}


def test_only_the_confidential_client_may_exchange(app):
    found = clients(template(app, "PiiTokenUsers"))
    login, exchange = found["pii-token-login"], found["pii-token-exchange"]
    assert login["GenerateSecret"] is False
    assert login["ExplicitAuthFlows"] == ["ALLOW_REFRESH_TOKEN_AUTH"]
    assert login["AllowedOAuthFlows"] == ["code"]
    assert login["CallbackURLs"] == ["http://localhost:8976/callback"]
    assert exchange["GenerateSecret"] is True
    assert exchange["ExplicitAuthFlows"] == ["ALLOW_TOKEN_EXCHANGE_IMPERSONATION"]


def test_exchange_secret_readable_only_by_tester(app):
    t = template(app, "PiiTokenUsers")
    [secret] = t.find_resources("AWS::SecretsManager::Secret").values()
    assert secret["DeletionPolicy"] == "Delete"
    assert actions(statements(t, "pii-token-tester")) == {
        "secretsmanager:GetSecretValue",
        "secretsmanager:DescribeSecret",
    }
    readers = [
        s
        for p in t.find_resources("AWS::IAM::Policy").values()
        for s in p["Properties"]["PolicyDocument"]["Statement"]
        if "secretsmanager:GetSecretValue" in json.dumps(s["Action"])
    ]
    assert len(readers) == 1


def test_secret_comes_from_the_client_attribute_without_a_helper_function(app):
    t = template(app, "PiiTokenUsers")
    [secret] = t.find_resources("AWS::SecretsManager::Secret").values()
    clients = t.find_resources(
        "AWS::Cognito::UserPoolClient", {"Properties": {"ClientName": "pii-token-exchange"}}
    )
    [client_id] = clients
    reference = json.dumps({"Fn::GetAtt": [client_id, "ClientSecret"]})
    assert reference in json.dumps(secret["Properties"]["SecretString"])
    t.resource_count_is("AWS::Lambda::Function", 0)
    for role in t.find_resources("AWS::IAM::Role").values():
        assert "ManagedPolicyArns" not in role["Properties"]


def test_vault_table(app):
    t = template(app, "PiiTokenVault")
    [table] = t.find_resources("AWS::DynamoDB::GlobalTable").values()
    props = table["Properties"]
    assert table["DeletionPolicy"] == "Delete"
    assert props["TableName"] == "pii-token-vault"
    assert props["BillingMode"] == "PAY_PER_REQUEST"
    [replica] = props["Replicas"]
    assert replica.get("DeletionProtectionEnabled", False) is False
    assert (
        replica.get("PointInTimeRecoverySpecification", {}).get("PointInTimeRecoveryEnabled", False)
        is False
    )


def test_functions(app):
    t = template(app, "PiiTokenVault")
    for name, handler in [
        ("pii-token-interceptor", "lambdas.interceptor.lambda_handler"),
        ("pii-token-tools", "lambdas.tools.lambda_handler"),
    ]:
        t.has_resource_properties(
            "AWS::Lambda::Function",
            {
                "FunctionName": name,
                "Handler": handler,
                "Runtime": "python3.13",
                "Architectures": ["arm64"],
            },
        )
        t.has_resource_properties(
            "AWS::Logs::LogGroup", {"LogGroupName": f"/aws/lambda/{name}", "RetentionInDays": 1}
        )


def statements(t: Template, role_name: str) -> list[dict]:
    roles = t.find_resources("AWS::IAM::Role", {"Properties": {"RoleName": role_name}})
    [role_id] = roles
    found = []
    for policy in t.find_resources("AWS::IAM::Policy").values():
        if {"Ref": role_id} in policy["Properties"]["Roles"]:
            found += policy["Properties"]["PolicyDocument"]["Statement"]
    return found


def actions(stmts: list[dict]) -> set[str]:
    return {
        a for s in stmts for a in ([s["Action"]] if isinstance(s["Action"], str) else s["Action"])
    }


def test_roles_are_narrow(app):
    t = template(app, "PiiTokenVault")
    interceptor = statements(t, "pii-token-interceptor")
    tools = statements(t, "pii-token-tools")
    assert actions(interceptor) == {
        "logs:CreateLogStream",
        "logs:PutLogEvents",
        "ssm:GetParameter",
        "dynamodb:PutItem",
        "dynamodb:GetItem",
        "dynamodb:BatchGetItem",
        "bedrock:ApplyGuardrail",
    }
    assert actions(tools) == {"logs:CreateLogStream", "logs:PutLogEvents"}
    for s in interceptor + tools:
        assert s["Resource"] != "*"
    roles = t.find_resources("AWS::IAM::Role").values()
    assert not [r for r in roles if "ManagedPolicyArns" in r["Properties"]]
    assert ":parameter/pii-token/hmac-key" in json.dumps(interceptor)
