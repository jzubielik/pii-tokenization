import json

import pytest
from aws_cdk.assertions import Template

from infra.app import build


@pytest.fixture(scope="module")
def app(test_context):
    return build(test_context)


def template(app, name: str) -> Template:
    return Template.from_stack(app.node.find_child(name))


def clients(t: Template) -> dict[str, dict]:
    return {
        c["Properties"]["ClientName"]: c["Properties"]
        for c in t.find_resources("AWS::Cognito::UserPoolClient").values()
    }


def test_user_pool(app):
    t = template(app, "PiiToken-test-Users")
    t.has_resource_properties(
        "AWS::Cognito::UserPool",
        {
            "UserPoolName": "pii-token-test-users",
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
    assert servers == {
        "https://pii-token-test.invalid/agent",
        "https://pii-token-test.invalid/internal",
    }


def test_only_the_confidential_client_may_exchange(app):
    found = clients(template(app, "PiiToken-test-Users"))
    login, exchange = found["pii-token-test-login"], found["pii-token-test-exchange"]
    assert login["GenerateSecret"] is False
    assert login["ExplicitAuthFlows"] == ["ALLOW_REFRESH_TOKEN_AUTH"]
    assert login["AllowedOAuthFlows"] == ["code"]
    assert login["CallbackURLs"] == ["http://localhost:8976/callback"]
    assert exchange["GenerateSecret"] is True
    assert exchange["ExplicitAuthFlows"] == ["ALLOW_TOKEN_EXCHANGE_IMPERSONATION"]


def test_exchange_secret_readable_only_by_tester(app):
    t = template(app, "PiiToken-test-Users")
    [secret] = t.find_resources("AWS::SecretsManager::Secret").values()
    assert secret["DeletionPolicy"] == "Delete"
    tester = statements(t, "pii-token-test-tester")
    assert actions(tester) == {
        "secretsmanager:GetSecretValue",
        "secretsmanager:DescribeSecret",
        "kms:Decrypt",
    }
    (decrypt,) = [s for s in tester if s["Action"] == "kms:Decrypt"]
    assert decrypt["Condition"] == {
        "StringEquals": {"kms:ViaService": "secretsmanager.us-east-2.amazonaws.com"}
    }
    readers = [
        s
        for p in t.find_resources("AWS::IAM::Policy").values()
        for s in p["Properties"]["PolicyDocument"]["Statement"]
        if "secretsmanager:GetSecretValue" in json.dumps(s["Action"])
    ]
    assert len(readers) == 1


def test_secret_comes_from_the_client_attribute_without_a_helper_function(app):
    t = template(app, "PiiToken-test-Users")
    [secret] = t.find_resources("AWS::SecretsManager::Secret").values()
    clients = t.find_resources(
        "AWS::Cognito::UserPoolClient", {"Properties": {"ClientName": "pii-token-test-exchange"}}
    )
    [client_id] = clients
    reference = json.dumps({"Fn::GetAtt": [client_id, "ClientSecret"]})
    assert reference in json.dumps(secret["Properties"]["SecretString"])
    t.resource_count_is("AWS::Lambda::Function", 0)
    for role in t.find_resources("AWS::IAM::Role").values():
        assert "ManagedPolicyArns" not in role["Properties"]


def test_vault_table(app):
    t = template(app, "PiiToken-test-Vault")
    [table] = t.find_resources("AWS::DynamoDB::GlobalTable").values()
    props = table["Properties"]
    assert table["DeletionPolicy"] == "Delete"
    assert props["TableName"] == "pii-token-test-vault"
    assert props["BillingMode"] == "PAY_PER_REQUEST"
    [replica] = props["Replicas"]
    assert replica.get("DeletionProtectionEnabled", False) is False
    assert (
        replica.get("PointInTimeRecoverySpecification", {}).get("PointInTimeRecoveryEnabled", False)
        is False
    )


def test_functions(app):
    t = template(app, "PiiToken-test-Vault")
    for name, handler in [
        ("pii-token-test-interceptor", "lambdas.interceptor.lambda_handler"),
        ("pii-token-test-tools", "lambdas.tools.lambda_handler"),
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
    t = template(app, "PiiToken-test-Vault")
    interceptor = statements(t, "pii-token-test-interceptor")
    tools = statements(t, "pii-token-test-tools")
    assert actions(interceptor) == {
        "logs:CreateLogStream",
        "logs:PutLogEvents",
        "kms:GenerateMac",
        "dynamodb:PutItem",
        "dynamodb:GetItem",
        "dynamodb:BatchGetItem",
        "bedrock:ApplyGuardrail",
        "kms:Decrypt",
        "kms:GenerateDataKey",
    }
    (guardrail,) = [s for s in interceptor if s.get("Sid") == "GuardrailKey"]
    assert set(guardrail["Condition"]["StringEquals"]) == {
        "kms:ViaService",
        "kms:EncryptionContext:aws:bedrock:guardrail-id",
    }
    for name, role in (("interceptor", interceptor), ("tools", tools)):
        (own,) = [s for s in role if s.get("Sid") == "OwnLogGroupKey"]
        assert own["Action"] == "kms:GenerateDataKey"
        assert "kms:ViaService" in own["Condition"]["StringEquals"]
        group = json.dumps(own["Condition"]["ArnEquals"]["kms:EncryptionContext:aws:logs:arn"])
        assert f':log-group:/aws/lambda/pii-token-test-{name}"' in group
    assert actions(tools) == {"logs:CreateLogStream", "logs:PutLogEvents", "kms:GenerateDataKey"}
    for s in interceptor + tools:
        assert s["Resource"] != "*"
    roles = t.find_resources("AWS::IAM::Role").values()
    assert not [r for r in roles if "ManagedPolicyArns" in r["Properties"]]

    (key_id,) = [
        k for k, v in t.find_resources("AWS::KMS::Key").items()
        if v["Properties"].get("KeySpec") == "HMAC_256"
    ]  # fmt: skip
    (mac,) = [s for s in interceptor if s["Action"] == "kms:GenerateMac"]
    assert mac["Resource"] == {"Fn::GetAtt": [key_id, "Arn"]}


def test_hmac_key_is_kms_hmac_with_shortest_deletion_window(app):
    t = template(app, "PiiToken-test-Vault")
    t.has_resource(
        "AWS::KMS::Key",
        {
            "Properties": {
                "KeySpec": "HMAC_256",
                "KeyUsage": "GENERATE_VERIFY_MAC",
                "PendingWindowInDays": 7,
            },
            "DeletionPolicy": "Delete",
        },
    )
    functions = t.find_resources("AWS::Lambda::Function").values()
    name = "pii-token-test-interceptor"
    (interceptor,) = [f for f in functions if f["Properties"]["FunctionName"] == name]
    assert "KEY_ARN" in interceptor["Properties"]["Environment"]["Variables"]


def test_vault_key_policy_names_its_users_and_no_account_delegation(app):
    t = template(app, "PiiToken-test-Vault")
    [table] = t.find_resources("AWS::DynamoDB::GlobalTable").values()
    assert table["Properties"]["SSESpecification"]["SSEType"] == "KMS"
    keys = [
        k for k in t.find_resources("AWS::KMS::Key").values()
        if k["Properties"].get("KeySpec") != "HMAC_256"
    ]  # fmt: skip
    (vault_key,) = keys
    policy = vault_key["Properties"]["KeyPolicy"]["Statement"]
    assert ":root" not in json.dumps(policy)
    via = {"kms:ViaService": "dynamodb.us-east-2.amazonaws.com"}
    by_sid = {s["Sid"]: s for s in policy}
    assert by_sid["InterceptorThroughDynamoDB"]["Condition"]["StringEquals"] == via
    assert by_sid["ExecutionRoleThroughDynamoDB"]["Condition"]["StringEquals"] == via
    assert not [a for a in by_sid["OperatorReadAndRevoke"]["Action"]
                if a in ("kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey*")]  # fmt: skip
