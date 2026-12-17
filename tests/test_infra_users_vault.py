import importlib
import json

import pytest
from aws_cdk.assertions import Match, Template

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
        },
    )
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


def table_named(t: Template, name: str) -> dict:
    (table,) = t.find_resources(
        "AWS::DynamoDB::GlobalTable", {"Properties": {"TableName": name}}
    ).values()
    return table


def vault_table(t: Template) -> dict:
    return table_named(t, "pii-token-test-vault")


def test_vault_table(app):
    t = template(app, "PiiToken-test-Vault")
    table = vault_table(t)
    props = table["Properties"]
    assert props["TableName"] == "pii-token-test-vault"
    assert props["BillingMode"] == "PAY_PER_REQUEST"
    [replica] = props["Replicas"]


HANDLERS = [
    ("pii-token-test-tokenizer", "lambdas.interceptor.tokenizer_handler"),
    ("pii-token-test-restorer", "lambdas.interceptor.restorer_handler"),
    ("pii-token-test-tools", "lambdas.tools.lambda_handler"),
]


def function(t: Template, name: str) -> dict:
    functions = t.find_resources("AWS::Lambda::Function").values()
    (found,) = [f for f in functions if f["Properties"]["FunctionName"] == name]
    return found


def test_each_handler_names_a_function_of_its_module(app):
    t = template(app, "PiiToken-test-Vault")
    for name, _ in HANDLERS:
        module, attribute = function(t, name)["Properties"]["Handler"].rsplit(".", 1)
        assert callable(getattr(importlib.import_module(module), attribute)), name


def test_functions(app):
    t = template(app, "PiiToken-test-Vault")
    assert len(t.find_resources("AWS::Lambda::Function")) == len(HANDLERS)
    for name, handler in HANDLERS:
        t.has_resource_properties(
            "AWS::Lambda::Function",
            {
                "FunctionName": name,
                "Handler": handler,
                "Runtime": "python3.14",
                "Architectures": ["arm64"],
            },
        )
        t.has_resource_properties(
            "AWS::Logs::LogGroup",
            {
                "LogGroupName": f"/aws/lambda/{name}",
                "RetentionInDays": 30,
                # The functions log no values; the mask covers a value that gets in anyway.
                "DataProtectionPolicy": Match.object_like({"Name": "pii-token"}),
            },
        )


def statements(t: Template, role_name: str) -> list[dict]:
    """Statements of the policies attached to the role: by Ref when the stack creates the role,
    by name when it imports it (the tokenizer, restorer and eraser
    roles of the Keys stack)."""
    roles = t.find_resources("AWS::IAM::Role", {"Properties": {"RoleName": role_name}})
    refs = [{"Ref": role_id} for role_id in roles] + [role_name]
    found = []
    for policy in t.find_resources("AWS::IAM::Policy").values():
        if any(r in policy["Properties"]["Roles"] for r in refs):
            found += policy["Properties"]["PolicyDocument"]["Statement"]
    return found


def actions(stmts: list[dict]) -> set[str]:
    return {
        a for s in stmts for a in ([s["Action"]] if isinstance(s["Action"], str) else s["Action"])
    }


LOGS = {"logs:CreateLogStream", "logs:PutLogEvents", "kms:GenerateDataKey"}


def vault_statements(role: list[dict]) -> list[dict]:
    return [s for s in role if any(a.startswith("dynamodb:") for a in actions([s]))]


def test_roles_are_narrow(app):
    t = template(app, "PiiToken-test-Vault")
    tokenizer = statements(t, "pii-token-test-tokenizer")
    restorer = statements(t, "pii-token-test-restorer")
    tools = statements(t, "pii-token-test-tools")
    assert actions(tokenizer) == LOGS | {
        "dynamodb:PutItem",
        "dynamodb:GetItem",
        "bedrock:InvokeGuardrailChecks",
    }
    assert actions(restorer) == LOGS | {"dynamodb:BatchGetItem"}
    assert actions(tools) == LOGS
    # The one statement without a resource: the action has none (ADR 0010).
    (checks,) = [s for s in tokenizer if s["Resource"] == "*"]
    assert checks["Action"] == "bedrock:InvokeGuardrailChecks"
    for name, role in (("tokenizer", tokenizer), ("restorer", restorer), ("tools", tools)):
        (own,) = [s for s in role if s.get("Sid") == "OwnLogGroupKey"]
        assert own["Action"] == "kms:GenerateDataKey"
        assert "kms:ViaService" in own["Condition"]["StringEquals"]
        group = json.dumps(own["Condition"]["ArnEquals"]["kms:EncryptionContext:aws:logs:arn"])
        assert f':log-group:/aws/lambda/pii-token-test-{name}"' in group
    for s in [s for s in tokenizer if s is not checks] + restorer + tools:
        assert s["Resource"] != "*"
    roles = t.find_resources("AWS::IAM::Role").values()
    assert not [r for r in roles if "ManagedPolicyArns" in r["Properties"]]
    for role in (tokenizer, restorer):
        assert "kms:GenerateMac" not in actions(role), "granted by the HMAC key's policy"


def test_the_tokenizer_reads_only_the_index_and_the_restorer_only_tokens(app):
    """dynamodb:LeadingKeys needs ForAllValues, which holds for a request without keys: the Null
    condition refuses one (DynamoDB guide, "Specifying conditions")."""
    t = template(app, "PiiToken-test-Vault")
    present = {"Null": {"dynamodb:LeadingKeys": "false"}}
    tokenizer = vault_statements(statements(t, "pii-token-test-tokenizer"))
    (read,) = [s for s in tokenizer if "dynamodb:GetItem" in actions([s])]
    assert actions([read]) == {"dynamodb:GetItem"}
    assert read["Condition"] == {
        "ForAllValues:StringLike": {"dynamodb:LeadingKeys": "mac:*"},
        **present,
    }
    (write,) = [s for s in tokenizer if s is not read]
    # One transaction writes the token and its index entry, each authorized as a PutItem. A put
    # can return the item it replaces, or the item a failed condition found: only without that
    # does the restorer alone read a value (DynamoDB Developer Guide, "Using IAM with DynamoDB
    # transactions", example 4).
    assert actions([write]) == {"dynamodb:PutItem"}
    assert write["Condition"] == {"StringEqualsIfExists": {"dynamodb:ReturnValues": "NONE"}}
    (restore,) = vault_statements(statements(t, "pii-token-test-restorer"))
    assert actions([restore]) == {"dynamodb:BatchGetItem"}
    assert restore["Condition"] == {
        "ForAllValues:StringNotLike": {"dynamodb:LeadingKeys": "mac:*"},
        **present,
    }


def test_the_eraser_finds_by_the_index_and_deletes_but_reads_no_value(app):
    t = template(app, "PiiToken-test-Vault")
    vault_arn = {"Fn::GetAtt": [next(iter(t.find_resources(
        "AWS::DynamoDB::GlobalTable", {"Properties": {"TableName": "pii-token-test-vault"}}
    ))), "Arn"]}  # fmt: skip
    eraser = [s for s in statements(t, "pii-token-test-eraser") if s["Resource"] == vault_arn]
    (find,) = [s for s in eraser if "dynamodb:GetItem" in actions([s])]
    assert actions([find]) == {"dynamodb:GetItem"}
    assert find["Condition"] == {
        "ForAllValues:StringLike": {"dynamodb:LeadingKeys": "mac:*"},
        "Null": {"dynamodb:LeadingKeys": "false"},
    }
    (delete,) = [s for s in eraser if s is not find]
    # One transaction deletes the index entry and every token of the value. A delete can return
    # the item it deletes, or the item a failed condition found: only without that is the role
    # unable to read a value (DynamoDB Developer Guide, "Using IAM with DynamoDB transactions").
    assert actions([delete]) == {"dynamodb:DeleteItem"}
    assert delete["Condition"] == {"StringEqualsIfExists": {"dynamodb:ReturnValues": "NONE"}}
    assert actions(statements(t, "pii-token-test-eraser")) == {
        "dynamodb:GetItem",
        "dynamodb:DeleteItem",
        "dynamodb:PutItem",
        "dynamodb:Scan",
    }


def test_the_register_of_erasures_is_written_and_read_by_the_eraser_only(app):
    t = template(app, "PiiToken-test-Vault")
    (register_id,) = t.find_resources(
        "AWS::DynamoDB::GlobalTable", {"Properties": {"TableName": "pii-token-test-erasures"}}
    )
    register_arn = {"Fn::GetAtt": [register_id, "Arn"]}
    reaching = {
        role: [s for s in statements(t, role) if s["Resource"] == register_arn]
        for role in ("pii-token-test-eraser", "pii-token-test-tokenizer", "pii-token-test-restorer")
    }
    (eraser,) = reaching["pii-token-test-eraser"]
    # PutItem records an erasure, Scan reads the register for make erase-replay; no DeleteItem:
    # entries leave by TTL only.
    assert actions([eraser]) == {"dynamodb:PutItem", "dynamodb:Scan"}
    assert reaching["pii-token-test-tokenizer"] == reaching["pii-token-test-restorer"] == []


def test_the_register_of_erasures_outlives_a_restore_of_the_vault(app):
    t = template(app, "PiiToken-test-Vault")
    register = table_named(t, "pii-token-test-erasures")
    props = register["Properties"]
    assert props["KeySchema"] == [{"AttributeName": "index", "KeyType": "HASH"}]
    assert props["TimeToLiveSpecification"] == {"AttributeName": "expiresAt", "Enabled": True}
    assert {k: register.get(k) for k in RETAIN} == RETAIN
    replica = props["Replicas"][0]
    assert replica["DeletionProtectionEnabled"] is True
    assert replica["PointInTimeRecoverySpecification"]["PointInTimeRecoveryEnabled"] is True
    assert imported_from_keys(replica["SSESpecification"]["KMSMasterKeyId"], "VaultKey")


def imported_from_keys(value: dict, construct_id: str) -> bool:
    name = value["Fn::ImportValue"]
    return name.startswith("PiiToken-test-Keys:") and construct_id in name


def variables(t: Template, name: str) -> dict:
    return function(t, name)["Properties"]["Environment"]["Variables"]


def test_only_the_tokenizer_gets_the_hmac_key_and_no_function_a_guardrail(app):
    t = template(app, "PiiToken-test-Vault")
    tokenizer = variables(t, "pii-token-test-tokenizer")
    assert imported_from_keys(tokenizer["KEY_ARN"], "HmacKey")
    assert not {"GUARDRAIL_ID", "GUARDRAIL_VERSION"} & set(tokenizer)
    assert set(variables(t, "pii-token-test-restorer")) == {"VAULT_TABLE", "REQUIRED_GROUP"}


def test_both_interceptor_functions_know_the_group_that_may_ask(app):
    t = template(app, "PiiToken-test-Vault")
    for name in ("pii-token-test-tokenizer", "pii-token-test-restorer"):
        assert variables(t, name)["REQUIRED_GROUP"] == "adjusters"


def test_vault_stack_creates_no_key_and_not_the_interceptor_roles(app):
    t = template(app, "PiiToken-test-Vault")
    assert not t.find_resources("AWS::KMS::Key")
    names = [r["Properties"].get("RoleName") for r in t.find_resources("AWS::IAM::Role").values()]
    assert not {"pii-token-test-tokenizer", "pii-token-test-restorer"} & set(names)


def test_table_uses_the_vault_key_of_the_keys_stack(app):
    t = template(app, "PiiToken-test-Vault")
    table = vault_table(t)
    sse = table["Properties"]["SSESpecification"]
    assert sse["SSEType"] == "KMS"
    key = table["Properties"]["Replicas"][0]["SSESpecification"]["KMSMasterKeyId"]
    assert imported_from_keys(key, "VaultKey")


def test_interceptor_functions_run_with_the_keys_stack_roles(app):
    t = template(app, "PiiToken-test-Vault")
    policies = t.find_resources("AWS::IAM::Policy").values()
    for name in ("pii-token-test-tokenizer", "pii-token-test-restorer"):
        assert f"role/pii-token/{name}" in json.dumps(function(t, name)["Properties"]["Role"])
        attached = [p for p in policies if p["Properties"].get("Roles") == [name]]
        assert attached, f"the permissions of {name} stay in the Vault stack"


RETAIN = {"DeletionPolicy": "Retain", "UpdateReplacePolicy": "Retain"}


def test_table_is_retained_protected_and_recoverable(app):
    t = template(app, "PiiToken-test-Vault")
    table = vault_table(t)
    assert {k: table.get(k) for k in RETAIN} == RETAIN
    assert table["Properties"]["Replicas"][0]["DeletionProtectionEnabled"] is True
    pitr = table["Properties"]["Replicas"][0]["PointInTimeRecoverySpecification"]
    assert pitr["PointInTimeRecoveryEnabled"] is True


def test_user_pool_is_retained_and_protected(app):
    t = template(app, "PiiToken-test-Users")
    [pool] = t.find_resources("AWS::Cognito::UserPool").values()
    assert {k: pool.get(k) for k in RETAIN} == RETAIN
    assert pool["Properties"]["DeletionProtection"] == "ACTIVE"


def test_group_is_retained_with_its_members(app):
    t = template(app, "PiiToken-test-Users")
    [group] = t.find_resources("AWS::Cognito::UserPoolGroup").values()
    assert {k: group.get(k) for k in RETAIN} == RETAIN


def test_every_function_deploys_through_an_alias_with_codedeploy_and_rollback(app):
    t = template(app, "PiiToken-test-Vault")
    aliases = t.find_resources("AWS::Lambda::Alias")
    assert [a["Properties"]["Name"] for a in aliases.values()] == ["live"] * len(HANDLERS)
    for alias in aliases.values():
        assert "CodeDeployLambdaAliasUpdate" in alias["UpdatePolicy"]
    groups = t.find_resources("AWS::CodeDeploy::DeploymentGroup").values()
    assert len(groups) == len(HANDLERS)
    for g in groups:
        props = g["Properties"]
        assert props["DeploymentConfigName"] == "CodeDeployDefault.LambdaAllAtOnce"
        assert props["AlarmConfiguration"]["Enabled"] is True
        assert "DEPLOYMENT_STOP_ON_ALARM" in props["AutoRollbackConfiguration"]["Events"]
    # An interceptor function reports its own failure as an outcome, not as an error.
    assert sorted(len(g["Properties"]["AlarmConfiguration"]["Alarms"]) for g in groups) == [1, 2, 2]
    deploying = [a for a in t.find_resources("AWS::CloudWatch::Alarm").values()
                 if a["Properties"].get("MetricName") == "Errors"]  # fmt: skip
    assert sorted(a["Properties"]["AlarmName"] for a in deploying) == [
        "pii-token-test-restorer-errors",
        "pii-token-test-tokenizer-errors",
        "pii-token-test-tools-errors",
    ]


def test_gateway_calls_the_live_aliases(app):
    vault = template(app, "PiiToken-test-Vault")
    aliases = vault.find_resources("AWS::Lambda::Alias")
    t = template(app, "PiiToken-test-Gateway")
    gateways = t.find_resources("AWS::BedrockAgentCore::Gateway").values()
    configured = json.dumps([g["Properties"]["InterceptorConfigurations"] for g in gateways])
    assert sum(f"ExportsOutputRef{logical}" in configured for logical in aliases) == 2
    targets = json.dumps(t.find_resources("AWS::BedrockAgentCore::GatewayTarget"))
    assert sum(f"ExportsOutputRef{logical}" in targets for logical in aliases) == 1
