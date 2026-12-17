import json

import pytest
from aws_cdk.assertions import Template

from infra.app import build
from infra.stacks.agent import agent_policy

# Actions IAM accepts only with Resource "*" (no resource-level permissions); the Runtime's
# role states them (_agent_role), as in the execution role of the Runtime documentation.
WILDCARD_ONLY = {
    "xray:PutTraceSegments",
    "xray:PutTelemetryRecords",
    "xray:GetSamplingRules",
    "xray:GetSamplingTargets",
}


@pytest.fixture(scope="module")
def t(test_context) -> Template:
    return Template.from_stack(build(test_context).node.find_child("PiiToken-test-Agent"))


def one(t: Template, kind: str) -> dict:
    [resource] = t.find_resources(kind).values()
    return resource


def only_key(t: Template, kind: str) -> str:
    [logical] = t.find_resources(kind)
    return logical


def test_runtime_accepts_only_the_gateway_and_the_exchanged_token(t):
    props = one(t, "AWS::BedrockAgentCore::Runtime")["Properties"]
    jwt = props["AuthorizerConfiguration"]["CustomJWTAuthorizer"]
    assert jwt["AllowedAudience"] == ["https://pii-token-test.invalid/internal"]
    assert len(jwt["AllowedClients"]) == 1
    assert "Exchange" in json.dumps(jwt["AllowedClients"])
    hosting = json.dumps(jwt["AllowedWorkloadConfiguration"]["HostingEnvironments"])
    # Relayed by the entry gateway only; the agent calls tools through the tools gateway.
    assert "EntryGateway" in hosting and "GatewayArn" in hosting
    assert "ToolsGateway" not in hosting
    url = json.dumps(props["EnvironmentVariables"]["GATEWAY_URL"])
    assert "ToolsGateway" in url and "EntryGateway" not in url
    assert props["RequestHeaderConfiguration"]["RequestHeaderAllowlist"] == ["Authorization"]
    code = props["AgentRuntimeArtifact"]["CodeConfiguration"]
    assert code["EntryPoint"] == ["opentelemetry-instrument", "main.py"]
    assert code["Runtime"] == "PYTHON_3_14"
    assert "cdk-piitoken-assets" in json.dumps(code)
    assert props["LifecycleConfiguration"]["IdleRuntimeSessionTimeout"] == 60
    assert props["EnvironmentVariables"]["UNIFIED_TRACES_DESTINATION_ENABLED"] == "true"


def test_runtime_exports_no_metrics_and_may_not_write_any(t):
    variables = one(t, "AWS::BedrockAgentCore::Runtime")["Properties"]["EnvironmentVariables"]
    assert variables["OTEL_METRICS_EXPORTER"] == "none"
    assert "cloudwatch:PutMetricData" not in json.dumps(t.find_resources("AWS::IAM::Policy"))


def test_runtime_is_created_after_its_role_policy(t):
    """AgentCore sets up the agent's log group and the X-Ray delivery of spans into it while it
    creates the Runtime; without the policy then, it skips them and spans go to aws/spans
    (measured 2026-12-11)."""
    [policy] = [k for k in t.find_resources("AWS::IAM::Policy") if k.startswith("AgentPolicy")]
    assert policy in one(t, "AWS::BedrockAgentCore::Runtime")["DependsOn"]


def test_the_probe_role_may_call_only_the_agents_model(t):
    [policy] = [
        r for k, r in t.find_resources("AWS::IAM::Policy").items() if k.startswith("ProbeModel")
    ]
    props = policy["Properties"]
    assert "ProbeRole" in json.dumps(props["Roles"])
    actions = [s["Action"] for s in props["PolicyDocument"]["Statement"]]
    invoke = ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"]
    # The application and geographic profiles, and the model in each destination Region only
    # through them.
    assert actions == [invoke, invoke]
    resources = json.dumps([s["Resource"] for s in props["PolicyDocument"]["Statement"]])
    assert '"*"' not in resources


def test_agent_target_exchanges_the_token(t):
    target = one(t, "AWS::BedrockAgentCore::GatewayTarget")
    [credential] = target["Properties"]["CredentialProviderConfigurations"]
    oauth = credential["CredentialProvider"]["OauthCredentialProvider"]
    assert credential["CredentialProviderType"] == "OAUTH"
    assert oauth["GrantType"] == "TOKEN_EXCHANGE"
    assert oauth["CustomParameters"] == {
        "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
        "audience": "https://pii-token-test.invalid/internal",
    }
    [access] = [k for k in t.find_resources("AWS::IAM::Policy") if k.startswith("GatewayAgent")]
    assert access in target["DependsOn"]


def test_agent_rule_waits_for_the_target(t):
    rule = one(t, "AWS::BedrockAgentCore::Policy")
    assert rule["DependsOn"] == ["AgentTarget"]


def test_agent_rule_requires_group_login_audience_and_client():
    rule = agent_policy("arn:gw", "login-id", "https://pii-token-test.invalid/agent")
    assert 'action == AgentCore::Action::"Agent___POST:/invocations"' in rule
    assert 'getTag("aud") == "https://pii-token-test.invalid/agent"' in rule
    assert 'getTag("client_id") == "login-id"' in rule
    assert 'like "*\\"adjusters\\"*"' in rule


def test_policies_use_specific_resources(t):
    for policy in t.find_resources("AWS::IAM::Policy").values():
        for statement in policy["Properties"]["PolicyDocument"]["Statement"]:
            if statement["Resource"] == "*":
                listed = statement["Action"]
                actions = {listed} if isinstance(listed, str) else set(listed)
                assert actions <= WILDCARD_ONLY, actions


def test_readers(t):
    roles = {
        r["Properties"].get("RoleName"): k for k, r in t.find_resources("AWS::IAM::Role").items()
    }
    statements = {
        name: [
            s
            for p in t.find_resources("AWS::IAM::Policy").values()
            if {"Ref": roles[name]} in p["Properties"]["Roles"]
            for s in p["Properties"]["PolicyDocument"]["Statement"]
        ]
        for name in (
            "pii-token-test-developer",
            "pii-token-test-gw-operator",
            "pii-token-test-auditor",
        )
    }
    unmask = {n for n, ss in statements.items() if "logs:Unmask" in json.dumps(ss)}
    assert unmask == {"pii-token-test-auditor"}
    assert "bedrock-agentcore:ListEvents" in json.dumps(statements["pii-token-test-developer"])
    assert "regex-probe" not in json.dumps(statements["pii-token-test-gw-operator"])
    # The audit record, the log groups of the two interceptor functions: the auditor only.
    for reader in ("gw-operator", "auditor", "developer"):
        text = json.dumps(statements[f"pii-token-test-{reader}"])
        for function in ("tokenizer", "restorer"):
            group = f"log-group:/aws/lambda/pii-token-test-{function}:*"
            assert (group in text) is (reader == "auditor"), (reader, function)
    # The application logs of both gateways, imported from the Gateway stack.
    for reader, reads in (("gw-operator", True), ("auditor", True), ("developer", False)):
        text = json.dumps(statements[f"pii-token-test-{reader}"])
        for kind in ("Entry", "Tools"):
            assert (f"PiiToken-test-Gateway-{kind}GatewayLogGroup" in text) is reads, reader


def test_each_reader_role_trusts_only_its_own_principals(t):
    trusted = {}
    for role in t.find_resources("AWS::IAM::Role").values():
        name = role["Properties"].get("RoleName", "")
        if name.removeprefix("pii-token-test-") in ("developer", "gw-operator", "auditor"):
            [statement] = role["Properties"]["AssumeRolePolicyDocument"]["Statement"]
            assert statement["Action"] == "sts:AssumeRole"
            assert "root" in json.dumps(statement["Principal"])
            trusted[name] = statement["Condition"]
    assert trusted == {
        "pii-token-test-developer": {
            "ArnLike": {"aws:PrincipalArn": ["arn:aws:iam::123456789012:role/team/developers-*"]}
        },
        "pii-token-test-gw-operator": {
            "ArnLike": {"aws:PrincipalArn": ["arn:aws:iam::123456789012:role/team/operators"]}
        },
        "pii-token-test-auditor": {
            "ArnLike": {
                "aws:PrincipalArn": [
                    "arn:aws:iam::123456789012:role/team/auditor",
                    "arn:aws:iam::123456789012:user/audit",
                ]
            }
        },
    }


@pytest.mark.parametrize(
    ("principals", "message"),
    [
        ({"developer": ["arn:aws:iam::123456789012:role/a"]}, "GW_OPERATOR_PRINCIPALS"),
        ({"developer": [], "gw-operator": ["x"], "auditor": ["x"]}, "DEVELOPER_PRINCIPALS"),
        (
            {
                "developer": ["arn:aws:iam::123456789012:role/a"],
                "gw-operator": ["arn:aws:iam::123456789012:role/a"],
                "auditor": ["arn:aws:iam::123456789012:root"],
            },
            "AUDITOR_PRINCIPALS",
        ),
        (
            {
                "developer": ["arn:aws:iam::999999999999:role/a"],
                "gw-operator": ["arn:aws:iam::123456789012:role/a"],
                "auditor": ["arn:aws:iam::123456789012:role/a"],
            },
            "DEVELOPER_PRINCIPALS",
        ),
    ],
)
def test_reader_principals_must_name_roles_or_users_of_the_account(
    test_context, principals, message
):
    with pytest.raises(ValueError, match=message):
        build({**test_context, "readerPrincipals": json.dumps(principals)})


def test_invocation_log_is_not_an_environment_resource(t):
    assert not t.find_resources("AWS::Logs::LogGroup")
    auditor = json.dumps(t.find_resources("AWS::IAM::Policy"))
    assert "log-group:/pii-token/bedrock-invocations" in auditor


def test_alarm(t):
    alarm = one(t, "AWS::CloudWatch::Alarm")["Properties"]
    assert alarm["MetricName"] == "LogEventsWithFindings"
    assert "Alerts" in json.dumps(alarm["AlarmActions"])


@pytest.mark.parametrize("name", ["AgentPolicy", "ProbeModelPolicy"])
def test_model_access_follows_the_route(t, name):
    statements = [
        s
        for k, p in t.find_resources("AWS::IAM::Policy").items()
        if k.startswith(name)
        for s in p["Properties"]["PolicyDocument"]["Statement"]
        if "bedrock:InvokeModel" in json.dumps(s["Action"])
    ]
    application = {"Fn::GetAtt": [only_key(t, "AWS::Bedrock::ApplicationInferenceProfile"),
                                  "InferenceProfileArn"]}  # fmt: skip
    profile = [
        s for s in statements if "inference-profile/us.test-model" in json.dumps(s["Resource"])
        and "foundation-model" not in json.dumps(s["Resource"])
    ]  # fmt: skip
    models = [s for s in statements if "foundation-model/test-model" in json.dumps(s["Resource"])]
    assert len(profile) == 1 and "Condition" not in profile[0]
    assert application in profile[0]["Resource"]
    [model] = models
    assert len(model["Resource"]) == 3
    assert application in model["Condition"]["StringEquals"]["bedrock:InferenceProfileArn"]
    runtime = one(t, "AWS::BedrockAgentCore::Runtime")["Properties"]
    assert runtime["EnvironmentVariables"]["MODEL_ID"] == application


def test_the_model_profile_copies_the_route_and_carries_the_project_tag(t):
    profile = one(t, "AWS::Bedrock::ApplicationInferenceProfile")["Properties"]
    assert profile["InferenceProfileName"] == "pii-token-test-model"
    assert profile["ModelSource"]["CopyFrom"].endswith("inference-profile/us.test-model")
    assert {"Key": "project", "Value": "pii-tokenization"} in profile["Tags"]
    outputs = t.to_json()["Outputs"]
    assert outputs["ModelId"]["Value"] == "us.test-model"
    assert "InferenceProfileArn" in json.dumps(outputs["ModelProfileArn"]["Value"])


def test_every_kms_statement_of_the_agent_stack_has_a_condition(t):
    found = []
    for r in t.find_resources("AWS::IAM::Policy").values():
        for s in r["Properties"]["PolicyDocument"]["Statement"]:
            names = s["Action"] if isinstance(s["Action"], list) else [s["Action"]]
            if any(a.startswith("kms:") for a in names):
                found.append(s)
    assert found and all(s.get("Condition") for s in found)


def kms_statements(t: Template) -> list[dict]:
    return [
        s
        for r in t.find_resources("AWS::IAM::Policy").values()
        for s in r["Properties"]["PolicyDocument"]["Statement"]
        if s.get("Sid") in {"MemoryKey", "OwnLogGroupKey"}
    ]


def test_no_kms_statement_is_account_only(t):
    for r in t.find_resources("AWS::IAM::Policy").values():
        assert "kms:CallerAccount" not in json.dumps(r)


def test_runtime_and_developer_keys_follow_the_measured_context(t):
    by_sid: dict[str, list[dict]] = {}
    for s in kms_statements(t):
        by_sid.setdefault(s["Sid"], []).append(s)
    assert len(by_sid["MemoryKey"]) == 2  # Runtime, developer
    for s in by_sid["MemoryKey"]:
        assert s["Action"] == "kms:Decrypt"
        assert "kms:EncryptionContext:branchKeyId" in s["Condition"]["StringEquals"]
    [own] = by_sid["OwnLogGroupKey"]
    assert "/aws/bedrock-agentcore/runtimes/pii_token_test_agent-*" in json.dumps(
        own["Condition"]["ArnLike"]
    )


def test_memory_is_retained(t):
    [memory] = t.find_resources("AWS::BedrockAgentCore::Memory").values()
    assert memory["DeletionPolicy"] == "Retain"
    assert memory["UpdateReplacePolicy"] == "Retain"


def test_memory_has_no_service_role_and_uses_the_memory_key_of_the_keys_stack(t):
    [memory] = t.find_resources("AWS::BedrockAgentCore::Memory").values()
    props = memory["Properties"]
    assert "MemoryExecutionRoleArn" not in props
    imported = props["EncryptionKeyArn"]["Fn::ImportValue"]
    assert imported.startswith("PiiToken-test-Keys:") and "MemoryKey" in imported
    assert props["EventExpiryDuration"] == 7
    roles = t.find_resources("AWS::IAM::Role").values()
    assert not [r for r in roles if "MemoryServiceRole" in json.dumps(r)]


def test_the_runtime_role_reads_and_writes_the_events_of_its_memory_only(t):
    """What the session manager calls for a conversation: ListEvents when the agent starts,
    CreateEvent for each message."""
    found = [
        s
        for policy in t.find_resources("AWS::IAM::Policy").values()
        if "AgentPolicy" in policy["Properties"]["PolicyName"]
        for s in policy["Properties"]["PolicyDocument"]["Statement"]
        if any(a.startswith("bedrock-agentcore:") and "Event" in a for a in _actions(s))
    ]
    assert len(found) == 1
    assert sorted(_actions(found[0])) == [
        "bedrock-agentcore:CreateEvent",
        "bedrock-agentcore:ListEvents",
    ]
    assert found[0]["Resource"] == {"Fn::GetAtt": ["Memory", "MemoryArn"]}


def _actions(statement: dict) -> list[str]:
    action = statement["Action"]
    return [action] if isinstance(action, str) else action
