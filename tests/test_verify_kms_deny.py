from scripts.verify_kms_deny import cases, context_entries, decide, failures, key_tags

GROUP = "arn:aws:logs:r:1:log-group:/aws/bedrock-agentcore/runtimes/a-x-DEFAULT"


def test_every_case_without_a_service_is_denied():
    for c in cases("r", "m", "g", GROUP):
        if "kms:ViaService" not in c["context"]:
            assert c["allowed"] is False


def test_allowed_cases_are_the_measured_ones():
    allowed = {c["name"] for c in cases("r", "m", "g", GROUP) if c["allowed"]}
    assert allowed == {
        "Decrypt via AgentCore, own Memory",
        "Decrypt via Bedrock, own guardrail",
        "GenerateDataKey via Logs, own log group",
    }


def test_other_log_group_differs_from_own():
    [other] = [c for c in cases("r", "m", "g", GROUP) if c["name"].endswith("other log group")]
    assert other["context"]["kms:EncryptionContext:aws:logs:arn"] != GROUP


def test_context_entries_are_strings():
    assert context_entries({"k": "v"}) == [
        {"ContextKeyName": "k", "ContextKeyValues": ["v"], "ContextKeyType": "string"}
    ]


def test_key_tags_become_resource_tag_context():
    assert key_tags([{"TagKey": "env", "TagValue": "dev"}]) == {"aws:ResourceTag/env": "dev"}


def test_decision_and_failures():
    result = decide(
        {
            "EvalDecision": "implicitDeny",
            "MatchedStatements": [],
            "PermissionsBoundaryDecisionDetail": {"AllowedByPermissionsBoundary": True},
        }
    )
    assert result == {"decision": "implicitDeny", "matched": [], "boundaryAllows": True}
    assert failures([{"name": "a", "allowed": False, **result}]) == []
    assert failures([{"name": "b", "allowed": True, **result}]) == [
        "b: implicitDeny, expected allowed"
    ]


def test_memory_cases_are_decided_on_the_memory_key_and_the_others_on_the_project_key():
    for c in cases("r", "m", "g", GROUP):
        memory = "kms:EncryptionContext:branchKeyId" in c["context"]
        assert c["key"] == ("memory" if memory else "project"), c["name"]
