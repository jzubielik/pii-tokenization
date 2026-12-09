import pytest

from infra.naming import STACK_PARTS, names
from scripts.deploy import (
    approval,
    old_guardrail_versions,
    parts_to_deploy,
    pipeline_parts,
    replaced_data,
)


class Stacks:
    def __init__(self, existing: set[str]):
        self.existing = existing

    def describe_stacks(self, StackName):
        from botocore.exceptions import ClientError

        if StackName not in self.existing:
            raise ClientError({"Error": {"Message": "does not exist"}}, "DescribeStacks")
        return {"Stacks": [{"StackStatus": "CREATE_COMPLETE"}]}


def env(name: str, stage: str = "test"):
    return names(name, "111122223333", "us-east-2", "abcdef12", stage)


def test_test_stage_pipeline_deploys_every_part():
    assert pipeline_parts(Stacks(set()), env("pr-1"), list(STACK_PARTS)) == list(STACK_PARTS)


def test_prod_stage_leaves_the_keys_to_the_key_administrator():
    cfn = Stacks({"PiiToken-prod-Keys"})
    assert pipeline_parts(cfn, env("prod", "prod"), list(STACK_PARTS)) == list(STACK_PARTS[1:])


def test_prod_stage_without_the_key_stack_stops():
    with pytest.raises(SystemExit, match="make keys"):
        pipeline_parts(Stacks(set()), env("prod", "prod"), list(STACK_PARTS))


def test_keeps_the_three_newest_versions_and_ignores_draft():
    versions = ["DRAFT", "1", "2", "10", "3", "4"]
    assert old_guardrail_versions(versions, current="10") == ["1", "2"]


def test_nothing_to_delete_within_the_kept_count():
    assert old_guardrail_versions(["DRAFT", "1", "2", "3"], current="3") == []


def test_deletes_nothing_when_the_current_version_would_go():
    assert old_guardrail_versions(["1", "2", "3", "4", "5"], current="1") == []


def test_approval_defaults_to_asking_before_iam_changes():
    assert approval("") == "broadening"


def test_approval_never_is_passed_through():
    assert approval("never") == "never"


def test_unknown_approval_is_refused():
    with pytest.raises(SystemExit):
        approval("no")


def test_without_stack_every_stack_in_plan_order():
    assert parts_to_deploy("") == ["Keys", "Masking", "Users", "Vault", "Gateway", "Agent"]


def test_stack_selects_one():
    assert parts_to_deploy("Vault") == ["Vault"]


def test_unknown_stack_is_refused():
    with pytest.raises(SystemExit):
        parts_to_deploy("Vaults")


def change(logical: str, kind: str, action: str, replacement: str | None = None) -> dict:
    resource = {"LogicalResourceId": logical, "ResourceType": kind, "Action": action}
    if replacement is not None:
        resource["Replacement"] = replacement
    return {"Type": "Resource", "ResourceChange": resource}


def test_replacing_a_data_resource_is_refused():
    changes = [
        change("Vault", "AWS::DynamoDB::GlobalTable", "Modify", "True"),
        change("HmacKey", "AWS::KMS::Key", "Modify", "Conditional"),
        change("Pool", "AWS::Cognito::UserPool", "Modify", "False"),
        change("Interceptor", "AWS::Lambda::Function", "Modify", "True"),
        change("Memory", "AWS::BedrockAgentCore::Memory", "Add"),
    ]
    assert replaced_data(changes) == [
        "Vault (AWS::DynamoDB::GlobalTable, Replacement True)",
        "HmacKey (AWS::KMS::Key, Replacement Conditional)",
    ]


def test_removing_a_data_resource_is_refused():
    changes = [change("Memory", "AWS::BedrockAgentCore::Memory", "Remove")]
    assert replaced_data(changes) == ["Memory (AWS::BedrockAgentCore::Memory, Remove)"]


def test_other_changes_pass():
    assert replaced_data([change("Interceptor", "AWS::Lambda::Function", "Modify", "True")]) == []


def test_replacing_the_group_is_refused():
    changes = [change("Adjusters", "AWS::Cognito::UserPoolGroup", "Modify", "True")]
    assert replaced_data(changes) == ["Adjusters (AWS::Cognito::UserPoolGroup, Replacement True)"]


def deploy_recording_cleanup(monkeypatch, stage: str, parts: list[str]) -> list[bool]:
    import scripts.deploy as d

    class Session:
        def client(self, name):
            return Stacks({"PiiToken-prod-Keys"})

    cleaned = []
    monkeypatch.setattr(d, "environment", lambda session: ({}, env("prod", stage)))
    for name in ("need_bootstrap", "require_account_settings", "synth", "deploy_stack",
                 "protect_agent_logs", "guardrail_version"):  # fmt: skip
        monkeypatch.setattr(d, name, lambda *args, **kwargs: "1")
    monkeypatch.setattr(d, "delete_old_guardrail_versions", lambda *args: cleaned.append(True))
    d.deploy(Session(), parts)
    return cleaned


@pytest.mark.parametrize("stage", ["test", "prod"])
def test_a_full_deploy_deletes_old_guardrail_versions_in_every_release_stage(monkeypatch, stage):
    assert deploy_recording_cleanup(monkeypatch, stage, list(STACK_PARTS)) == [True]


def test_a_single_stack_deploy_keeps_old_guardrail_versions(monkeypatch):
    assert deploy_recording_cleanup(monkeypatch, "prod", ["Gateway"]) == []
