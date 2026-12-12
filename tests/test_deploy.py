import pytest

from infra.naming import STACK_PARTS, names
from scripts.deploy import (
    approval,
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


def deployed_in_order(monkeypatch, parts: list[str]) -> list[str]:
    import scripts.deploy as d

    class Session:
        def client(self, name):
            return Stacks({"PiiToken-prod-Keys"})

    order, synthesized = [], []
    monkeypatch.setattr(d, "environment", lambda session: ({}, env("prod", "test")))
    for name in ("need_bootstrap", "require_account_settings", "protect_agent_logs"):
        monkeypatch.setattr(d, name, lambda *args, **kwargs: "1")
    monkeypatch.setattr(d, "synth", lambda *args, **kwargs: synthesized.append(True))
    monkeypatch.setattr(d, "deploy_stack", lambda cfn, stack, *args: order.append(stack))
    d.deploy(Session(), parts)
    assert synthesized == [True]
    return order


def test_a_deploy_synthesizes_once_and_starts_with_keys_and_masking(monkeypatch):
    order = deployed_in_order(monkeypatch, ["Gateway", "Masking", "Keys", "Agent"])
    assert order == [f"PiiToken-prod-{p}" for p in ("Keys", "Masking", "Gateway", "Agent")]
