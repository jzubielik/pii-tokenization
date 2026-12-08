import pytest

from scripts.deploy import (
    approval,
    key_admin,
    old_guardrail_versions,
    parts_to_deploy,
    replaced_data,
)

ADMIN = "arn:aws:iam::1:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_abc"


def test_the_creator_becomes_the_key_admin():
    assert key_admin(None, "AWSReservedSSO_Admin_abc", lambda: ADMIN) == (
        {"ParameterKey": "OperatorRole", "ParameterValue": ADMIN},
        True,
    )


def test_an_update_keeps_the_key_admin_and_only_the_admin_may_change_the_keys():
    stack = {"OperatorRole": ADMIN}
    previous = {"ParameterKey": "OperatorRole", "UsePreviousValue": True}
    assert key_admin(stack, "AWSReservedSSO_Admin_abc", None) == (previous, True)
    assert key_admin(stack, "pii-token-ci", None) == (previous, False)


def test_an_imported_key_stack_without_the_parameter_takes_the_caller():
    assert key_admin({}, "AWSReservedSSO_Admin_abc", lambda: ADMIN)[0]["ParameterValue"] == ADMIN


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
    assert parts_to_deploy("") == ["Masking", "Users", "Vault", "Gateway", "Agent"]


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
