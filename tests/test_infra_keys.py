import json

import pytest

from infra.app import build
from infra.naming import (
    BACKUP_SERVICE_ROLE,
    KEY_ADMIN_ROLE,
    PITR_AUTOMATION_ROLE,
    RESTORE_SERVICE_ROLE,
    ROLE_PATH,
)
from infra.stacks.keys import DATA, PROTECTED


def keys_template(test_context: dict, env: str, stage: str | None = None) -> dict:
    """The Keys template of env; the account release stage is prod for the environment named
    prod in these tests, unless given."""
    stage = stage or ("prod" if env == "prod" else "test")
    app = build({**test_context, "env": env, "releaseStage": stage})
    return app.synth().get_stack_by_name(f"PiiToken-{env}-Keys").template


def test_the_account_release_stage_decides_not_the_environment_name(test_context):
    on_prod_account = statements(key(keys_template(test_context, "dev", "prod"), "VaultKey"))
    assert "OnlyKeyAdminManages" in on_prod_account
    on_test_account = statements(key(keys_template(test_context, "prod", "test"), "VaultKey"))
    assert "ExecutionRoleAdmin" in on_test_account


def resources(template: dict, kind: str) -> dict:
    return {k: r for k, r in template["Resources"].items() if r["Type"] == kind}


def key(template: dict, construct_id: str) -> dict:
    (found,) = [r for k, r in resources(template, "AWS::KMS::Key").items()
                if k.startswith(construct_id)]  # fmt: skip
    return found


def statements(key_resource: dict) -> dict:
    return {s["Sid"]: s for s in key_resource["Properties"]["KeyPolicy"]["Statement"]}


def principals(statement: dict) -> str:
    return json.dumps(statement["Principal"])


@pytest.mark.parametrize("env", ["pr-1", "dev", "prod"])
def test_three_keys_and_the_three_vault_roles_without_permissions(test_context, env):
    t = keys_template(test_context, env)
    assert len(resources(t, "AWS::KMS::Key")) == 3
    roles = resources(t, "AWS::IAM::Role").values()
    assert sorted(r["Properties"]["RoleName"] for r in roles) == [
        f"pii-token-{env}-eraser",
        f"pii-token-{env}-restorer",
        f"pii-token-{env}-tokenizer",
    ]
    for role in roles:
        props = role["Properties"]
        assert props["Path"] == ROLE_PATH
        assert "Policies" not in props and "ManagedPolicyArns" not in props
    assert not resources(t, "AWS::IAM::Policy")


@pytest.mark.parametrize("env", ["pr-1", "dev", "prod"])
def test_the_key_administrator_administers_every_key(test_context, env):
    t = keys_template(test_context, env)
    for name in ("VaultKey", "HmacKey", "MemoryKey"):
        admin = statements(key(t, name))["KeyAdmin"]
        assert f"role{ROLE_PATH}{KEY_ADMIN_ROLE}" in principals(admin)
        assert not [a for a in admin["Action"] if a.startswith(("kms:Decrypt", "kms:Encrypt",
                                                                "kms:Generate"))]  # fmt: skip


@pytest.mark.parametrize("env", ["pr-1", "dev"])
def test_test_stage_lets_the_execution_role_manage_the_keys(test_context, env):
    t = keys_template(test_context, env)
    for name in ("VaultKey", "HmacKey", "MemoryKey"):
        found = statements(key(t, name))
        assert "cfn-exec-role" in principals(found["ExecutionRoleAdmin"])
        assert "OnlyKeyAdminManages" not in found


def test_prod_stage_denies_key_management_to_all_but_the_key_administrator(test_context):
    t = keys_template(test_context, "prod")
    for name in ("VaultKey", "HmacKey", "MemoryKey"):
        found = statements(key(t, name))
        assert "ExecutionRoleAdmin" not in found
        deny = found["OnlyKeyAdminManages"]
        assert deny["Effect"] == "Deny" and deny["Principal"] == {"AWS": "*"}
        assert set(deny["Action"]) == set(PROTECTED)
        assert KEY_ADMIN_ROLE in json.dumps(deny["Condition"]["ArnNotLike"])
        grants = found["OnlyKeyAdminGrants"]
        assert grants["Action"] == "kms:CreateGrant"
        assert grants["Condition"]["Bool"] == {"kms:GrantIsForAWSResource": "false"}


@pytest.mark.parametrize("env", ["pr-1", "dev", "prod"])
def test_hmac_key_used_only_by_the_tokenizer_and_the_eraser(test_context, env):
    found = statements(key(keys_template(test_context, env), "HmacKey"))
    users = {sid for sid, s in found.items() if "kms:GenerateMac" in json.dumps(s["Action"])}
    assert users == {"TokenizerMac", "EraserMac"}
    assert '"TokenizerRole' in principals(found["TokenizerMac"])
    assert '"EraserRole' in principals(found["EraserMac"])
    assert found["EraserMac"]["Action"] == "kms:GenerateMac"
    assert "RestorerRole" not in json.dumps(found)
    assert_account_reads_only_the_state(found)


@pytest.mark.parametrize("env", ["pr-1", "prod"])
def test_the_eraser_is_assumed_only_by_its_own_principals(test_context, env):
    t = keys_template(test_context, env)
    (eraser,) = [r for r in resources(t, "AWS::IAM::Role").values()
                 if r["Properties"]["RoleName"].endswith("-eraser")]  # fmt: skip
    (trust,) = eraser["Properties"]["AssumeRolePolicyDocument"]["Statement"]
    assert trust["Condition"] == {
        "ArnLike": {"aws:PrincipalArn": ["arn:aws:iam::123456789012:role/team/privacy"]}
    }
    assert ":root" in json.dumps(trust["Principal"])


def assert_account_reads_only_the_state(found: dict) -> None:
    """The account (IAM decides) gets kms:DescribeKey and nothing else."""
    account = {sid: s for sid, s in found.items() if ":root" in principals(s)}
    assert list(account) == ["AccountReadsState"]
    assert account["AccountReadsState"]["Action"] == "kms:DescribeKey"
    assert account["AccountReadsState"]["Effect"] == "Allow"


@pytest.mark.parametrize("env", ["pr-1", "dev", "prod"])
def test_vault_key_does_not_delegate_to_the_account(test_context, env):
    found = statements(key(keys_template(test_context, env), "VaultKey"))
    assert_account_reads_only_the_state(found)
    via = {"kms:ViaService": "dynamodb.us-east-2.amazonaws.com"}
    for role in ("Tokenizer", "Restorer", "Eraser"):
        through = found[f"{role}ThroughDynamoDB"]
        assert through["Condition"]["StringEquals"] == via
        assert f'"{role}Role' in principals(through)


@pytest.mark.parametrize(("env", "policy"), [("pr-1", "Delete"), ("dev", "Retain"),
                                             ("prod", "Retain")])  # fmt: skip
def test_only_a_pull_request_environment_deletes_its_data(test_context, env, policy):
    app = build({**test_context, "env": env})
    kinds = {"AWS::KMS::Key", "AWS::DynamoDB::GlobalTable", "AWS::Cognito::UserPool",
             "AWS::Cognito::UserPoolGroup", "AWS::BedrockAgentCore::Memory"}  # fmt: skip
    seen = set()
    for stack in app.synth().stacks:
        if stack.stack_name.endswith("-Masking"):
            continue  # the project key: tokens and configuration, not data
        for r in stack.template["Resources"].values():
            if r["Type"] in kinds:
                seen.add(r["Type"])
                assert r.get("DeletionPolicy") == policy, r["Type"]
    assert seen == kinds


@pytest.mark.parametrize(("env", "protected"), [("pr-1", False), ("dev", True)])
def test_deletion_protection_off_only_for_a_pull_request(test_context, env, protected):
    app = build({**test_context, "env": env})
    vault = app.synth().get_stack_by_name(f"PiiToken-{env}-Vault").template
    tables = resources(vault, "AWS::DynamoDB::GlobalTable").values()
    assert len(tables) == 2  # the vault and the register of erasures
    for table in tables:
        assert table["Properties"]["Replicas"][0]["DeletionProtectionEnabled"] is protected


@pytest.mark.parametrize(("env", "recoverable"), [("pr-1", False), ("dev", True)])
def test_point_in_time_recovery_off_only_for_a_pull_request(test_context, env, recoverable):
    # DynamoDB keeps a system backup of a deleted table with point-in-time recovery for 35 days.
    app = build({**test_context, "env": env})
    vault = app.synth().get_stack_by_name(f"PiiToken-{env}-Vault").template
    tables = resources(vault, "AWS::DynamoDB::GlobalTable").values()
    assert len(tables) == 2
    for table in tables:
        spec = table["Properties"]["Replicas"][0]["PointInTimeRecoverySpecification"]
        assert spec["PointInTimeRecoveryEnabled"] is recoverable


@pytest.mark.parametrize("stage", ["test", "prod"])
def test_every_account_lets_the_restore_roles_use_the_vault_key(test_context, stage):
    on_prod = statements(key(keys_template(test_context, "dev", stage), "VaultKey"))
    restore = on_prod["RestoreServiceThroughDynamoDB"]
    assert f"role{ROLE_PATH}{RESTORE_SERVICE_ROLE}" in principals(restore)
    assert set(restore["Action"]) == {"kms:Decrypt", "kms:DescribeKey", "kms:CreateGrant"}
    assert restore["Condition"] == {
        "StringEquals": {"kms:ViaService": "dynamodb.us-east-2.amazonaws.com"}
    }
    # A backup reads the table: AWS Backup's role decrypts with the table's key (denied
    # without this statement: "no resource-based policy allows the kms:Decrypt action").
    backup = on_prod["BackupServiceThroughDynamoDB"]
    assert f"role{ROLE_PATH}{BACKUP_SERVICE_ROLE}" in principals(backup)
    assert backup["Action"] == "kms:Decrypt"
    assert backup["Condition"] == restore["Condition"]
    # A restore to a point in time: the runbook's role uses the key as DynamoDB requires of
    # the caller of a restore under a customer managed key.
    pitr = on_prod["PitrAutomationThroughDynamoDB"]
    assert f"role{ROLE_PATH}{PITR_AUTOMATION_ROLE}" in principals(pitr)
    assert set(pitr["Action"]) == set(DATA)
    assert pitr["Condition"] == restore["Condition"]
    # The operator turns time to live on after a restore: DynamoDB decrypts for that caller.
    operator = on_prod["RestoreOperatorThroughDynamoDB"]
    assert f"role{ROLE_PATH}pii-token-restore" in principals(operator)
    assert RESTORE_SERVICE_ROLE not in json.dumps(operator)
    assert operator["Action"] == "kms:Decrypt"
    assert operator["Condition"] == restore["Condition"]
    for name in ("HmacKey", "MemoryKey"):
        text = json.dumps(key(keys_template(test_context, "dev", "prod"), name))
        assert RESTORE_SERVICE_ROLE not in text and PITR_AUTOMATION_ROLE not in text
