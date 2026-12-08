import json
import re
from pathlib import Path

import pytest
import yaml

from infra.app import build
from infra.bootstrap_template import STOCK, derive_patterns, restrict_template, trusted_patterns
from infra.naming import (
    BOOTSTRAP_QUALIFIER,
    BOUNDARY_POLICY_PREFIX,
    EXECUTION_POLICIES,
    PREFIX,
    ROLE_PATH,
)

ROOT = Path(__file__).resolve().parents[1]
BOOTSTRAP = ROOT / "infra/bootstrap"


class CfnLoader(yaml.SafeLoader):
    pass


CfnLoader.add_multi_constructor("!", lambda loader, tag, node: loader.construct_scalar(node))


def load(name: str) -> dict:
    return yaml.load((BOOTSTRAP / name).read_text(), Loader=CfnLoader)


def policies(name: str) -> dict:
    return {
        r["Properties"]["ManagedPolicyName"]: r["Properties"]["PolicyDocument"]
        for r in load(name)["Resources"].values()
    }


def test_execution_policy_names_match_naming():
    assert tuple(policies("execution-policies.yaml")) == EXECUTION_POLICIES


def test_boundary_name_matches_naming():
    assert list(policies("boundary.yaml")) == [f"{BOUNDARY_POLICY_PREFIX}${{Env}}"]


@pytest.mark.parametrize("name", ["execution-policies.yaml", "boundary.yaml"])
def test_each_policy_fits_the_iam_size_limit(name):
    # IAM counts 6144 characters without whitespace in the policy as deployed, with !Sub
    # resolved: each placeholder is replaced by its longest real value (Env at its MaxLength).
    longest = {
        "${AWS::Partition}": "aws-us-gov",
        "${AWS::AccountId}": "123456789012",
        "${AWS::Region}": "ap-southeast-4",
        "${Env}": "e" * 15,
        "${EnvSnake}": "e" * 15,
    }
    for policy, doc in policies(name).items():
        text = json.dumps(doc)
        for placeholder, value in longest.items():
            text = text.replace(placeholder, value)
        assert "${" not in text, f"{policy}: unknown placeholder"
        size = len(re.sub(r"\s", "", text))
        assert size <= 6144, f"{policy}: {size}"


def test_execution_policies_never_allow_admin_or_unscoped_iam():
    for doc in policies("execution-policies.yaml").values():
        for st in doc["Statement"]:
            actions = st["Action"] if isinstance(st["Action"], list) else [st["Action"]]
            if st["Effect"] == "Allow":
                assert "*" not in actions
                assert not any(a.startswith("iam:") and a.endswith("*") for a in actions)


def test_execution_policies_reference_the_bootstrap_qualifier():
    text = (BOOTSTRAP / "execution-policies.yaml").read_text()
    assert f"/cdk-bootstrap/{BOOTSTRAP_QUALIFIER}/version" in text
    assert f"cdk-{BOOTSTRAP_QUALIFIER}-assets-" in text
    assert f"role{ROLE_PATH}*" in text


def test_every_role_has_the_path_and_the_environment_boundary(test_context):
    app = build(test_context)
    roles = 0
    for stack in app.synth().stacks:
        for res in stack.template["Resources"].values():
            if res["Type"] != "AWS::IAM::Role":
                continue
            roles += 1
            props = res["Properties"]
            assert props["Path"] == ROLE_PATH
            assert f"policy/{BOUNDARY_POLICY_PREFIX}test" in json.dumps(
                props["PermissionsBoundary"]
            )
    assert roles > 0


def test_role_names_fall_under_the_execution_policy_scope(test_context):
    for stack in build(test_context).synth().stacks:
        for res in stack.template["Resources"].values():
            name = res["Properties"].get("RoleName") if res["Type"] == "AWS::IAM::Role" else None
            assert name is None or name.startswith(f"{PREFIX}-")


@pytest.mark.parametrize(
    "arn, expected",
    [
        (
            "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_Admin_0123456789abcdef/me",
            [
                "arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/"
                "AWSReservedSSO_Admin_????????????????",
                "arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/*/"
                "AWSReservedSSO_Admin_????????????????",
            ],
        ),
        (
            "arn:aws:sts::123456789012:assumed-role/deployer/s",
            ["arn:aws:iam::123456789012:role/deployer"],
        ),
        ("arn:aws:iam::123456789012:user/ops", ["arn:aws:iam::123456789012:user/ops"]),
    ],
)
def test_derive_patterns(arn, expected):
    assert derive_patterns(arn) == expected


def test_root_cannot_bootstrap():
    with pytest.raises(ValueError):
        derive_patterns("arn:aws:iam::123456789012:root")


@pytest.mark.skipif(not STOCK.exists(), reason="the CDK CLI of the tools image")
def test_stock_template_narrows_to_the_caller():
    out = restrict_template(yaml.safe_load(STOCK.read_text()), "arn:aws:iam::1:role/deployer")
    for name in ("DeploymentActionRole", "FilePublishingRole", "ImagePublishingRole", "LookupRole"):
        statements = out["Resources"][name]["Properties"]["AssumeRolePolicyDocument"]["Statement"]
        assert statements and all("Fn::If" not in st for st in statements)
        assert "arn:aws:iam::1:role/deployer" in json.dumps(statements)


def test_a_ci_role_is_trusted_next_to_the_caller():
    caller = "arn:aws:sts::123456789012:assumed-role/deployer/me"
    assert trusted_patterns(caller, "arn:aws:iam::123456789012:role/ci/pii-token-ci") == [
        "arn:aws:iam::123456789012:role/deployer",
        "arn:aws:iam::123456789012:role/ci/pii-token-ci",
    ]
    assert trusted_patterns(caller, "") == ["arn:aws:iam::123456789012:role/deployer"]


@pytest.mark.parametrize(
    "ci",
    [
        "arn:aws:iam::999999999999:role/ci",
        "arn:aws:iam::123456789012:user/ci",
        "arn:aws:iam::123456789012:role/*",
    ],
)
def test_a_ci_role_must_be_one_role_of_the_same_account(ci):
    with pytest.raises(ValueError):
        trusted_patterns("arn:aws:sts::123456789012:assumed-role/deployer/me", ci)


def vault_key_template() -> dict:
    return load("vault-key.yaml")


def test_vault_key_policy_has_no_account_delegation_and_no_execution_role_admin():
    t = vault_key_template()
    key = t["Resources"]["VaultKey"]
    statements = {s["Sid"]: s for s in key["Properties"]["KeyPolicy"]["Statement"]}
    assert ":root" not in json.dumps(statements)
    via = {"kms:ViaService": "dynamodb.${AWS::Region}.amazonaws.com"}
    assert statements["InterceptorThroughDynamoDB"]["Condition"]["StringEquals"] == via
    assert statements["ExecutionRoleThroughDynamoDB"]["Condition"]["StringEquals"] == via
    execution = [s for s in statements.values() if "cfn-exec-role" in json.dumps(s["Principal"])]
    sids = [s["Sid"] for s in execution]
    assert sids == ["ExecutionRoleThroughDynamoDB", "ExecutionRoleDescribe"]
    assert statements["ExecutionRoleDescribe"]["Action"] == "kms:DescribeKey"
    admin = statements["OperatorAdmin"]
    assert "kms:PutKeyPolicy" in admin["Action"]
    assert not [a for a in admin["Action"] if a.startswith(("kms:Decrypt", "kms:Encrypt",
                                                             "kms:GenerateDataKey"))]  # fmt: skip


def test_vault_key_stack_role_has_the_path_and_boundary_and_no_policy():
    t = vault_key_template()
    (role,) = [r for r in t["Resources"].values() if r["Type"] == "AWS::IAM::Role"]
    props = role["Properties"]
    assert props["Path"] == ROLE_PATH
    assert BOUNDARY_POLICY_PREFIX in props["PermissionsBoundary"]
    assert "Policies" not in props and "ManagedPolicyArns" not in props


def test_vault_key_stack_exports_what_the_vault_stack_imports():
    exports = [o["Export"]["Name"] for o in vault_key_template()["Outputs"].values()]
    assert exports == [
        "${AWS::StackName}-arn",
        "${AWS::StackName}-hmac-arn",
        "${AWS::StackName}-memory-arn",
    ]


def test_hmac_key_used_only_by_the_interceptor_and_administered_by_the_operator():
    key = vault_key_template()["Resources"]["HmacKey"]
    props = key["Properties"]
    assert (props["KeySpec"], props["KeyUsage"]) == ("HMAC_256", "GENERATE_VERIFY_MAC")
    assert props["PendingWindowInDays"] == 7
    statements = {s["Sid"]: s for s in props["KeyPolicy"]["Statement"]}
    assert set(statements) == {"InterceptorMac", "OperatorAdmin"}
    assert ":root" not in json.dumps(statements)
    assert "cfn-exec-role" not in json.dumps(statements)
    assert statements["InterceptorMac"]["Action"] == "kms:GenerateMac"
    assert statements["InterceptorMac"]["Principal"]["AWS"] == "InterceptorRole.Arn"


def test_operator_keys_are_retained():
    resources = vault_key_template()["Resources"]
    for name in ("VaultKey", "HmacKey"):
        assert resources[name]["DeletionPolicy"] == "Retain"
        assert resources[name]["UpdateReplacePolicy"] == "Retain"


def test_memory_key_is_retained_delegated_and_not_managed_by_the_execution_role():
    key = vault_key_template()["Resources"]["MemoryKey"]
    assert (key["DeletionPolicy"], key["UpdateReplacePolicy"]) == ("Retain", "Retain")
    statements = {s["Sid"]: s for s in key["Properties"]["KeyPolicy"]["Statement"]}
    assert ":root" in json.dumps(statements["AccountDelegation"]["Principal"])
    deny = statements["ExecutionRoleCannotManage"]
    assert deny["Effect"] == "Deny"
    assert "cfn-exec-role" in json.dumps(deny["Principal"])
    assert {"kms:PutKeyPolicy", "kms:ScheduleKeyDeletion", "kms:DisableKey"} <= set(deny["Action"])
    exports = [o["Export"]["Name"] for o in vault_key_template()["Outputs"].values()]
    assert "${AWS::StackName}-memory-arn" in exports
