import json
import re
from pathlib import Path

import pytest
import yaml

from infra.app import build
from infra.bootstrap_template import STOCK, derive_patterns, restrict_template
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
    # 6144 characters without whitespace; ${AWS::Partition} and ${AWS::AccountId} counted at
    # their longest real length is below their placeholder length, so this is an upper bound.
    for policy, doc in policies(name).items():
        size = len(re.sub(r"\s", "", json.dumps(doc)))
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
