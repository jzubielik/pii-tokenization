"""The settings that make check's scanners (cdk-nag, checkov) ask for, held by the templates of
both release stages, and the reasons of every scanner skip."""

import json
from pathlib import Path

import pytest

from infra.app import build

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module", params=["test", "prod"])
def stage(request) -> str:
    return request.param


@pytest.fixture(scope="module")
def templates(stage, test_context) -> dict[str, dict]:
    context = {**test_context, "releaseStage": stage}
    return {s.stack_name: s.template for s in build(context).synth().stacks}


def resources(templates: dict, kind: str) -> dict[str, dict]:
    return {
        f"{stack}/{name}": r
        for stack, template in templates.items()
        for name, r in template["Resources"].items()
        if r["Type"] == kind
    }


def statements(policy: dict) -> list[dict]:
    found = policy["Properties"]["PolicyDocument"]["Statement"]
    return found if isinstance(found, list) else [found]


def test_every_checkov_skip_has_a_reason_and_no_config_file_skips(templates):
    for name, resource in {
        k: r for t in templates.values() for k, r in t["Resources"].items()
    }.items():
        for skip in resource.get("Metadata", {}).get("checkov", {}).get("skip", []):
            assert len(skip.get("comment", "").strip()) >= 20, (name, skip.get("id"))
    assert not (ROOT / ".checkov.yaml").exists() and not (ROOT / ".checkov.yml").exists()


def test_agent_role_has_no_account_wide_log_access(templates):
    agent = next(t for name, t in templates.items() if name.endswith("-Agent"))
    policies = [r for n, r in agent["Resources"].items()
                if n.startswith("AgentPolicy") and r["Type"] == "AWS::IAM::Policy"]  # fmt: skip
    assert len(policies) == 1
    text = json.dumps(policies[0])
    assert ":log-group:*" not in text and "runtimes/*" not in text
    for statement in statements(policies[0]):
        if statement["Resource"] == "*":
            actions = (
                statement["Action"]
                if isinstance(statement["Action"], list)
                else [statement["Action"]]
            )
            assert all(a.startswith("xray:") for a in actions)
    assert not any(n.startswith("RuntimeExecutionRole") for n in agent["Resources"])


def test_functions_encrypt_their_variables_and_reserve_concurrency(templates):
    for name, function in resources(templates, "AWS::Lambda::Function").items():
        props = function["Properties"]
        assert "KmsKeyArn" in props, name
        assert props["ReservedConcurrentExecutions"] == 10, name


def test_codedeploy_reaches_only_the_three_functions(templates):
    vault = next(t for name, t in templates.items() if name.endswith("-Vault"))
    policy = next(r for n, r in vault["Resources"].items() if n.startswith("DeployRoleDefault"))
    text = json.dumps(statements(policy)[0]["Resource"])
    assert "function:pii-token-test-*" not in text
    # Each function and its versions and aliases.
    assert text.count("Fn::GetAtt") == 6


def test_users_need_a_strong_password(templates):
    (pool,) = resources(templates, "AWS::Cognito::UserPool").values()
    props = pool["Properties"]
    policy = props["Policies"]["PasswordPolicy"]
    assert policy["MinimumLength"] >= 14
    assert all(policy[k] for k in ("RequireLowercase", "RequireUppercase", "RequireNumbers",
                                   "RequireSymbols"))  # fmt: skip


def test_a_role_that_trusts_the_account_names_the_principals_it_admits(templates):
    """A role for people: the account as principal alone would admit every identity that IAM
    permits to assume roles."""
    for name, role in resources(templates, "AWS::IAM::Role").items():
        for statement in role["Properties"]["AssumeRolePolicyDocument"]["Statement"]:
            if ":root" in json.dumps(statement["Principal"]):
                patterns = statement["Condition"]["ArnLike"]["aws:PrincipalArn"]
                assert patterns and all(":role/" in p or ":user/" in p for p in patterns), name


def test_the_roles_of_the_checks_trust_the_testers_only(templates, stage):
    trusted = {
        role["Properties"]["RoleName"]: role["Properties"]["AssumeRolePolicyDocument"]["Statement"]
        for role in resources(templates, "AWS::IAM::Role").values()
        if role["Properties"].get("RoleName", "").endswith(("-tester", "-probe"))
    }
    # The prod release stage has no roles of the checks.
    expected = set() if stage == "prod" else {"pii-token-test-tester", "pii-token-test-probe"}
    assert set(trusted) == expected
    for [statement] in trusted.values():
        assert statement["Condition"] == {
            "ArnLike": {"aws:PrincipalArn": ["arn:aws:iam::123456789012:role/team/testers"]}
        }
