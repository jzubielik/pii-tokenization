import re

import pytest

from infra.app import build
from infra.naming import STACK_PARTS, names, validate_env

LONGEST = "abcdefghij-1234"  # 15 characters, the limit


def n(env="dev"):
    return names(env, "123456789012", "us-east-1", "0a1b2c3d", "test")


@pytest.mark.parametrize("env", ["dev", "qa-2", LONGEST])
def test_valid_env(env):
    assert validate_env(env) == env


@pytest.mark.parametrize("env", ["", "Dev", "2dev", "dev-", "a--b", "dev_1", LONGEST + "x"])
def test_invalid_env(env):
    with pytest.raises(ValueError):
        validate_env(env)


@pytest.mark.parametrize(
    "account, suffix",
    [("12345678901", "0a1b2c3d"), ("123456789012", "0A1B2C3D"), ("123456789012", "0a1b")],
)
def test_invalid_account_or_suffix(account, suffix):
    with pytest.raises(ValueError):
        names("dev", account, "us-east-1", suffix, "test")


def test_names_carry_the_environment():
    x = n("qa-2")
    assert x.stack("Gateway") == "PiiToken-qa-2-Gateway"
    assert x.resource("tokenizer") == "pii-token-qa-2-tokenizer"
    assert x.runtime == "pii_token_qa_2_agent"
    assert x.audience_internal == "https://pii-token-qa-2.invalid/internal"
    assert x.domain_prefix == "pii-token-qa-2-0a1b2c3d"


def test_service_limits_hold_for_the_longest_environment():
    x = n(LONGEST)
    policies = [x.policy(r) for r in ("allow_claims", "allow_policies", "allow_agent")]
    for snake in (x.runtime, x.memory, x.policy_engine, *policies):
        assert re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]{0,47}", snake), snake
    for gateway in (x.entry_gateway, x.tools_gateway):
        assert re.fullmatch(r"([0-9a-zA-Z][-]?){1,48}", gateway), gateway
    assert re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x.domain_prefix)
    for part in STACK_PARTS:
        assert re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{0,127}", x.stack(part))
    # IAM role names: at most 64 characters.
    assert len(x.resource("gw-operator")) <= 64


def test_app_refuses_to_build_without_an_environment():
    with pytest.raises(ValueError, match="context missing"):
        build({})


def test_policy_names_carry_the_environment():
    # CreatePolicy: the name must be unique within the account, not within the engine.
    assert n("dev").policy("allow_agent") != n("ci1").policy("allow_agent")


def synthesized_names(context: dict) -> set[str]:
    """Every name of the test environment that the synthesized templates contain."""
    import json
    import re

    from aws_cdk.assertions import Template

    from infra.app import build

    app = build(context)
    text = " ".join(
        json.dumps(Template.from_stack(stack).to_json())
        for stack in app.node.children
        if hasattr(stack, "stack_name")
    )
    found = set(re.findall(r"pii-token-test-[a-z0-9-]*[a-z0-9]|pii_token_test_[a-z0-9_]+", text))
    # The login domain ends in the random suffix; it goes with the user pool.
    return {name for name in found if not name.endswith(context["loginSuffix"])}


@pytest.mark.parametrize("stage", ["test", "prod"])
def test_the_environment_owns_every_name_in_its_templates(test_context, stage):
    n = names("test", "123456789012", "us-east-2", "0a1b2c3d", stage)
    found = synthesized_names({**test_context, "releaseStage": stage})
    assert found
    assert sorted(name for name in found if not n.owns(name)) == []


def test_an_environment_does_not_own_the_names_of_one_that_extends_its_name():
    n = names("qa", "123456789012", "us-east-2", "0a1b2c3d", "test")
    assert n.owns_gateway_id("pii-token-qa-gateway-entry-ab12cd")
    assert n.owns_gateway_id("pii-token-qa-gateway-tools-ab12cd")
    assert not n.owns_gateway_id("pii-token-qa-gateway-ab12cd")
    assert not n.owns_gateway_id("pii-token-qa-gateway-gateway-entry-ab12cd")
    assert not n.owns_gateway_id("pii-token-qa-gateway-entry-gateway-entry-ab12cd")
    for own in ("pii-token-qa-vault",
                "pii_token_qa_agent-Ab12", "pii_token_qa_agent-Ab12-DEFAULT",
                "pii_token_qa_memory-Ab12", "PiiToken-qa-Vault",
                "PiiToken-qa-Agent-AgentRoleF4A42D6B"):  # fmt: skip
        assert n.owns(own), own
    for other in ("pii-token-qa-2", "pii-token-qa-2-vault", "pii_token_qa_2_agent-Ab12",
                  "PiiToken-qa-2-Vault", "pii-token-qab-vault", "other",
                  "pii-token-qa-gateway-gateway", "pii-token-qa-gateway-vault",
                  "pii-token-qa-gateway-gateway-ab12cd", "pii_token_qa_agent_agent-Ab12",
                  "pii-token-qa-unknown", "pii-token-qa"):  # fmt: skip
        assert not n.owns(other), other
