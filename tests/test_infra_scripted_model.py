"""The scripted model is a setting of the environment, off by default: only an environment
deployed with it tells the tokenizer and the agent to accept a request for it."""

import json

import pytest
from aws_cdk.assertions import Template

from infra.app import build
from infra.config import scripted_model, scripted_model_context
from tests.conftest import TEST_CONTEXT


def environments(**context) -> list[dict]:
    """The environment variables of the tokenizer function and of the Runtime."""
    app = build(dict(TEST_CONTEXT, **context))
    vault = Template.from_stack(app.node.find_child("PiiToken-test-Vault"))
    agent = Template.from_stack(app.node.find_child("PiiToken-test-Agent"))
    functions = vault.find_resources(
        "AWS::Lambda::Function", {"Properties": {"FunctionName": "pii-token-test-tokenizer"}}
    )
    (tokenizer,) = functions.values()
    (runtime,) = agent.find_resources("AWS::BedrockAgentCore::Runtime").values()
    return [
        tokenizer["Properties"]["Environment"]["Variables"],
        runtime["Properties"]["EnvironmentVariables"],
    ]


def test_an_environment_is_deployed_without_the_scripted_model_by_default():
    for variables in environments():
        assert "SCRIPTED_MODEL" not in variables


def test_the_setting_reaches_the_tokenizer_and_the_runtime_and_no_other_function():
    for variables in environments(scriptedModel="1"):
        assert variables["SCRIPTED_MODEL"] == "1"
    app = build(dict(TEST_CONTEXT, scriptedModel="1"))
    vault = Template.from_stack(app.node.find_child("PiiToken-test-Vault"))
    with_it = [
        f["Properties"]["FunctionName"]
        for f in vault.find_resources("AWS::Lambda::Function").values()
        if "SCRIPTED_MODEL" in json.dumps(f["Properties"].get("Environment", {}))
    ]
    assert with_it == ["pii-token-test-tokenizer"]


def test_the_setting_is_0_or_1():
    assert [scripted_model(value) for value in (None, "", "0", "1")] == [False, False, False, True]


@pytest.mark.parametrize("value", ["true", "yes", "2"])
def test_another_value_stops_the_synth_and_the_deployment(value):
    with pytest.raises(ValueError, match="scriptedModel"):
        build(dict(TEST_CONTEXT, scriptedModel=value))
    with pytest.raises(ValueError, match="SCRIPTED_MODEL"):
        scripted_model_context({"SCRIPTED_MODEL": value})


def test_a_deployment_passes_the_setting_only_when_it_is_on():
    assert scripted_model_context({"SCRIPTED_MODEL": "1"}) == ["-c", "scriptedModel=1"]
    assert scripted_model_context({"SCRIPTED_MODEL": "0"}) == []
    assert scripted_model_context({}) == []
