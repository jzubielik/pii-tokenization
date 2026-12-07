import pytest

from scripts.destroy import runtime_log_prefix, targets


def test_runtime_log_prefix_is_bound_to_the_environment():
    assert runtime_log_prefix("dev") == "/aws/bedrock-agentcore/runtimes/pii_token_dev_agent-"
    assert runtime_log_prefix("qa-2") == "/aws/bedrock-agentcore/runtimes/pii_token_qa_2_agent-"
    other = "/aws/bedrock-agentcore/runtimes/pii_token_dev_2_agent-X-DEFAULT"
    assert not other.startswith(runtime_log_prefix("dev"))


def test_one_stack():
    assert targets("dev", "Vault") == ["PiiToken-dev-Vault"]


def test_whole_environment_in_reverse_order_then_boundary():
    assert targets("dev", "") == [
        "PiiToken-dev-Agent",
        "PiiToken-dev-Gateway",
        "PiiToken-dev-Vault",
        "PiiToken-dev-Users",
        "PiiToken-dev-Masking",
        "pii-token-dev-vault-key",
        "pii-token-dev-boundary",
    ]


def test_unknown_part():
    with pytest.raises(SystemExit):
        targets("dev", "vault")
