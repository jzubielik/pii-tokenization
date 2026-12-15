import pytest

from scripts.destroy import confirmed, purge_targets, runtime_log_prefix, targets


def test_runtime_log_prefix_is_bound_to_the_environment():
    assert runtime_log_prefix("dev") == "/aws/bedrock-agentcore/runtimes/pii_token_dev_agent-"
    assert runtime_log_prefix("qa-2") == "/aws/bedrock-agentcore/runtimes/pii_token_qa_2_agent-"
    other = "/aws/bedrock-agentcore/runtimes/pii_token_dev_2_agent-X-DEFAULT"
    assert not other.startswith(runtime_log_prefix("dev"))


def test_one_stack():
    assert targets("dev", "Vault") == ["PiiToken-dev-Vault"]


def test_whole_environment_in_reverse_order_keys_last():
    assert targets("dev", "") == [
        "PiiToken-dev-Agent",
        "PiiToken-dev-Gateway",
        "PiiToken-dev-Vault",
        "PiiToken-dev-Users",
        "PiiToken-dev-Masking",
        "PiiToken-dev-Keys",
    ]


def test_unknown_part():
    with pytest.raises(SystemExit):
        targets("dev", "vault")


def test_purge_targets_are_the_retained_types_only():
    arns = [
        "arn:aws:kms:us-east-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
        "arn:aws:dynamodb:us-east-2:111122223333:table/pii-token-dev-vault",
        "arn:aws:cognito-idp:us-east-2:111122223333:userpool/us-east-2_AbCdEf123",
        "arn:aws:bedrock-agentcore:us-east-2:111122223333:memory/pii_token_dev_memory-Ab12Cd34Ef",
        "arn:aws:lambda:us-east-2:111122223333:function:pii-token-dev-tools",
        "arn:aws:logs:us-east-2:111122223333:log-group:/pii-token/dev/agent",
    ]
    assert purge_targets(arns) == [
        ("table", "pii-token-dev-vault"),
        ("user pool", "us-east-2_AbCdEf123"),
        ("memory", "pii_token_dev_memory-Ab12Cd34Ef"),
    ]


def test_purge_skips_a_resource_that_no_longer_exists(capsys):
    from botocore.exceptions import ClientError

    from scripts.destroy import purge

    class Idp:
        def update_user_pool(self, **_):
            raise ClientError({"Error": {"Code": "ResourceNotFoundException"}}, "UpdateUserPool")

    class Session:
        def client(self, name):
            return Idp()

    purge(Session(), "user pool", "us-east-2_gone")
    assert "already gone" in capsys.readouterr().out


def test_confirm_without_a_terminal_comes_from_the_variable():
    assert confirmed("pii-token-ci1", "pii-token-ci1", interactive=False) == "pii-token-ci1"


def test_without_a_terminal_and_without_confirm_nothing_is_confirmed():
    assert confirmed("pii-token-ci1", "", interactive=False) == ""


def test_a_prod_account_leaves_the_keys_stack_to_the_key_administrator(monkeypatch):
    monkeypatch.setenv("BOOTSTRAP_RELEASE_STAGE", "prod")
    assert "PiiToken-prod-Keys" not in targets("prod", "")
    assert targets("prod", "")[-1] == "PiiToken-prod-Masking"
    with pytest.raises(SystemExit):
        targets("prod", "Keys")
    monkeypatch.setenv("BOOTSTRAP_RELEASE_STAGE", "test")
    assert targets("prod", "")[-1] == "PiiToken-prod-Keys"


def test_keep_keys_leaves_the_keys_stack_on_a_test_account_for_a_restore(monkeypatch):
    """A restore reads the vault key from the Keys stack (scripts/restore.py), so its removal of
    the stacks keeps Keys on a test account as a prod account always does (docs/adr/0018)."""
    monkeypatch.setenv("BOOTSTRAP_RELEASE_STAGE", "test")
    monkeypatch.setenv("KEEP_KEYS", "1")
    assert targets("dev", "")[-1] == "PiiToken-dev-Masking"
    with pytest.raises(SystemExit):
        targets("dev", "Keys")
    monkeypatch.setenv("KEEP_KEYS", "")
    assert targets("dev", "")[-1] == "PiiToken-dev-Keys"
