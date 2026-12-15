"""How long an environment keeps data: every period is a setting of the environment, with the
demo's values as defaults, checked against the service limits and against each other."""

import json

import pytest
from aws_cdk.assertions import Template

from infra.app import build
from infra.retention import DEFAULTS, Retention, from_environ, retention_context
from piitoken.vault import REISSUE_WINDOW, VAULT_RETENTION
from tests.conftest import TEST_CONTEXT

STACKS = ("Masking", "Vault", "Gateway", "Agent")


def templates(**context) -> dict[str, Template]:
    app = build(dict(TEST_CONTEXT, **context))
    return {s: Template.from_stack(app.node.find_child(f"PiiToken-test-{s}")) for s in STACKS}


def log_retentions(ts: dict[str, Template]) -> set[int]:
    return {
        group["Properties"]["RetentionInDays"]
        for t in ts.values()
        for group in t.find_resources("AWS::Logs::LogGroup").values()
    }


def runtime(ts: dict[str, Template]) -> dict:
    (resource,) = ts["Agent"].find_resources("AWS::BedrockAgentCore::Runtime").values()
    return resource["Properties"]["LifecycleConfiguration"]


def memory_expiry(ts: dict[str, Template]) -> int:
    (resource,) = ts["Agent"].find_resources("AWS::BedrockAgentCore::Memory").values()
    return resource["Properties"]["EventExpiryDuration"]


def test_the_demo_values_are_the_defaults():
    ts = templates()
    assert log_retentions(ts) == {30}
    assert memory_expiry(ts) == 7
    assert runtime(ts) == {"IdleRuntimeSessionTimeout": 60, "MaxLifetime": 28800}
    assert DEFAULTS == Retention(
        memory_expiry_days=7,
        log_retention_days=30,
        vault_retention_days=30,
        runtime_idle_seconds=60,
        runtime_max_lifetime_seconds=28800,
    )


def test_each_period_is_taken_from_the_context():
    ts = templates(
        memoryExpiryDays="30",
        logRetentionDays="90",
        vaultRetentionDays="120",
        runtimeIdleSeconds="900",
        runtimeMaxLifetimeSeconds="3600",
    )
    assert log_retentions(ts) == {90}
    assert memory_expiry(ts) == 30
    assert runtime(ts) == {"IdleRuntimeSessionTimeout": 900, "MaxLifetime": 3600}


@pytest.mark.parametrize(
    "context",
    [
        {"memoryExpiryDays": "2"},
        # A token reissued every 16 hours: more tokens of one value than one erasure deletes.
        {"memoryExpiryDays": "3649", "vaultRetentionDays": "3650"},
        {"memoryExpiryDays": "3651"},
        # CloudWatch Logs accepts a fixed list of periods only.
        {"logRetentionDays": "2"},
        {"logRetentionDays": "0"},
        {"runtimeIdleSeconds": "59"},
        {"runtimeMaxLifetimeSeconds": "28801"},
        {"runtimeIdleSeconds": "3600", "runtimeMaxLifetimeSeconds": "1800"},
        {"vaultRetentionDays": "seven"},
        # A token must outlive every Memory event that can hold it.
        {"vaultRetentionDays": "7"},
        {"memoryExpiryDays": "30", "vaultRetentionDays": "30"},
    ],
)
def test_a_period_outside_the_limits_stops_the_synth(context):
    with pytest.raises(ValueError):
        build(dict(TEST_CONTEXT, **context))


def test_the_reissue_window_is_the_memory_expiry_and_the_runtime_lifetime():
    assert DEFAULTS.reissue_window_seconds == 7 * 86400 + 28800


def test_the_vaults_own_defaults_are_the_environments():
    assert (VAULT_RETENTION, REISSUE_WINDOW) == (
        DEFAULTS.vault_retention_days * 86400,
        DEFAULTS.reissue_window_seconds,
    )


def function_environment(t: Template, handler: str) -> dict:
    (function,) = [
        f
        for f in t.find_resources("AWS::Lambda::Function").values()
        if f["Properties"]["Handler"] == handler
    ]
    return function["Properties"]["Environment"]["Variables"]


def test_the_vault_expires_its_entries_and_the_tokenizer_writes_the_expiry():
    ts = templates(vaultRetentionDays="60", memoryExpiryDays="14", runtimeMaxLifetimeSeconds="3600")
    vault = {"Properties": {"TableName": "pii-token-test-vault"}}
    (table,) = ts["Vault"].find_resources("AWS::DynamoDB::GlobalTable", vault).values()
    assert table["Properties"]["TimeToLiveSpecification"] == {
        "AttributeName": "expiresAt",
        "Enabled": True,
    }
    tokenizer = function_environment(ts["Vault"], "lambdas.interceptor.tokenizer_handler")
    assert tokenizer["VAULT_RETENTION_SECONDS"] == str(60 * 86400)
    assert tokenizer["REISSUE_WINDOW_SECONDS"] == str(14 * 86400 + 3600)
    restorer = function_environment(ts["Vault"], "lambdas.interceptor.restorer_handler")
    assert "VAULT_RETENTION_SECONDS" not in restorer


def test_the_deploy_passes_only_the_periods_set_for_the_environment():
    environ = {"MEMORY_EXPIRY_DAYS": "30", "LOG_RETENTION_DAYS": "", "VAULT_RETENTION_DAYS": "90"}
    assert retention_context(environ) == [
        "-c", "memoryExpiryDays=30", "-c", "vaultRetentionDays=90",
    ]  # fmt: skip


def test_the_agent_log_group_takes_the_environments_log_retention(monkeypatch):
    import scripts.observability as o

    class Logs:
        def __init__(self):
            self.retention = None

        def create_log_group(self, **kwargs):
            pass

        def put_retention_policy(self, logGroupName, retentionInDays):
            self.retention = retentionInDays

        def put_data_protection_policy(self, **kwargs):
            pass

        def get_data_protection_policy(self, **kwargs):
            statements = [
                {"DataIdentifier": ["arn:aws:dataprotection::aws:data-identifier/Name"]},
                {},
            ]
            return {"policyDocument": json.dumps({"Statement": statements})}

    logs = Logs()

    class Session:
        def client(self, name):
            return logs

    monkeypatch.setattr(o, "require_account_settings", lambda session: None)
    monkeypatch.setattr(o, "require_span_delivery", lambda logs, group: None)
    monkeypatch.setattr(
        o, "outputs", lambda session, stack: {"AgentLogGroup": "g", "ProjectKeyArn": "k"}
    )
    monkeypatch.setenv("LOG_RETENTION_DAYS", "30")
    o.protect_agent_logs(Session(), "pr-1")
    assert logs.retention == 30
    monkeypatch.setenv("LOG_RETENTION_DAYS", "")
    o.protect_agent_logs(Session(), "pr-1")
    assert logs.retention == DEFAULTS.log_retention_days


def test_the_scripts_refuse_a_period_outside_its_limits():
    with pytest.raises(ValueError, match="logRetentionDays"):
        from_environ({"LOG_RETENTION_DAYS": "2"})
