"""The docker command ops plans for a target, and the settings it refuses."""

from __future__ import annotations

import tomllib

import pytest

from ops.config import ConfigError, Request
from ops.plan import Host, plan

IMAGE = "pii-tokenization-tools"
HOST = Host("/repo", "/home/op", "1000", "1000", IMAGE, tty=False)
KEYS = (
    "arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/*/"
    "AWSReservedSSO_Keys_????????????????"
)

CONFIG = tomllib.loads(
    """
[account.sandbox]
ACCOUNT_ID = "111111111111"
REGION = "eu-central-1"
ADMIN_PROFILE = "admin-sandbox"
PIPELINE_PROFILE = "pipeline-sandbox"
KEY_ADMIN_PROFILE = "keyadmin-sandbox"
BOOTSTRAP_RELEASE_STAGE = "test"
KEY_ADMIN_PRINCIPALS = "@KEYS@"
PIPELINE_PRINCIPALS = "arn:aws:iam::111111111111:role/a,arn:aws:iam::111111111111:role/b"
BACKUP_ADMIN_PRINCIPALS = "arn:aws:iam::111111111111:role/backup"
RESTORE_PRINCIPALS = "arn:aws:iam::111111111111:role/restore"
DEVELOPER_PRINCIPALS = "arn:aws:iam::111111111111:role/dev"
GW_OPERATOR_PRINCIPALS = "arn:aws:iam::111111111111:role/gw"
AUDITOR_PRINCIPALS = "arn:aws:iam::111111111111:role/aud"
ERASER_PRINCIPALS = "arn:aws:iam::111111111111:role/era"
INVOCATION_LOG_RETENTION_DAYS = 3
SEPARATION_PROFILES = "p-keys p-deploy admin-sandbox"

[account.prodacct]
ACCOUNT_ID = "222222222222"
REGION = "eu-west-1"
ADMIN_PROFILE = "admin-prod"
PIPELINE_PROFILE = "pipeline-prod"
KEY_ADMIN_PROFILE = "keyadmin-prod"
BACKUP_ADMIN_PROFILE = "backup-prod"
RESTORE_PROFILE = "restore-prod"
BOOTSTRAP_RELEASE_STAGE = "prod"
KEY_ADMIN_PRINCIPALS = "arn:aws:iam::222222222222:role/k"
PIPELINE_PRINCIPALS = "arn:aws:iam::222222222222:role/p"
BACKUP_ADMIN_PRINCIPALS = "arn:aws:iam::222222222222:role/b"
RESTORE_PRINCIPALS = "arn:aws:iam::222222222222:role/r"
DEVELOPER_PRINCIPALS = "arn:aws:iam::222222222222:role/dev"
GW_OPERATOR_PRINCIPALS = "arn:aws:iam::222222222222:role/gw"
AUDITOR_PRINCIPALS = "arn:aws:iam::222222222222:role/aud"
ERASER_PRINCIPALS = "arn:aws:iam::222222222222:role/era"

[env.dev]
ACCOUNT = "sandbox"
LOGIN_SUFFIX = "0a1b2c3d"
MEMORY_EXPIRY_DAYS = 5
LOG_RETENTION_DAYS = 3

[env.prd]
ACCOUNT = "prodacct"
LOGIN_SUFFIX = "9f8e7d6c"

[env.nosuffix]
ACCOUNT = "sandbox"

[env.noacct]
ACCOUNT = "missing"
LOGIN_SUFFIX = "11112222"
""".replace("@KEYS@", KEYS)
)

DEV = {"ENV": "dev"}
SANDBOX = {"ACCOUNT": "sandbox"}
TOKENS = "/home/op/.config/pii-tokenization:/tmp/.config/pii-tokenization"

# Refused request: (target, command line variables, variables set only in the shell, message).
ERRORS: dict[str, tuple[str, dict[str, str], tuple[str, ...], str]] = {
    "env-missing": (
        "deploy",
        {},
        (),
        "ENV is required for 'deploy', e.g. make deploy ENV=dev",
    ),
    "env-shell": (
        "deploy",
        {},
        ("ENV",),
        "ENV comes from your shell environment; 'deploy' accepts ENV only on the make command "
        "line, e.g. make deploy ENV=dev",
    ),
    "env-invalid": (
        "deploy",
        {"ENV": "Dev"},
        (),
        "invalid ENV 'Dev': lowercase letters and digits with single inner hyphens, starting "
        "with a letter, at most 15 characters (e.g. dev, qa-2)",
    ),
    "env-long": (
        "deploy",
        {"ENV": "abcdefghijklmnop"},
        (),
        "invalid ENV 'abcdefghijklmnop': lowercase letters and digits with single inner "
        "hyphens, starting with a letter, at most 15 characters (e.g. dev, qa-2)",
    ),
    "account-cli": (
        "deploy",
        {**DEV, "ACCOUNT": "sandbox"},
        (),
        "'deploy' takes the account from ACCOUNT in [env.dev] of local.toml, not from the "
        "command line",
    ),
    "account-missing": (
        "deploy",
        {"ENV": "unknown"},
        (),
        "ACCOUNT (an account name) is missing in [env.unknown] of local.toml",
    ),
    "suffix-missing": (
        "deploy",
        {"ENV": "nosuffix"},
        (),
        "LOGIN_SUFFIX is missing in [env.nosuffix] of local.toml",
    ),
    "shell-config": (
        "whoami",
        DEV,
        ("ACCOUNT", "PROFILE"),
        "ACCOUNT PROFILE set only in your shell environment; 'whoami' takes them only from the "
        "make command line or local.toml",
    ),
    "account-id-missing": (
        "whoami",
        {"ENV": "noacct"},
        (),
        "ACCOUNT_ID for account 'missing' is missing for 'whoami': see local.toml.example",
    ),
    "profile-missing": (
        "backup-now",
        DEV,
        (),
        "PROFILE for account 'sandbox' is missing for 'backup-now': see local.toml.example",
    ),
    "account-target-with-env": (
        "preflight",
        {**SANDBOX, **DEV},
        (),
        "'preflight' is an account target: ACCOUNT=<name>, not ENV",
    ),
    "account-target-without-account": (
        "preflight",
        {},
        (),
        "'preflight' needs ACCOUNT=<name> on the command line (an [account.<name>] table in "
        "local.toml), e.g. make preflight ACCOUNT=sandbox",
    ),
    "bootstrap-principals": (
        "bootstrap",
        {**SANDBOX, "KEY_ADMIN_PRINCIPALS": ""},
        (),
        "KEY_ADMIN_PRINCIPALS is missing in [account.sandbox] of local.toml: the principals the "
        "role trusts (local.toml.example)",
    ),
    "bootstrap-prod-principals": (
        "bootstrap",
        {"ACCOUNT": "prodacct", "RESTORE_PRINCIPALS": ""},
        (),
        "RESTORE_PRINCIPALS is missing in [account.prodacct] of local.toml: the principals the "
        "role trusts (local.toml.example)",
    ),
    "bootstrap-stage": (
        "bootstrap",
        {**SANDBOX, "BOOTSTRAP_RELEASE_STAGE": "dev"},
        (),
        "BOOTSTRAP_RELEASE_STAGE in [account.sandbox] of local.toml must be test or prod",
    ),
    "login-user": (
        "login",
        DEV,
        (),
        "USER is required for 'login', e.g. make login ENV=dev USER=adjuster",
    ),
    "mcp-user": (
        "mcp",
        DEV,
        (),
        "USER is required for 'mcp', e.g. make mcp ENV=dev USER=adjuster TOKEN=exchanged "
        "TOOL=Claims___get_claim",
    ),
    "mcp-token": (
        "mcp",
        {**DEV, "USER": "adjuster", "TOKEN": "bad"},
        (),
        "TOKEN must be exchanged, login or none",
    ),
    "mcp-tool": (
        "mcp",
        {**DEV, "USER": "adjuster", "TOKEN": "none"},
        (),
        "TOOL is required for 'mcp', e.g. TOOL=Claims___get_claim",
    ),
    "run-user": (
        "run",
        DEV,
        (),
        "USER is required for 'run', e.g. make run ENV=dev USER=adjuster MODE=scripted",
    ),
    "run-mode": (
        "run",
        {**DEV, "USER": "adjuster", "MODE": "x"},
        (),
        "MODE must be scripted or model",
    ),
    "run-direct-user": (
        "run-direct",
        DEV,
        (),
        "USER is required for 'run-direct', e.g. make run-direct ENV=dev USER=adjuster",
    ),
}


def _plan(target: str, cli: dict[str, str], shell=(), host: Host = HOST) -> list[str]:
    argv, _ = plan(target, host, Request(target, dict(cli), frozenset(shell)), CONFIG)
    return argv


def split_plan(argv: list[str]) -> tuple[list[str], list[str]]:
    """(docker options, ops exec options) of a plan."""
    at = argv.index(IMAGE)
    options, command = argv[:at], argv[at + 1 :]
    assert command[:4] == ["python", "-m", "ops", "exec"]
    exec_options = command[5 : command.index("--")] if "--" in command else command[5:]
    return options, exec_options


@pytest.mark.parametrize("name", sorted(ERRORS))
def test_a_request_with_a_missing_or_wrong_setting_is_refused_with_its_message(name):
    target, cli, shell, message = ERRORS[name]
    with pytest.raises(ConfigError) as raised:
        _plan(target, cli, shell)
    assert str(raised.value) == message


def test_login_runs_in_a_container_published_on_loopback():
    options, exec_options = split_plan(_plan("login", {**DEV, "USER": "adjuster"}))
    assert options[options.index("-p") : options.index("-p") + 2] == ["-p", "127.0.0.1:8976:8976"]
    assert "-i" in options
    assert TOKENS in options
    assert "AWS_PROFILE=admin-sandbox" in options and "AWS_REGION=eu-central-1" in options
    assert exec_options == ["--session", "--login", "adjuster"]


RECORD_REQUIRED = (
    "RECORD is required for 'audit-record': a record identifier of letters, digits and hyphens, "
    "e.g. make audit-record ENV=dev RECORD=CLM-1001"
)


@pytest.mark.parametrize(
    ("target", "cli", "message"),
    [
        ("logs", {}, "GROUP must be one of tokenizer, restorer, tools, agent, gateway-entry, "
                     "gateway-tools, invocations"),
        ("logs", {"GROUP": "vault"}, "GROUP must be one of tokenizer, restorer, tools, agent, "
                                     "gateway-entry, gateway-tools, invocations"),
        ("logs", {"GROUP": "tokenizer", "PATTERN": "x", "ERRORS": "1"},
         "give one of PATTERN, DIRECTION and ERRORS, not 2"),
        ("logs", {"GROUP": "tokenizer", "SINCE": "1h"},
         "SINCE must be a positive number of minutes, e.g. SINCE=60"),
        ("key-use", {"SINCE": "0"}, "SINCE must be a positive number of minutes, e.g. SINCE=60"),
        ("audit-record", {}, RECORD_REQUIRED),
        ("audit-record", {"RECORD": 'CLM" }'}, RECORD_REQUIRED),
    ],
)  # fmt: skip
def test_a_report_with_a_wrong_argument_is_refused(target, cli, message):
    with pytest.raises(ConfigError) as raised:
        _plan(target, {**DEV, **cli})
    assert str(raised.value) == message


def test_a_report_receives_only_its_own_arguments_of_the_command_line():
    cli = {**DEV, "GROUP": "restorer", "DIRECTION": "agent-response", "RECORD": "CLM-1"}
    options, _ = split_plan(_plan("logs", cli))
    assert "GROUP=restorer" in options and "DIRECTION=agent-response" in options
    assert "RECORD=CLM-1" not in options and "SINCE=" not in options
    options, _ = split_plan(_plan("audit-record", cli))
    assert "RECORD=CLM-1" in options and "GROUP=restorer" not in options


def test_the_reports_run_read_only_with_the_profile_of_their_role():
    for target, profile in (("status", "admin-sandbox"), ("key-use", "admin-sandbox")):
        options, _ = split_plan(_plan(target, DEV))
        assert f"AWS_PROFILE={profile}" in options and "/repo:/work:ro" in options
    options, _ = split_plan(_plan("backups", {"ENV": "prd"}))
    assert "AWS_PROFILE=backup-prod" in options


def test_refresh_login_runs_in_a_container():
    options, exec_options = split_plan(_plan("refresh-login", {**DEV, "USER": "adjuster"}))
    assert TOKENS in options and "AWS_PROFILE=admin-sandbox" in options
    assert exec_options == ["--session", "--refresh", "adjuster"]


def test_one_principal_for_two_account_roles_is_refused_in_the_prod_release_stage():
    shared = "arn:aws:iam::222222222222:role/b"
    with pytest.raises(ConfigError) as raised:
        _plan("bootstrap", {"ACCOUNT": "prodacct", "RESTORE_PRINCIPALS": f" {shared} "})
    assert str(raised.value) == (
        "BACKUP_ADMIN_PRINCIPALS and RESTORE_PRINCIPALS in [account.prodacct] of local.toml "
        f"both name {shared}: on an account in the prod release stage each account role has "
        "its own principals"
    )


def test_one_principal_for_two_account_roles_is_accepted_in_the_test_release_stage():
    assert _plan("bootstrap", {**SANDBOX, "PIPELINE_PRINCIPALS": KEYS})


def test_every_target_gets_the_terminal_when_make_has_one():
    tty = Host("/repo", "/home/op", "1000", "1000", IMAGE, tty=True)
    for target, cli in (
        ("deploy", DEV),
        ("erase", DEV),
        ("login", {**DEV, "USER": "a"}),
        ("users", DEV),
        ("lint", {}),
        ("synth", {}),
        ("checkov", {}),
    ):
        assert "-it" in _plan(target, cli, host=tty)


def test_without_a_terminal_only_targets_that_read_standard_input_keep_it():
    for target, cli in (("deploy", DEV), ("erase", DEV), ("login", {**DEV, "USER": "a"})):
        assert "-it" not in _plan(target, cli) and "-i" in _plan(target, cli)
    for target, cli in (("users", DEV), ("lint", {}), ("synth", {})):
        assert "-i" not in _plan(target, cli) and "-it" not in _plan(target, cli)


def test_run_passes_the_session_of_the_command_line_only():
    cli = {**DEV, "USER": "adjuster", "MODE": "model"}
    with_session = _plan("run", {**cli, "SESSION": "0b6f3c5e-7a1d-4c2b-9e8f-1d2c3b4a5f60"})
    assert "SESSION=0b6f3c5e-7a1d-4c2b-9e8f-1d2c3b4a5f60" in with_session
    assert not [a for a in _plan("run", cli) if a.startswith("SESSION")]
