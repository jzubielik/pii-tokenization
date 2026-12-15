"""ops plan against the commands of the Makefile it replaced.

tests/data/makefile_commands.json holds ``make -n`` of every scenario below, recorded with the
Makefile before ops/ and a local.mk with the settings of CONFIG (the repository path replaced by
/repo, HOME=/home/op, uid and gid 1000). Each plan must give the same docker arguments, apart
from these intended differences:

- every container mounts logs/ read-write and runs its command through ``python -m ops exec``;
- the host's ``aws sts get-caller-identity`` becomes ``ops exec --session`` in the container;
- the host's login refresh (scripts/auth.py --refresh, make refresh-login) becomes
  ``ops exec --refresh <user>``, with ~/.config/pii-tokenization mounted read-write;
- synth runs its three commands in one container, the first one's, then checks the CDK feature
  flags of cdk.json;
- run passes PROMPT with the command line's value (the Makefile's bare ``-e PROMPT`` let the
  shell's PROMPT through); users mounts state/ for its passwords file;
- login and refresh-login, which ran on the host, run in a container;
- checkov lists every check, not only the failed ones (no ``--quiet``), and runs once per
  directory: given both in one run, it reported on cdk.out only;
- test measures coverage (``--cov``);
- the probes mount docs/evidence for their evidence, in place of results/;
- with make's terminal every target gets one, not only those that read standard input.
"""

from __future__ import annotations

import json
import re
import shlex
import tomllib
from pathlib import Path

import pytest

from ops.config import ConfigError, Request
from ops.plan import CHECKOV, FLAGS_CHECK, THEN, Host, plan

BASELINE = json.loads((Path(__file__).parent / "data" / "makefile_commands.json").read_text())
IMAGE = "pii-tokenization-tools"
HOST = Host("/repo", "/home/op", "1000", "1000", IMAGE, tty=False)
KEYS = (
    "arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/*/"
    "AWSReservedSSO_Keys_????????????????"
)

SANDBOX_BACKUP = "arn:aws:iam::111111111111:role/backup"
SANDBOX_RESTORE = "arn:aws:iam::111111111111:role/restore"
# The backup and restore roles exist on a test account too (docs/adr/0018), so its settings
# name their principals; the sandbox account of the recording had none.
SANDBOX_BACKUP_SETTINGS = {
    "BACKUP_ADMIN_PRINCIPALS=": f"BACKUP_ADMIN_PRINCIPALS={SANDBOX_BACKUP}",
    "RESTORE_PRINCIPALS=": f"RESTORE_PRINCIPALS={SANDBOX_RESTORE}",
}

# The settings of the local.mk the commands were recorded with, and the two settings above.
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
BACKUP_ADMIN_PRINCIPALS = "@SANDBOX_BACKUP@"
RESTORE_PRINCIPALS = "@SANDBOX_RESTORE@"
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
    .replace("@SANDBOX_BACKUP@", SANDBOX_BACKUP)
    .replace("@SANDBOX_RESTORE@", SANDBOX_RESTORE)
)

DEV = {"ENV": "dev"}
SANDBOX = {"ACCOUNT": "sandbox"}
# Scenario: (target, command line variables, guarded variables set in the shell).
SCENARIOS: dict[str, tuple[str, dict[str, str], tuple[str, ...]]] = {
    "secrets": ("secrets", {}, ()),
    "lint": ("lint", {}, ()),
    "test": ("test", {}, ()),
    "flow": ("flow", {}, ()),
    "injection": ("injection", {}, ()),
    "synth": ("synth", {}, ()),
    "checkov": ("checkov", {}, ()),
    "package": ("package", {}, ()),
    "regex-ref": ("regex-ref", {}, ()),
    "whoami": ("whoami", DEV, ()),
    "model-route": ("model-route", DEV, ()),
    "preflight": ("preflight", SANDBOX, ()),
    "bootstrap": ("bootstrap", SANDBOX, ()),
    "bootstrap-prod": ("bootstrap", {"ACCOUNT": "prodacct"}, ()),
    "account-observability": ("account-observability", SANDBOX, ()),
    "observability": ("observability", DEV, ()),
    "unbootstrap": ("unbootstrap", SANDBOX, ()),
    "deploy": ("deploy", {**DEV, "STACK": "Agent", "APPROVE": "never"}, ()),
    "keys": ("keys", {"ENV": "prd"}, ()),
    "keys-destroy": ("keys-destroy", {"ENV": "prd", "CONFIRM": "PiiToken-prd-Keys"}, ()),
    "backup": ("backup", {"ENV": "prd"}, ()),
    "backup-now": ("backup-now", {"ENV": "prd", "DAYS": "7"}, ()),
    "backup-destroy": ("backup-destroy", {"ENV": "prd"}, ()),
    "restore": (
        "restore",
        {"ENV": "prd", "RECOVERY_POINT": "arn:aws:backup:eu-west-1:222222222222:recovery-point:x"},
        (),
    ),
    "users": ("users", DEV, ()),
    "users-profile": ("users", {**DEV, "PROFILE": "someone"}, ()),
    "erase": ("erase", {**DEV, "KIND": "NATIONAL_ID", "PROFILE": "eraser"}, ()),
    "login": ("login", {**DEV, "USER": "adjuster"}, ()),
    "login-print": ("login", {**DEV, "USER": "adjuster", "PRINT": "1"}, ()),
    "smoke-interceptor": ("smoke-interceptor", DEV, ()),
    "verify-regex-engines": ("verify-regex-engines", DEV, ()),
    "destroy": ("destroy", {**DEV, "PURGE": "1", "CONFIRM": "x"}, ()),
    "import-plan": ("import-plan", DEV, ()),
    "import": ("import", DEV, ()),
    "mcp": (
        "mcp",
        {
            **DEV,
            "USER": "adjuster",
            "TOKEN": "exchanged",
            "TOOL": "Claims___get_claim",
            "ARGS": '{"claim_id": "C-1"}',
        },
        (),
    ),
    "mcp-none": (
        "mcp",
        {**DEV, "USER": "intern", "TOKEN": "none", "TOOL": "Claims___get_claim"},
        (),
    ),
    "run": (
        "run",
        {**DEV, "USER": "adjuster", "MODE": "model", "PROMPT": "what is the claim?"},
        (),
    ),
    "run-direct": ("run-direct", {**DEV, "USER": "adjuster"}, ()),
    "verify-destroyed": ("verify-destroyed", DEV, ()),
    "verify-unbootstrapped": ("verify-unbootstrapped", SANDBOX, ()),
    "refresh-login": ("refresh-login", {**DEV, "USER": "adjuster"}, ()),
    "probe-patterns": ("probe-patterns", DEV, ()),
    "verify-client-id": ("verify-client-id", DEV, ()),
    "verify-policy-order": ("verify-policy-order", DEV, ()),
}

# The Makefile's message, and the plan's: the same check, local.mk's names given as local.toml's.
ERRORS: dict[str, tuple[str, dict[str, str], tuple[str, ...], str, str]] = {
    "e-env-missing": (
        "deploy",
        {},
        (),
        "ENV is required for 'deploy', e.g. make deploy ENV=dev",
        "ENV is required for 'deploy', e.g. make deploy ENV=dev",
    ),
    "e-env-shell": (
        "deploy",
        {},
        ("ENV",),
        "ENV comes from your shell environment; 'deploy' accepts ENV only on the make command "
        "line, e.g. make deploy ENV=dev",
        "ENV comes from your shell environment; 'deploy' accepts ENV only on the make command "
        "line, e.g. make deploy ENV=dev",
    ),
    "e-env-invalid": (
        "deploy",
        {"ENV": "Dev"},
        (),
        "invalid ENV 'Dev': lowercase letters and digits with single inner hyphens, starting "
        "with a letter, at most 15 characters (infra/naming.py)",
        "invalid ENV 'Dev': lowercase letters and digits with single inner hyphens, starting "
        "with a letter, at most 15 characters (e.g. dev, qa-2)",
    ),
    "e-env-long": (
        "deploy",
        {"ENV": "abcdefghijklmnop"},
        (),
        "invalid ENV 'abcdefghijklmnop': lowercase letters and digits with single inner "
        "hyphens, starting with a letter, at most 15 characters (infra/naming.py)",
        "invalid ENV 'abcdefghijklmnop': lowercase letters and digits with single inner "
        "hyphens, starting with a letter, at most 15 characters (e.g. dev, qa-2)",
    ),
    "e-account-cli": (
        "deploy",
        {**DEV, "ACCOUNT": "sandbox"},
        (),
        "'deploy' takes the account from ACCOUNT_dev in local.mk, not from the command line",
        "'deploy' takes the account from ACCOUNT in [env.dev] of local.toml, not from the "
        "command line",
    ),
    "e-account-missing": (
        "deploy",
        {"ENV": "unknown"},
        (),
        "ACCOUNT_unknown (an account name) is missing in local.mk",
        "ACCOUNT (an account name) is missing in [env.unknown] of local.toml",
    ),
    "e-suffix-missing": (
        "deploy",
        {"ENV": "nosuffix"},
        (),
        "LOGIN_SUFFIX_nosuffix is missing in local.mk",
        "LOGIN_SUFFIX is missing in [env.nosuffix] of local.toml",
    ),
    "e-shell-config": (
        "whoami",
        DEV,
        ("ACCOUNT", "PROFILE"),
        "ACCOUNT PROFILE set only in your shell environment; 'whoami' takes them only from the "
        "make command line or local.mk",
        "ACCOUNT PROFILE set only in your shell environment; 'whoami' takes them only from the "
        "make command line or local.toml",
    ),
    "e-account-id-missing": (
        "whoami",
        {"ENV": "noacct"},
        (),
        "ACCOUNT_ID for account 'missing' is missing for 'whoami': see local.mk.example",
        "ACCOUNT_ID for account 'missing' is missing for 'whoami': see local.toml.example",
    ),
    "e-profile-missing": (
        "backup-now",
        DEV,
        (),
        "PROFILE for account 'sandbox' is missing for 'backup-now': see local.mk.example",
        "PROFILE for account 'sandbox' is missing for 'backup-now': see local.toml.example",
    ),
    "e-acct-env": (
        "preflight",
        {**SANDBOX, **DEV},
        (),
        "'preflight' is an account target: ACCOUNT=<name>, not ENV",
        "'preflight' is an account target: ACCOUNT=<name>, not ENV",
    ),
    "e-acct-missing": (
        "preflight",
        {},
        (),
        "'preflight' needs ACCOUNT=<name> on the command line (an account block in local.mk), "
        "e.g. make preflight ACCOUNT=sandbox",
        "'preflight' needs ACCOUNT=<name> on the command line (an [account.<name>] table in "
        "local.toml), e.g. make preflight ACCOUNT=sandbox",
    ),
    "e-boot-principals": (
        "bootstrap",
        {**SANDBOX, "KEY_ADMIN_PRINCIPALS": ""},
        (),
        "KEY_ADMIN_PRINCIPALS_sandbox is missing in local.mk: the principals the role trusts "
        "(local.mk.example)",
        "KEY_ADMIN_PRINCIPALS is missing in [account.sandbox] of local.toml: the principals the "
        "role trusts (local.toml.example)",
    ),
    "e-boot-prod-principals": (
        "bootstrap",
        {"ACCOUNT": "prodacct", "RESTORE_PRINCIPALS": ""},
        (),
        "RESTORE_PRINCIPALS_prodacct is missing in local.mk: the principals the role trusts "
        "(local.mk.example)",
        "RESTORE_PRINCIPALS is missing in [account.prodacct] of local.toml: the principals the "
        "role trusts (local.toml.example)",
    ),
    "e-boot-stage": (
        "bootstrap",
        {**SANDBOX, "BOOTSTRAP_RELEASE_STAGE": "dev"},
        (),
        "BOOTSTRAP_RELEASE_STAGE_sandbox must be test or prod in local.mk",
        "BOOTSTRAP_RELEASE_STAGE in [account.sandbox] of local.toml must be test or prod",
    ),
    "e-login-user": (
        "login",
        DEV,
        (),
        "USER is required for 'login', e.g. make login ENV=dev USER=adjuster",
        "USER is required for 'login', e.g. make login ENV=dev USER=adjuster",
    ),
    "e-mcp-user": (
        "mcp",
        DEV,
        (),
        "USER is required for 'mcp', e.g. make mcp ENV=dev USER=adjuster TOKEN=exchanged "
        "TOOL=Claims___get_claim",
        "USER is required for 'mcp', e.g. make mcp ENV=dev USER=adjuster TOKEN=exchanged "
        "TOOL=Claims___get_claim",
    ),
    "e-mcp-token": (
        "mcp",
        {**DEV, "USER": "adjuster", "TOKEN": "bad"},
        (),
        "TOKEN must be exchanged, login or none",
        "TOKEN must be exchanged, login or none",
    ),
    "e-mcp-tool": (
        "mcp",
        {**DEV, "USER": "adjuster", "TOKEN": "none"},
        (),
        "TOOL is required for 'mcp', e.g. TOOL=Claims___get_claim",
        "TOOL is required for 'mcp', e.g. TOOL=Claims___get_claim",
    ),
    "e-run-user": (
        "run",
        DEV,
        (),
        "USER is required for 'run', e.g. make run ENV=dev USER=adjuster MODE=scripted",
        "USER is required for 'run', e.g. make run ENV=dev USER=adjuster MODE=scripted",
    ),
    "e-run-mode": (
        "run",
        {**DEV, "USER": "adjuster", "MODE": "x"},
        (),
        "MODE must be scripted or model",
        "MODE must be scripted or model",
    ),
    "e-run-direct-user": (
        "run-direct",
        DEV,
        (),
        "USER is required for 'run-direct', e.g. make run-direct ENV=dev USER=adjuster",
        "USER is required for 'run-direct', e.g. make run-direct ENV=dev USER=adjuster",
    ),
}

LOGS = ["-v", "/repo/logs:/work/logs"]
TOKENS_RW = ["-v", "/home/op/.config/pii-tokenization:/tmp/.config/pii-tokenization"]
# make users writes the passwords to state/users/<env>.txt instead of printing them.
INTENDED = {"users": (["-v", "/repo/state:/work/state"],)}
# Settings of the environment added after the Makefile's commands were recorded.
SCRIPTED_MODEL = ["-e", "SCRIPTED_MODEL="]
MODEL = ["-e", "MODEL="]
# Settings of make restore added after the Makefile's commands were recorded.
RESTORE_JOB = ["-e", "RESTORE_JOB="]
PITR = (["-e", "POINT_IN_TIME="], ["-e", "FROM_PITR="], ["-e", "RESTORE_EXECUTION="])
# A setting of make destroy added after the Makefile's commands were recorded.
KEEP_KEYS = ["-e", "KEEP_KEYS="]
# A setting of the account added after the Makefile's commands were recorded, and the two roles
# it names in the placeholder principals of make synth.
TESTERS = ["-e", "TESTER_PRINCIPALS="]
CHECK = '["arn:aws:iam::000000000000:role/check"]'
RECORDED_READERS = f'"eraser":{CHECK}}}'
PLANNED_READERS = f'"eraser":{CHECK},"tester":{CHECK},"probe":{CHECK}}}'
# The probes write their evidence to docs/evidence, kept in the repository.
RESULTS_MOUNT = "/repo/results:/work/results"
EVIDENCE_MOUNT = "/repo/docs/evidence:/work/docs/evidence"


def _plan(target: str, cli: dict[str, str], shell=(), host: Host = HOST) -> list[str]:
    argv, _ = plan(target, host, Request(target, dict(cli), frozenset(shell)), CONFIG)
    return argv


def _flat(arg: str) -> str:
    """A shell script compared without its line breaks and indentation."""
    return " ".join(arg.split())


def baseline_commands(name: str) -> list[list[str]]:
    """Each command of the recorded recipe, split into arguments, `&&` chains apart."""
    text = BASELINE[name]["stdout"].replace("\\\n", " ")
    commands: list[list[str]] = []
    for line in text.splitlines():
        current: list[str] = []
        for token in shlex.split(line):
            if token == "&&":
                commands.append(current)
                current = []
            else:
                current.append(token)
        commands.append(current)
    return commands


def docker_runs(name: str) -> list[list[str]]:
    return [[_flat(a) for a in c[1:]] for c in baseline_commands(name) if c[:1] == ["docker"]]


def host_session_profiles(name: str) -> list[str]:
    return [c[4] for c in baseline_commands(name) if c[:3] == ["aws", "sts", "get-caller-identity"]]


def host_refreshed_users(name: str) -> list[str]:
    text = BASELINE[name]["stdout"]
    users = re.findall(r"auth\.py --refresh .*?--user (\S+)", text, re.S)
    users += re.findall(r"refresh-login USER=(\S+)", text)
    return list(dict.fromkeys(users))


def split_plan(argv: list[str]) -> tuple[list[str], list[str], list[list[str]]]:
    """(docker options, ops exec options, commands) of a plan."""
    at = argv.index(IMAGE)
    options, command = argv[:at], argv[at + 1 :]
    assert command[:4] == ["python", "-m", "ops", "exec"]
    if "--" in command:
        cut = command.index("--")
        exec_options, rest = command[5:cut], command[cut + 1 :]
    else:
        exec_options, rest = command[5:], []
    steps: list[list[str]] = [[]] if rest else []
    for arg in rest:
        if arg == THEN:
            steps.append([])
        else:
            steps[-1].append(_flat(arg))
    return options, exec_options, steps


def without(options: list[str], *pairs: list[str]) -> list[str]:
    result = list(options)
    for pair in pairs:
        for i in range(len(result) - 1):
            if result[i : i + 2] == pair:
                del result[i : i + 2]
                break
    return result


def exec_values(exec_options: list[str], flag: str) -> list[str]:
    return [exec_options[i + 1] for i, a in enumerate(exec_options) if a == flag]


SAME_CONTAINER = sorted(set(SCENARIOS) - {"synth", "login", "login-print", "refresh-login"})


@pytest.mark.parametrize("name", SAME_CONTAINER)
def test_plan_runs_the_makefiles_container(name):
    target, cli, shell = SCENARIOS[name]
    assert BASELINE[name]["rc"] == 0
    options, exec_options, steps = split_plan(_plan(target, cli, shell))
    assert options[-2:] == LOGS
    recorded = docker_runs(name)[-1]
    if "PROMPT" in recorded:
        # The Makefile passed PROMPT from make's environment, the shell's included; the plan
        # passes the command line's value, and nothing when it has none.
        at = recorded.index("PROMPT")
        recorded[at - 1 : at + 1] = ["-e", f"PROMPT={cli['PROMPT']}"] if "PROMPT" in cli else []
    if target == "checkov":
        recorded = [
            a.replace("checkov --quiet ", "checkov ").replace(
                "-d cdk.out -d infra/bootstrap", f"-d cdk.out && {CHECKOV} -d infra/bootstrap"
            )
            for a in recorded
        ]
    if target == "test":
        recorded = [*recorded, "--cov"]
    if target.startswith("probe-"):
        recorded = [EVIDENCE_MOUNT if a == RESULTS_MOUNT else a for a in recorded]
    recorded = [SANDBOX_BACKUP_SETTINGS.get(a, a) for a in recorded]
    at = recorded.index(IMAGE)
    added = (SCRIPTED_MODEL, MODEL, RESTORE_JOB, *PITR, KEEP_KEYS, TESTERS)
    intended = (LOGS, TOKENS_RW, *added, *INTENDED.get(target, ()))
    assert without(options, *intended) == recorded[:at]
    if target == "whoami":
        # The Makefile asked the AWS CLI for the account; the plan asks the SDK, with the same
        # three values.
        assert steps[0][:2] == ["python", "-c"]
        assert steps[0][3:] == ["111111111111", "sandbox", "admin-sandbox"]
        return
    assert steps == [recorded[at + 1 :]]


@pytest.mark.parametrize("name", SAME_CONTAINER)
def test_host_steps_move_into_the_container(name):
    target, cli, shell = SCENARIOS[name]
    options, exec_options, _ = split_plan(_plan(target, cli, shell))
    profiles = host_session_profiles(name)
    assert ("--session" in exec_options) == bool(profiles)
    if profiles:
        assert f"AWS_PROFILE={profiles[-1]}" in options
    refreshed = host_refreshed_users(name)
    assert exec_values(exec_options, "--refresh") == refreshed
    assert (TOKENS_RW[1] in options) == bool(refreshed)


def test_synth_runs_its_three_commands_in_the_first_ones_container_then_the_flags_check():
    options, exec_options, steps = split_plan(_plan("synth", {}))
    recorded = docker_runs("synth")[-3:]
    first = recorded[0]
    at = first.index(IMAGE)
    assert without(options, LOGS) == first[:at]
    assert steps[:3] == [
        [a.replace(RECORDED_READERS, PLANNED_READERS) for a in run[run.index(IMAGE) + 1 :]]
        for run in recorded
    ]
    assert steps[3:] == [["sh", "-c", FLAGS_CHECK]]
    assert exec_options == []


@pytest.mark.parametrize("name", ["login", "login-print"])
def test_login_runs_in_a_container_published_on_loopback(name):
    target, cli, _ = SCENARIOS[name]
    assert "scripts/auth.py --login-domain" in BASELINE[name]["stdout"]
    options, exec_options, steps = split_plan(_plan(target, cli))
    assert options[options.index("-p") : options.index("-p") + 2] == ["-p", "127.0.0.1:8976:8976"]
    assert "-i" in options
    assert TOKENS_RW[1] in options
    assert "AWS_PROFILE=admin-sandbox" in options and "AWS_REGION=eu-central-1" in options
    assert exec_options == ["--session", "--login", "adjuster"]
    assert steps == []


def test_refresh_login_runs_in_a_container():
    assert "--refresh" in BASELINE["refresh-login"]["stdout"]
    options, exec_options, steps = split_plan(_plan("refresh-login", {**DEV, "USER": "adjuster"}))
    assert TOKENS_RW[1] in options and "AWS_PROFILE=admin-sandbox" in options
    assert exec_options == ["--session", "--refresh", "adjuster"]
    assert steps == []


def test_every_recorded_target_is_planned():
    recorded = {name for name in BASELINE if not name.startswith("e-")}
    assert recorded == set(SCENARIOS)


@pytest.mark.parametrize("name", sorted(ERRORS))
def test_errors_are_the_makefiles(name):
    target, cli, shell, old, new = ERRORS[name]
    assert BASELINE[name]["rc"] != 0
    assert f"*** {old}.  Stop." in BASELINE[name]["stderr"]
    with pytest.raises(ConfigError) as raised:
        _plan(target, cli, shell)
    assert str(raised.value) == new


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
