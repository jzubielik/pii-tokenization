import os
import pty
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from ops import __main__ as cli
from ops import config, log, run
from ops.config import ConfigError, Request
from ops.plan import ACCOUNT_TARGETS, AWS, LOCAL, TEST_TARGETS, Host, plan, profile_var

HOST = Host("/repo", "/home/op", "1000", "1000", "img", tty=False)
ACCOUNT = {
    "ACCOUNT_ID": "111111111111",
    "REGION": "eu-central-1",
    "ADMIN_PROFILE": "admin",
    "PIPELINE_PROFILE": "pipeline",
    "BOOTSTRAP_RELEASE_STAGE": "test",
    "KEY_ADMIN_PRINCIPALS": "arn:aws:iam::111111111111:role/k",
    "PIPELINE_PRINCIPALS": "arn:aws:iam::111111111111:role/p",
    "BACKUP_ADMIN_PRINCIPALS": "arn:aws:iam::111111111111:role/b",
    "RESTORE_PRINCIPALS": "arn:aws:iam::111111111111:role/r",
}
DATA = {
    "account": {"sandbox": ACCOUNT},
    "env": {"dev": {"ACCOUNT": "sandbox", "LOGIN_SUFFIX": "0a1b2c3d"}},
}


def _plan(target, cli_vars, data=DATA, shell=()):
    return plan(target, HOST, Request(target, cli_vars, frozenset(shell)), data)[0]


# ---- Settings ------------------------------------------------------------------------------


def test_local_targets_need_no_configuration():
    for target in LOCAL:
        argv = _plan(target, {}, data={})
        assert argv[argv.index("img") + 1 :][:5] == ["python", "-m", "ops", "exec", target]
        assert "--session" not in argv


def test_a_missing_file_is_an_empty_configuration(tmp_path):
    assert config.load(tmp_path / "local.toml") == {}


def test_a_malformed_file_is_reported_without_a_traceback(tmp_path):
    path = tmp_path / "local.toml"
    path.write_text("[account.sandbox\n")
    with pytest.raises(ConfigError, match="^local.toml: "):
        config.load(path)


def test_tables_must_be_tables(tmp_path):
    path = tmp_path / "local.toml"
    path.write_text('account = "sandbox"\n')
    with pytest.raises(ConfigError, match=r"\[account\] holds only"):
        config.load(path)


def test_a_setting_outside_a_table_is_refused():
    data = {**DATA, "REGION": "eu-west-1", "PROFILE": "x"}
    with pytest.raises(ConfigError) as raised:
        _plan("whoami", {"ENV": "dev"}, data=data)
    assert str(raised.value) == (
        "REGION PROFILE in local.toml outside an [account.<name>] or [env.<env>] table: write "
        "them per account or environment (local.toml.example)"
    )


def test_a_value_must_be_a_string_or_an_integer():
    data = {"account": {"sandbox": {**ACCOUNT, "REGION": ["eu-west-1"]}}, "env": DATA["env"]}
    with pytest.raises(ConfigError, match="only strings and integers"):
        _plan("whoami", {"ENV": "dev"}, data=data)


def test_the_command_line_overrides_the_tables():
    argv = _plan("deploy", {"ENV": "dev", "REGION": "us-east-2", "LOG_RETENTION_DAYS": "7"})
    assert "AWS_REGION=us-east-2" in argv and "LOG_RETENTION_DAYS=7" in argv


def test_only_the_command_line_is_read(monkeypatch, tmp_path, capsysbinary):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "local.toml").write_text(
        '[account.sandbox]\nACCOUNT_ID = "111111111111"\nREGION = "r"\nPIPELINE_PROFILE = "p"\n'
        'BOOTSTRAP_RELEASE_STAGE = "test"\n'
        '[env.dev]\nACCOUNT = "sandbox"\nLOGIN_SUFFIX = "0a1b2c3d"\n'
    )
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("STACK", "Agent")
    monkeypatch.setenv("APPROVE", "never")
    code = cli.main(
        ["plan", "deploy", "--image", "img", "--repo", "/r", "--home", "/h", "--uid", "1"]
        + ["--gid", "1", "--set", "ENV", "--set", "APPROVE"]
    )
    assert code == 0
    argv = capsysbinary.readouterr().out.split(b"\0")
    assert argv[-1] == b""
    assert b"APPROVE=never" in argv and b"STACK=" in argv and b"STACK=Agent" not in argv


@pytest.mark.parametrize(
    ("target", "setting"),
    [
        ("deploy", "PIPELINE_PROFILE"),
        ("destroy", "PIPELINE_PROFILE"),
        ("import", "PIPELINE_PROFILE"),
        ("smoke-interceptor", "PIPELINE_PROFILE"),
        ("keys", "KEY_ADMIN_PROFILE"),
        ("keys-destroy", "KEY_ADMIN_PROFILE"),
        ("backup", "BACKUP_ADMIN_PROFILE"),
        ("backup-now", "BACKUP_ADMIN_PROFILE"),
        ("backup-destroy", "BACKUP_ADMIN_PROFILE"),
        ("restore", "RESTORE_PROFILE"),
        ("users", "ADMIN_PROFILE"),
        ("bootstrap", "ADMIN_PROFILE"),
        ("verify-destroyed", "ADMIN_PROFILE"),
        ("status", "ADMIN_PROFILE"),
        ("logs", "ADMIN_PROFILE"),
        ("audit-record", "ADMIN_PROFILE"),
        ("key-use", "ADMIN_PROFILE"),
        ("backups", "BACKUP_ADMIN_PROFILE"),
    ],
)
def test_profile_of_each_target(target, setting):
    assert profile_var(target) == setting


def test_profile_on_the_command_line_wins():
    assert "AWS_PROFILE=mine" in _plan("deploy", {"ENV": "dev", "PROFILE": "mine"})


def test_every_aws_target_checks_the_session_first():
    env_vars = {"ENV": "dev", "USER": "adjuster", "MODE": "scripted", "TOKEN": "none", "TOOL": "t",
                "GROUP": "tokenizer", "RECORD": "CLM-1001"}  # fmt: skip
    for target in AWS:
        cli_vars = {"ACCOUNT": "sandbox"} if target in ACCOUNT_TARGETS else env_vars
        cli_vars = {**cli_vars, "PROFILE": "p"}
        argv = _plan(target, cli_vars)
        assert "--session" in argv[argv.index("exec") :]


PROD = {
    "account": {"live": {**ACCOUNT, "BOOTSTRAP_RELEASE_STAGE": "prod"}},
    "env": {"prod": {"ACCOUNT": "live", "LOGIN_SUFFIX": "0a1b2c3d"}},
}


@pytest.mark.parametrize("target", sorted(TEST_TARGETS))
def test_the_targets_of_the_checks_are_refused_in_the_prod_release_stage(target):
    with pytest.raises(ConfigError, match=f"'{target}' needs the test release stage"):
        _plan(target, {"ENV": "prod", "USER": "adjuster"}, data=PROD)


def test_the_scripted_model_is_refused_in_the_prod_release_stage():
    with pytest.raises(ConfigError, match="SCRIPTED_MODEL"):
        _plan("deploy", {"ENV": "prod", "SCRIPTED_MODEL": "1"}, data=PROD)
    assert _plan("deploy", {"ENV": "prod"}, data=PROD)


def test_refresh_login_needs_a_user():
    with pytest.raises(ConfigError, match="USER is required for 'refresh-login'"):
        _plan("refresh-login", {"ENV": "dev"})


def test_measure_token_arguments_runs_in_the_evals_environment_and_writes_evidence():
    argv = _plan("measure-token-arguments", {"ENV": "dev"})
    assert argv[-3:] == ["/opt/evals/bin/python", "-m", "scripts.measure_token_arguments"]
    assert "/repo/docs/evidence:/work/docs/evidence" in argv


def test_eval_agent_passes_pilot_only_from_the_command_line_and_as_a_positive_number():
    assert not any(a.startswith("PILOT=") for a in _plan("eval-agent", {"ENV": "dev"}))
    assert "PILOT=20" in _plan("eval-agent", {"ENV": "dev", "PILOT": "20"})
    for value in ("0", "x", ""):
        with pytest.raises(ConfigError, match="PILOT must be a positive number"):
            _plan("eval-agent", {"ENV": "dev", "PILOT": value})


def command_of(argv: list[str]) -> list[str]:
    return argv[argv.index("--") + 1 :]


def marker_of(argv: list[str]) -> str:
    command = command_of(argv)
    return command[command.index("-m") + 1]


def test_the_tests_of_an_environment_refresh_both_logins_and_write_the_record_and_the_report():
    argv = _plan("test-env", {"ENV": "dev"})
    assert command_of(argv) == [
        "pytest",
        "-p",
        "no:cacheprovider",
        "-p",
        "no:hypothesispytest",
        "-v",
        "acceptance",
        "-m",
        "not erasure and not account",
        "--evidence=docs/evidence/environment-tests.json",
        "--junitxml=results/environment-tests.xml",
    ]
    exec_options = argv[argv.index("exec") : argv.index("--")]
    assert [exec_options[i + 1] for i, a in enumerate(exec_options) if a == "--refresh"] == [
        "adjuster",
        "intern",
    ]
    for path in ("docs/evidence", "results"):
        assert f"/repo/{path}:/work/{path}" in argv
    assert "AWS_PROFILE=admin" in argv


def test_only_the_tests_of_an_environment_receive_the_key_administrators_profile():
    data = {**DATA, "account": {"sandbox": {**ACCOUNT, "KEY_ADMIN_PROFILE": "keyadmin"}}}
    assert "KEY_ADMIN_PROFILE=keyadmin" in _plan("test-env", {"ENV": "dev"}, data)
    for target, given in (("test-erasure", {"ENV": "dev", "PROFILE": "eraser"}), ("flow", {})):
        assert not [a for a in _plan(target, given, data) if a.startswith("KEY_ADMIN_PROFILE=")]


def test_paid_tests_are_left_out_only_on_request():
    assert marker_of(_plan("test-env", {"ENV": "dev", "PAID": "1"})) == (
        "not erasure and not account"
    )
    assert marker_of(_plan("test-env", {"ENV": "dev", "PAID": "0"})) == (
        "not erasure and not account and not paid"
    )
    for value in ("no", ""):
        with pytest.raises(ConfigError, match="PAID must be 0"):
            _plan("test-env", {"ENV": "dev", "PAID": value})


def test_erasure_and_the_account_roles_are_runs_of_their_own():
    erasure = _plan("test-erasure", {"ENV": "dev", "PROFILE": "privacy"})
    assert marker_of(erasure) == "erasure"
    assert "AWS_PROFILE=privacy" in erasure
    assert "--evidence=docs/evidence/erasure-tests.json" in erasure
    account = _plan("test-account", {"ACCOUNT": "sandbox"})
    assert marker_of(account) == "account"
    assert "--evidence=docs/evidence/account-tests.json" in account
    assert "--refresh" not in erasure + account


def test_the_functions_package_holds_their_packages_and_the_pinned_sdk_of_the_agent():
    from infra.stacks.vault import LAMBDA_PACKAGES
    from ops.plan import LAMBDA_PACKAGE_SCRIPT

    assert f"cp -r {' '.join(sorted(LAMBDA_PACKAGES))} build/lambda/" in LAMBDA_PACKAGE_SCRIPT
    assert "--require-hashes -r lambdas/requirements.txt" in LAMBDA_PACKAGE_SCRIPT
    assert "'InvokeGuardrailChecks' in ops" in LAMBDA_PACKAGE_SCRIPT

    def pins(path):
        lines = Path(path).read_text().splitlines()
        return {line.split("==")[0]: line.split("==")[1].split()[0] for line in lines
                if "==" in line and not line.startswith(("#", " "))}  # fmt: skip

    functions, agent = pins("lambdas/requirements.txt"), pins("agent/requirements.txt")
    assert functions["boto3"] == agent["boto3"] and functions["botocore"] == agent["botocore"]


def test_an_unknown_target_is_refused():
    with pytest.raises(ConfigError, match="unknown target 'nope'"):
        _plan("nope", {})


def test_a_plan_error_is_logged_and_has_no_traceback(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ENV", "dev")
    code = cli.main(
        [
            "plan",
            "deploy",
            "--image",
            "i",
            "--repo",
            "/r",
            "--home",
            "/h",
            "--uid",
            "1",
            "--gid",
            "1",
        ]
        + ["--set", "ENV"]
    )
    err = capsys.readouterr().err
    assert code == 2
    assert "Traceback" not in err
    assert "error: ACCOUNT (an account name) is missing in [env.dev] of local.toml" in err
    (path,) = (tmp_path / "logs").iterdir()
    assert path.name.endswith("-deploy-dev.log")
    text = path.read_text()
    assert "target: deploy\nenv: dev\n" in text and "exit: 2" in text
    assert "ACCOUNT (an account name) is missing" in text


# ---- Logs ----------------------------------------------------------------------------------


def test_log_name_modes_header_and_footer(monkeypatch, tmp_path):
    monkeypatch.setattr(log, "LOG_DIR", tmp_path / "logs")
    entry = log.Log("deploy", "dev", "sandbox", "pipeline", "eu-central-1")
    entry.write(b"output\n")
    entry.close(3)
    assert stat.S_IMODE((tmp_path / "logs").stat().st_mode) == 0o700
    assert stat.S_IMODE(entry.path.stat().st_mode) == 0o600
    assert entry.path.name[:16].endswith("Z") and entry.path.name.endswith("-deploy-dev.log")
    text = entry.path.read_text()
    for line in ("target: deploy", "env: dev", "account: sandbox", "profile: pipeline"):
        assert line in text
    assert "region: eu-central-1" in text and "start: " in text
    assert "output\n---\nexit: 3\nduration: " in text


@pytest.mark.parametrize(
    "chunks",
    [
        [b"\x1b[1;32mPASSED\x1b[0m for \x1b]8;;https://x\x07link\x1b]8;;\x07\n"],
        # A sequence cut between two reads of the terminal.
        [b"\x1b[1;", b"32mPASSED\x1b", b"[0m for \x1b]8;;https://x\x07link\x1b]8;;", b"\x1b\\\n"],
    ],
)
def test_the_log_leaves_out_terminal_escape_sequences(monkeypatch, tmp_path, chunks):
    monkeypatch.setattr(log, "LOG_DIR", tmp_path / "logs")
    entry = log.Log("checkov", "", "", "", "")
    for chunk in chunks:
        entry.write(chunk)
    entry.close(0)
    assert "PASSED for link\n---\nexit: 0" in entry.path.read_text()


def test_the_log_drops_an_unfinished_escape_sequence_at_the_end(monkeypatch, tmp_path):
    monkeypatch.setattr(log, "LOG_DIR", tmp_path / "logs")
    entry = log.Log("lint", "", "", "", "")
    entry.write(b"done\n\x1b[1;3")
    entry.close(0)
    assert "done\n---\nexit: 0" in entry.path.read_text()


def test_log_names_do_not_collide_and_omit_an_invalid_env(monkeypatch, tmp_path):
    monkeypatch.setattr(log, "LOG_DIR", tmp_path)
    first = log.Log("lint", "", "", "", "")
    second = log.Log("lint", "", "", "", "")
    third = log.Log("deploy", "../x", "", "", "")
    for opened in (first, second, third):
        opened.close(0)
    assert first.path != second.path
    assert third.path.name.endswith("-deploy.log")


# ---- exec ----------------------------------------------------------------------------------


def test_split_steps():
    options, steps = run.split_steps(["t", "--session", "--", "a", "b", "--then", "c"])
    assert options == ["t", "--session"] and steps == [["a", "b"], ["c"]]
    assert run.split_steps(["t", "--refresh", "u"]) == (["t", "--refresh", "u"], [])


def _logged(monkeypatch, tmp_path):
    monkeypatch.setattr(log, "LOG_DIR", tmp_path)
    monkeypatch.setenv("ENV", "dev")
    return lambda: next(tmp_path.iterdir()).read_text()


def test_exec_without_a_terminal_logs_both_streams_and_stops_at_a_failure(
    monkeypatch, tmp_path, capfd
):
    text = _logged(monkeypatch, tmp_path)
    with open(os.devnull) as no_terminal:
        monkeypatch.setattr(sys, "stdin", no_terminal)
        code = run.execute(
            "flow",
            [["sh", "-c", "echo out; echo err >&2; exit 3"], ["sh", "-c", "echo never"]],
            ["said"],
            False,
            [],
            None,
        )
    captured = capfd.readouterr()
    assert code == 3
    assert "said\nout\n" in captured.out and "err\n" in captured.err
    assert "log: " in captured.err and "never" not in captured.out
    assert "out\n" in text() and "err\n" in text() and "exit: 3" in text()


def test_exec_reports_a_missing_session_without_running_the_command(monkeypatch, tmp_path, capfd):
    text = _logged(monkeypatch, tmp_path)

    def no_session(profile):
        raise run.StepError(f"error: profile {profile} has no valid session (expired)")

    monkeypatch.setattr(run, "check_session", no_session)
    monkeypatch.setenv("AWS_PROFILE", "p")
    code = run.execute("deploy", [["sh", "-c", "echo ran"]], [], True, [], None)
    captured = capfd.readouterr()
    assert code == 1 and "ran" not in captured.out
    assert "profile p has no valid session" in captured.err and "exit: 1" in text()


def test_exec_refreshes_logins_before_the_command(monkeypatch, tmp_path):
    _logged(monkeypatch, tmp_path)
    monkeypatch.setattr(run, "login_endpoints", lambda env: ("https://d", "cid"))
    ran = []
    monkeypatch.setattr(run, "run_step", lambda argv, _log: ran.append(argv) or 0)
    assert run.execute("test-env", [["cmd"]], [], False, ["adjuster", "intern"], None) == 0
    assert ran[0][:3] == ["python", "scripts/auth.py", "--refresh"]
    assert ran[0][-4:] == ["--env", "dev", "--user", "adjuster"]
    assert "https://pii-token-dev.invalid/agent" in ran[0]
    assert ran[1][-1] == "intern" and ran[2] == ["cmd"]


def test_exec_login_listens_in_the_container_and_prints_the_address(monkeypatch, tmp_path):
    _logged(monkeypatch, tmp_path)
    monkeypatch.setattr(run, "login_endpoints", lambda env: ("https://d", "cid"))
    ran = []
    monkeypatch.setattr(run, "run_step", lambda argv, _log: ran.append(argv) or 0)
    assert run.execute("login", [], [], False, [], "adjuster") == 0
    (argv,) = ran
    assert "--refresh" not in argv and "--print-url" in argv
    assert argv[argv.index("--listen-host") + 1] == "0.0.0.0"  # noqa: S104 - compared, not bound


def test_exec_under_a_terminal_keeps_hidden_input_out_of_the_log(tmp_path):
    """The container's terminal is replaced by a pseudo-terminal of the test; the child asks
    for a value as erase does (getpass). execute runs in a process of its own, because it forks
    and the process of the tests has a second thread (the jsii kernel of the infra tests)."""
    asks = (
        "import getpass, sys; v = getpass.getpass('value: '); "
        "print('tty' if sys.stdin.isatty() else 'pipe', len(v)); sys.exit(4)"
    )
    script = (
        "import sys\n"
        "from pathlib import Path\n"
        "from ops import log, run\n"
        f"log.LOG_DIR = Path({str(tmp_path)!r})\n"
        f"sys.exit(run.execute('erase', [[sys.executable, '-c', {asks!r}]], [], False, [], None))\n"
    )
    keyboard, terminal = pty.openpty()

    def type_value():
        time.sleep(1)
        os.write(keyboard, b"s3cret-value\r")

    typist = threading.Thread(target=type_value)
    typist.start()
    try:
        done = subprocess.run(  # noqa: S603 - the interpreter of the test with a fixed script
            [sys.executable, "-c", script],
            stdin=terminal,
            capture_output=True,
            text=True,
            env={**os.environ, "ENV": "dev"},
            timeout=60,
            check=False,
        )
    finally:
        typist.join()
        os.close(terminal)
        os.close(keyboard)
    text = next(tmp_path.iterdir()).read_text()
    assert done.returncode == 4
    assert "tty 12" in done.stdout and "s3cret" not in done.stdout
    assert "value: " in text and "tty 12" in text and "s3cret" not in text


# ---- Repository ----------------------------------------------------------------------------


def test_logs_and_local_toml_are_ignored():
    ignored = (Path(__file__).parent.parent / ".gitignore").read_text().split()
    assert {"logs/", "local.toml"} <= set(ignored)


def test_the_example_parses_and_has_a_table_of_each_kind():
    data = config.load(Path(__file__).parent.parent / "local.toml.example")
    assert set(data) == {"account", "env"}
    assert set(data["account"]["sandbox"]) <= set(config.ACCOUNT_VARS)
    assert set(data["env"]["pr-1"]) <= set(config.ENV_VARS)
