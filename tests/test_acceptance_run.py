"""The acceptance tests run by pytest itself, with tests/acceptance_fakes.py in place of AWS:
the fixtures, the markers that select a run and the record it writes."""

import json
import os
import subprocess
import sys
from pathlib import Path

from acceptance.support import STOPPED, case_id, matrix_cases
from tests.acceptance_fakes import ACCOUNT, DIFFERENT, ENV

ROOT = Path(__file__).resolve().parents[1]
FAKES = ("-p", "tests.acceptance_fakes")
ENVIRONMENT = {"ENV": ENV, "ACCOUNT": ACCOUNT, "KEY_ADMIN_PROFILE": "keys"}
SETTINGS = (
    "ENV",
    "ACCOUNT",
    "ACCOUNT_NAME",
    "SEPARATION_PROFILES",
    "BOOTSTRAP_RELEASE_STAGE",
    "KEY_ADMIN_PROFILE",
)
DIFFERENT_TEST = f"acceptance/test_access.py::test_access_matrix[{case_id(DIFFERENT)}]"


def run(settings: dict, *arguments: str) -> subprocess.CompletedProcess:
    inherited = {k: v for k, v in os.environ.items() if k not in SETTINGS}
    command = [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "-q", "acceptance"]
    return subprocess.run(  # noqa: S603 - the interpreter of this run and fixed arguments
        [*command, *arguments],
        cwd=ROOT,
        env={**inherited, **settings},
        capture_output=True,
        text=True,
        check=False,
    )


def recorded(tmp_path: Path, settings: dict, marker: str) -> tuple[int, dict]:
    record = tmp_path / "record.json"
    result = run(settings, *FAKES, "-m", marker, f"--evidence={record}")
    assert record.exists(), result.stdout + result.stderr
    return result.returncode, json.loads(record.read_text())


def outcomes(document: dict) -> dict[str, str]:
    return {t["test"]: t["outcome"] for t in document["tests"]}


def test_without_an_environment_the_run_stops_and_writes_no_record(tmp_path):
    record = tmp_path / "record.json"
    result = run({}, "-m", "not erasure and not account", f"--evidence={record}")
    assert result.returncode == STOPPED
    assert "ENV is not set" in result.stdout + result.stderr
    assert not record.exists()


def test_a_profile_of_another_account_stops_the_run():
    result = run({"ENV": ENV, "ACCOUNT": "999999999999"}, *FAKES, "-m", "not account")
    assert result.returncode == STOPPED
    assert "not in the account of dev" in result.stdout + result.stderr


def test_the_tests_of_an_environment_pass_on_what_they_expect_and_fail_on_a_difference(tmp_path):
    code, document = recorded(tmp_path, ENVIRONMENT, "not erasure and not account")
    found = outcomes(document)
    assert code == 1
    assert document["target"] == ENV
    assert [test for test, outcome in found.items() if outcome != "passed"] == [DIFFERENT_TEST]
    assert len([t for t in found if "::test_access_matrix[" in t]) == len(matrix_cases())
    assert {t.split("::")[0] for t in found} == {
        f"acceptance/test_{name}.py"
        for name in (
            "access",
            "alerts",
            "conversation",
            "hmac_key",
            "injection_barriers",
            "invocation",
            "logs",
            "vault_table",
        )
    }
    different = next(t for t in document["tests"] if t["test"] == DIFFERENT_TEST)
    assert different == {
        "test": DIFFERENT_TEST,
        "outcome": "failed",
        "expected": "denied",
        "actual": "allowed",
        "detail": "ok",
    }


def test_a_run_without_paid_tests_makes_no_call_to_the_model(tmp_path):
    _, everything = recorded(tmp_path, ENVIRONMENT, "not erasure and not account")
    _, unpaid = recorded(tmp_path, ENVIRONMENT, "not erasure and not account and not paid")
    left_out = set(outcomes(everything)) - set(outcomes(unpaid))
    assert {t.split("::")[1].split("[")[0] for t in left_out} == {
        "test_adjuster_model_question_is_answered_without_tokens",
        "test_follow_up_question_is_answered_from_session_history",
        "test_model_run_leaves_no_plain_value",
        "test_national_id_written_by_model_is_masked_in_spans",
    }


def test_a_run_without_a_key_administrator_profile_stops_before_any_test():
    marker = "not erasure and not account"
    result = run({"ENV": ENV, "ACCOUNT": ACCOUNT}, *FAKES, "-m", marker, "-v")
    assert result.returncode == STOPPED
    assert "KEY_ADMIN_PROFILE is not set" in result.stdout + result.stderr
    assert "PASSED" not in result.stdout and "FAILED" not in result.stdout


def test_erasure_is_a_run_of_its_own(tmp_path):
    code, document = recorded(tmp_path, ENVIRONMENT, "erasure")
    assert code == 0
    assert document["tests"] == [
        {
            "test": "acceptance/test_erasure.py::"
            "test_erase_records_the_value_deletes_its_entries_and_replay_reads_the_register",
            "outcome": "passed",
            "tokensRestorableBefore": 1,
            "recordedErasures": 1,
        }
    ]


def test_the_account_roles_are_a_run_without_an_environment(tmp_path):
    settings = {
        "ACCOUNT": ACCOUNT,
        "ACCOUNT_NAME": "sandbox",
        "BOOTSTRAP_RELEASE_STAGE": "test",
        "SEPARATION_PROFILES": "keys deploy",
    }
    code, document = recorded(tmp_path, settings, "account")
    assert code == 0
    assert document["target"] == "sandbox"
    assert document["counts"] == {"passed": 3}
    assert document["tests"][0]["pairs"] == 4


def test_the_account_roles_without_profiles_to_try_stop_the_run():
    result = run({"ACCOUNT": ACCOUNT, "ACCOUNT_NAME": "sandbox"}, *FAKES, "-m", "account")
    assert result.returncode == STOPPED
    assert "SEPARATION_PROFILES is missing" in result.stdout + result.stderr
