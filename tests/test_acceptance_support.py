import json

import pytest

from acceptance import support
from acceptance import test_access as access
from scripts.verify_read_access import MATRIX, Outcome, allowed, denied

OPERATION, IDENTITY = "question through the Agent target", "intern"


def test_a_refusal_of_a_script_stops_the_run_with_its_message():
    def missing_login():
        raise SystemExit("'intern' is not logged in: make login ENV=dev USER=intern")

    with pytest.raises(pytest.exit.Exception, match="make login ENV=dev USER=intern") as stopped:
        support.stop_unless_ready(missing_login)
    assert stopped.value.returncode == support.STOPPED


def test_a_ready_precondition_returns_its_result():
    assert support.stop_unless_ready(lambda: {"Users": {}}) == {"Users": {}}


def test_a_profile_of_another_account_stops_the_run():
    with pytest.raises(pytest.exit.Exception, match="not in the account of dev"):
        support.require_account("111111111111", "222222222222", "dev")


def test_a_profile_of_the_environments_account_passes():
    support.require_account("111111111111", "111111111111", "dev")


def test_the_matrix_cases_are_every_cell_once():
    cases = support.matrix_cases()
    assert len(cases) == sum(len(row) for row in MATRIX.values())
    assert len({support.case_id(case) for case in cases}) == len(cases)
    assert (OPERATION, IDENTITY) in cases


@pytest.mark.parametrize(
    ("when", "outcome", "expected"),
    [
        ("call", "passed", "passed"),
        ("call", "failed", "failed"),
        ("setup", "skipped", "skipped"),
        ("setup", "failed", "error"),
        ("setup", "passed", None),
        ("teardown", "passed", None),
        ("teardown", "failed", "error"),
    ],
)
def test_one_outcome_is_recorded_per_test(when, outcome, expected):
    assert support.recorded_outcome(when, outcome) == expected


def test_the_summary_counts_outcomes_and_keeps_the_properties():
    records = [
        support.record("a.py::test_x[1]", "passed", [("actual", "denied"), ("detail", "403")]),
        support.record("a.py::test_x[2]", "failed", [("actual", "allowed"), ("detail", "200")]),
        support.record("a.py::test_y", "passed", []),
    ]
    got = support.summary("2026-12-12T10:00:00+00:00", "dev", records)
    assert got["counts"] == {"passed": 2, "failed": 1}
    assert got["target"] == "dev"
    assert got["tests"][1] == {
        "test": "a.py::test_x[2]",
        "outcome": "failed",
        "actual": "allowed",
        "detail": "200",
    }


RECORD = {"requestId": "r", "direction": "tool-response", "outcome": "result_withheld"}


@pytest.mark.parametrize(
    "message",
    [
        json.dumps(RECORD),
        f"[INFO]\t2026-12-12T10:00:00.000Z\t6f1c\t{json.dumps(RECORD)}\n",
        json.dumps({"level": "INFO", "message": json.dumps(RECORD)}),
    ],
)
def test_a_functions_record_is_read_in_each_log_format(message):
    assert support.json_record(message) == RECORD


@pytest.mark.parametrize("message", ["START RequestId: 6f1c", "INIT {broken", "[1, 2]", ""])
def test_a_log_line_without_a_record_is_none(message):
    assert support.json_record(message) is None


def test_matching_keeps_the_records_with_every_field():
    other = {"direction": "tool-response", "outcome": "passed"}
    messages = [json.dumps(RECORD), json.dumps(other), "END RequestId: 6f1c"]
    assert support.matching(messages, {"direction": "tool-response"}) == [RECORD, other]
    assert support.matching(messages, {"outcome": "result_withheld"}) == [RECORD]
    assert support.matching(messages, {"outcome": "result_withheld", "status": 403}) == []


class Clock:
    def __init__(self):
        self.now = 0.0

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


def test_wait_for_returns_once_something_is_found():
    clock = Clock()
    assert support.wait_for(lambda: ["x"] if clock.now >= 30 else [], 60, clock) == ["x"]
    assert clock.now == 30


def test_wait_for_gives_the_last_result_after_the_wait():
    clock = Clock()
    assert support.wait_for(list, 60, clock) == []
    assert 60 < clock.now <= 75


def test_the_answer_of_a_reply_without_one_is_empty():
    assert support.Asked(200, {"answer": "yes", "sessionId": "s"}, "s", 0).answer == "yes"
    assert support.Asked(403, {"error": "forbidden"}, "s", 0).answer == ""
    assert support.Asked(502, "Bad Gateway", "s", 0).answer == ""


def run_cell(got: Outcome, properties: dict | None = None) -> dict:
    properties = {} if properties is None else properties
    access.test_access_matrix(
        OPERATION, IDENTITY, {(OPERATION, IDENTITY): got}, properties.__setitem__
    )
    return properties


def test_a_cell_as_expected_passes_and_records_what_was_measured():
    assert run_cell(denied("403")) == {"expected": "denied", "actual": "denied", "detail": "403"}


def test_a_cell_that_differs_fails_with_both_sides():
    with pytest.raises(AssertionError, match="expected denied 403, got 200"):
        run_cell(allowed("200"))


def test_a_refusal_with_another_status_fails():
    with pytest.raises(AssertionError, match="got 401"):
        run_cell(denied("401"))


def test_an_aws_error_in_a_cell_fails():
    with pytest.raises(AssertionError, match="got error: Throttling"):
        run_cell(Outcome(None, "error: Throttling"))


def test_the_record_of_an_aws_error_keeps_the_code_without_the_message():
    message = "error: ResourceNotFoundException arn:aws:logs:us-east-2:123456789012:log-group:x"
    properties = {}
    with pytest.raises(AssertionError, match="123456789012"):
        run_cell(Outcome(None, message), properties)
    assert properties["detail"] == "error: ResourceNotFoundException"


def test_the_record_of_a_refusal_keeps_its_detail():
    assert support.recorded_detail("tools/call refused denied by policy") == (
        "tools/call refused denied by policy"
    )
