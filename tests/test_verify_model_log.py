from scripts.verify_model_log import judge, scan


def test_scan_reports_kinds_never_values():
    found = scan(['{"x": "Jane Doe"}', "NATIONAL_ID_ab-cd only"])
    assert found == {"entries": 2, "plain": ["name"], "withToken": 1}


def test_plain_value_fails():
    failures, _ = judge("Memory", {"entries": 1, "plain": ["phone"], "withToken": 1}, True)
    assert failures == ["Memory: plain values ['phone']"]


def test_missing_control_fails():
    failures, _ = judge("Memory", {"entries": 2, "plain": [], "withToken": 0}, True)
    assert failures == ["Memory: no NATIONAL_ID_ token (the positive control)"]


def test_invocation_log_without_token_is_a_result_when_spans_have_it():
    found = {"entries": 3, "plain": [], "withToken": 0}
    failures, notes = judge("invocation log", found, spans_have_token=True)
    assert failures == []
    assert len(notes) == 1


def test_no_entries_fails():
    failures, _ = judge("invocation log", {"entries": 0, "plain": [], "withToken": 0}, True)
    assert failures == ["invocation log: no entries for the run"]


def test_error_fails_with_its_code():
    failures, _ = judge("Memory", {"error": "error: ThrottlingException"}, True)
    assert failures == ["Memory: error: ThrottlingException"]
