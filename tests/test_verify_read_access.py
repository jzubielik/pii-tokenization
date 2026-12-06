from botocore.exceptions import ClientError

from scripts.verify_read_access import (
    MATRIX,
    Outcome,
    allowed,
    aws_call,
    compare,
    denied,
    tool_outcome,
)


def raise_code(code: str):
    def call():
        raise ClientError({"Error": {"Code": code, "Message": "m"}}, "Op")

    return call


def test_access_denied_is_a_refusal():
    assert aws_call(raise_code("AccessDeniedException")) == denied("AccessDeniedException")


def test_other_aws_error_is_an_error_cell():
    got = aws_call(raise_code("ResourceNotFoundException"))
    assert got.allowed is None
    assert got.detail.startswith("error: ResourceNotFoundException")


def test_success_is_allowed():
    assert aws_call(lambda: None) == allowed()


def test_tool_error_result_is_a_refusal():
    result = {"step": "tools/call", "status": 200, "body": {"result": {"isError": True}}}
    assert tool_outcome(result).allowed is False


def test_tool_rpc_error_is_a_refusal():
    body = {"error": {"message": "denied by policy"}}
    got = tool_outcome({"step": "tools/call", "status": 200, "body": body})
    assert got == denied("tools/call refused denied by policy")


def test_tool_answer_is_allowed():
    result = {"step": "tools/call", "status": 200, "body": {"result": {"content": []}}}
    assert tool_outcome(result).allowed is True


def test_compare_checks_the_expected_detail():
    assert compare((False, "403"), denied("403"))
    assert not compare((False, "403"), denied("401"))
    assert not compare((False, None), Outcome(None, "error: X"))


def test_matrix_has_no_cell_without_an_expectation():
    assert all(row for row in MATRIX.values())
