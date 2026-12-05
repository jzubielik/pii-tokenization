from scripts.verify_client_id import outcome, verdict

ALLOWED = {"step": "tools/call", "body": {"result": {"isError": False, "content": []}}}
MESSAGE = "Tool Execution Denied: Tool call not allowed due to policy enforcement"
DENIED = {"step": "tools/call", "body": {"error": {"code": -32002, "message": MESSAGE}}}


def test_outcome():
    assert outcome(ALLOWED) == "allowed"
    assert outcome(DENIED) == "denied"
    assert outcome({"step": "initialize", "body": {}}) == "other"


def test_verdict():
    assert "is a Cedar tag" in verdict(["allowed", "denied", "allowed"])
    assert "only aud" in verdict(["denied", "denied", "denied"])
    assert "unexpected" in verdict(["allowed", "allowed", "allowed"])
