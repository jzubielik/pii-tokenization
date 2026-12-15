import pytest

from scripts.verify_client_id import outcome, run_steps, verdict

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


def test_a_step_that_fails_under_the_refusing_variant_leaves_the_gateway_on_final():
    deployed: list[str] = []

    def call() -> dict:
        if deployed[-1] == "client-login":
            raise RuntimeError("the tool call failed")
        return {**ALLOWED, "status": 200}

    with pytest.raises(RuntimeError):
        run_steps(deployed.append, call)

    assert deployed == ["final", "client-login", "final"]


def test_a_failure_before_the_gateway_leaves_final_deploys_nothing_more():
    deployed: list[str] = []

    def call() -> dict:
        raise RuntimeError("the tool call failed")

    with pytest.raises(RuntimeError):
        run_steps(deployed.append, call)

    assert deployed == ["final"]


def test_all_steps_end_on_final_without_another_deployment():
    deployed: list[str] = []

    steps = run_steps(deployed.append, lambda: {**ALLOWED, "status": 200})

    assert deployed == ["final", "client-login", "final"]
    assert [s["variant"] for s in steps] == deployed
