from scripts.verify_policy_order import verdict


def r(p1_data, p1_control, p2_data):
    return {"p1": {"data": p1_data, "control": p1_control}, "p2": {"data": p2_data}}


def test_policy_sees_the_token():
    assert "sees the token" in verdict(r("allowed", "denied", "denied"))


def test_policy_sees_the_value():
    assert "sees the value" in verdict(r("denied", "denied", "allowed"))


def test_invalid_runs():
    assert verdict(r("allowed", "allowed", "denied")).startswith("invalid")
    assert verdict(r("denied", "denied", "denied")).startswith("invalid")
