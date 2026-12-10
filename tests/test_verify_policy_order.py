from scripts.verify_policy_order import SEES_VALUE, exit_code, verdict


def r(p1_data, p1_control, p2_data):
    return {"p1": {"data": p1_data, "control": p1_control}, "p2": {"data": p2_data}}


def test_policy_sees_the_token():
    assert "sees the token" in verdict(r("allowed", "denied", "denied"))


def test_policy_sees_the_value():
    assert verdict(r("denied", "denied", "allowed")) == SEES_VALUE


def test_invalid_runs():
    assert verdict(r("allowed", "allowed", "denied")).startswith("invalid")
    assert verdict(r("denied", "denied", "denied")).startswith("invalid")


def test_only_the_expected_order_passes():
    assert exit_code(verdict(r("denied", "denied", "allowed"))) == 0
    assert exit_code(verdict(r("allowed", "denied", "denied"))) == 1
    assert exit_code(verdict(r("denied", "denied", "denied"))) == 1
