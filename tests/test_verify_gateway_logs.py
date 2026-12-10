from scripts.verify_gateway_logs import exit_code


def test_a_plain_value_or_a_logged_body_fails_the_check():
    assert exit_code([], 0) == 0
    assert exit_code(["Jane Doe"], 0) == 1
    assert exit_code([], 2) == 1
