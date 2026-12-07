import pytest

from scripts.run import expected_status


@pytest.mark.parametrize(
    ("user", "direct", "status"),
    [
        ("adjuster", False, 200),
        ("intern", False, 403),
        ("adjuster", True, 401),
        ("intern", True, 401),
    ],
)
def test_expected_status(user, direct, status):
    assert expected_status(user, direct) == status
