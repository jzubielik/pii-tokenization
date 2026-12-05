import pytest

from scripts.destroy import targets


def test_one_stack():
    assert targets("dev", "Vault") == ["PiiToken-dev-Vault"]


def test_whole_environment_in_reverse_order_then_boundary():
    assert targets("dev", "") == [
        "PiiToken-dev-Agent",
        "PiiToken-dev-Gateway",
        "PiiToken-dev-Vault",
        "PiiToken-dev-Users",
        "PiiToken-dev-Masking",
        "pii-token-dev-boundary",
    ]


def test_unknown_part():
    with pytest.raises(SystemExit):
        targets("dev", "vault")
