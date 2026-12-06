import pytest

from scripts.deploy import parts_to_deploy


def test_without_stack_every_stack_in_plan_order():
    assert parts_to_deploy("") == ["Masking", "Users", "Vault", "Gateway", "Agent"]


def test_stack_selects_one():
    assert parts_to_deploy("Vault") == ["Vault"]


def test_unknown_stack_is_refused():
    with pytest.raises(SystemExit):
        parts_to_deploy("Vaults")
