import pytest

from scripts.deploy import approval, parts_to_deploy


def test_approval_defaults_to_asking_before_iam_changes():
    assert approval("") == "broadening"


def test_approval_never_is_passed_through():
    assert approval("never") == "never"


def test_unknown_approval_is_refused():
    with pytest.raises(SystemExit):
        approval("no")


def test_without_stack_every_stack_in_plan_order():
    assert parts_to_deploy("") == ["Masking", "Users", "Vault", "Gateway", "Agent"]


def test_stack_selects_one():
    assert parts_to_deploy("Vault") == ["Vault"]


def test_unknown_stack_is_refused():
    with pytest.raises(SystemExit):
        parts_to_deploy("Vaults")
