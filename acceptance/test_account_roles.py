"""The separation of duties between the account roles (scripts/verify_role_separation.py),
after make bootstrap: every profile of SEPARATION_PROFILES tries to assume every account role.
The tests read the account, not an environment."""

from __future__ import annotations

import os
from collections.abc import Callable

import pytest

from acceptance.support import stop_unless_ready
from scripts.verify_role_separation import measure, unentered, unexpected, unseparated

pytestmark = pytest.mark.account


@pytest.fixture(scope="module")
def rows() -> list[dict]:
    profiles = os.environ.get("SEPARATION_PROFILES", "").replace(",", " ").split()
    return stop_unless_ready(
        lambda: measure(
            os.environ.get("ACCOUNT", ""),
            os.environ.get("ACCOUNT_NAME", ""),
            os.environ.get("BOOTSTRAP_RELEASE_STAGE", ""),
            profiles,
        )
    )


def test_account_roles_admit_exactly_the_identities_their_settings_name(
    rows: list[dict], record_property: Callable[[str, object], None]
) -> None:
    record_property("pairs", len(rows))
    record_property("allowed", sum(r["actual"] == "allowed" for r in rows))
    assert unexpected(rows) == []


def test_no_identity_is_let_into_two_account_roles(rows: list[dict]) -> None:
    assert unseparated(rows) == []


def test_every_account_role_lets_in_an_identity_tried(rows: list[dict]) -> None:
    assert unentered(rows) == []
