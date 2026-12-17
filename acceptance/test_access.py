"""Who can do what in a deployed environment. Each cell of the access matrix
(scripts/verify_read_access.py) is one real call: a user's request with a saved login, a
person's role assumed for one read-only call, or the agent's role in the IAM policy simulator.
The Runtime role's use of the project and Memory keys is decided by the simulator alone
(scripts/verify_kms_deny.py).
"""

from __future__ import annotations

from collections.abc import Callable

import pytest

from acceptance.conftest import Environment
from acceptance.support import case_id, matrix_cases, recorded_detail
from scripts.verify_kms_deny import CASE_NAMES, decisions
from scripts.verify_read_access import MATRIX, Outcome, compare

NAMES = {True: "allowed", False: "denied", None: "error"}
CASES = matrix_cases()


@pytest.mark.parametrize(("operation", "identity"), CASES, ids=[case_id(c) for c in CASES])
def test_access_matrix(
    operation: str,
    identity: str,
    access_cells: dict[tuple[str, str], Outcome],
    record_property: Callable[[str, object], None],
) -> None:
    wanted, detail = MATRIX[operation][identity]
    got = access_cells[operation, identity]
    record_property("expected", NAMES[wanted])
    record_property("actual", NAMES[got.allowed])
    record_property("detail", recorded_detail(got.detail))
    assert compare((wanted, detail), got), (
        f"expected {NAMES[wanted]} {detail or ''}".rstrip() + f", got {got.detail}"
    )


@pytest.fixture(scope="module")
def key_decisions(environment: Environment) -> dict[str, dict]:
    e = environment
    return {d["name"]: d for d in decisions(e.session, e.account, e.name)}


@pytest.mark.parametrize("case", CASE_NAMES)
def test_runtime_role_key_decisions(
    case: str, key_decisions: dict[str, dict], record_property: Callable[[str, object], None]
) -> None:
    decided = key_decisions[case]
    record_property("expected", NAMES[decided["allowed"]])
    record_property("decision", decided["decision"])
    assert (decided["decision"] == "allowed") == decided["allowed"]
