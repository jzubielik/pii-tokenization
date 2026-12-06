from botocore.exceptions import ClientError

from scripts.verify_clean import run_checks


def failing():
    raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": "m"}}, "List")


def test_left_resources_are_listed_by_kind():
    assert run_checks({"role": lambda: ["pii-token-dev-tools"], "stack": list}) == [
        "role: pii-token-dev-tools"
    ]


def test_an_unchecked_place_counts_as_left():
    assert run_checks({"secret": failing}) == ["secret: error: AccessDeniedException (not checked)"]
