from botocore.exceptions import ClientError

from scripts.verify_clean import run_checks, tagged_left


def failing():
    raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": "m"}}, "List")


def test_left_resources_are_listed_by_kind():
    assert run_checks({"role": lambda: ["pii-token-dev-tools"], "stack": list}) == [
        "role: pii-token-dev-tools"
    ]


def test_an_unchecked_place_counts_as_left():
    assert run_checks({"secret": failing}) == ["secret: error: AccessDeniedException (not checked)"]


class Kms:
    def __init__(self, state: str) -> None:
        self.state = state

    def describe_key(self, KeyId: str) -> dict:
        return {"KeyMetadata": {"KeyState": self.state}}


KEY = "arn:aws:kms:us-east-2:123456789012:key/0a1b"


def test_a_key_scheduled_for_deletion_is_not_left():
    assert not tagged_left(KEY, None, Kms("PendingDeletion"))


def test_a_usable_key_is_left():
    assert tagged_left(KEY, None, Kms("Enabled"))
