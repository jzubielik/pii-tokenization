from botocore.exceptions import ClientError

from scripts.verify_clean import deployments_left, run_checks, tagged_left


class Pages:
    def __init__(self, pages: list[dict]) -> None:
        self.pages = pages

    def paginate(self, **kwargs) -> list[dict]:
        self.kwargs = kwargs
        return self.pages


class Client:
    def __init__(self, op: str, pages: list[dict]) -> None:
        self.op, self.pager = op, Pages(pages)

    def get_paginator(self, op: str) -> Pages:
        assert op == self.op
        return self.pager


def test_codedeploy_applications_and_alarms_of_the_environment_are_left():
    codedeploy = Client("list_applications",
                        [{"applications": ["pii-token-dev-functions", "other-app"]}])  # fmt: skip
    cloudwatch = Client("describe_alarms", [{"MetricAlarms": [
        {"AlarmName": "pii-token-dev-interceptor-errors"}], "CompositeAlarms": []}])  # fmt: skip
    assert deployments_left(codedeploy, cloudwatch, "pii-token-dev-") == [
        "pii-token-dev-functions",
        "pii-token-dev-interceptor-errors",
    ]
    assert cloudwatch.pager.kwargs == {"AlarmNamePrefix": "pii-token-dev-"}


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
