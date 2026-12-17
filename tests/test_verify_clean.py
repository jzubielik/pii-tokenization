import pytest
from botocore.exceptions import ClientError

from infra.naming import Names
from scripts.bootstrap import keys_left, project_stacks, unbootstrap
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
        {"AlarmName": "pii-token-dev-tokenizer-errors"}], "CompositeAlarms": []}])  # fmt: skip
    assert deployments_left(codedeploy, cloudwatch, Names("dev", "", "", "")) == [
        "pii-token-dev-functions",
        "pii-token-dev-tokenizer-errors",
    ]
    assert cloudwatch.pager.kwargs == {"AlarmNamePrefix": "pii-token-dev-"}


def test_deployments_of_an_environment_that_extends_the_name_are_not_left():
    apps = ["pii-token-qa-functions", "pii-token-qa-2-functions"]
    codedeploy = Client("list_applications", [{"applications": apps}])
    cloudwatch = Client("describe_alarms", [{"MetricAlarms": [
        {"AlarmName": "pii-token-qa-2-tokenizer-errors"}], "CompositeAlarms": []}])  # fmt: skip
    assert deployments_left(codedeploy, cloudwatch, Names("qa", "", "", "")) == [
        "pii-token-qa-functions"
    ]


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


def test_a_key_whose_state_cannot_be_read_is_a_warning_and_not_left():
    class Unreadable:
        def describe_key(self, KeyId: str) -> dict:
            raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": "m"}},
                              "DescribeKey")  # fmt: skip

    warnings: set[str] = set()
    assert not tagged_left(KEY, None, Unreadable(), warnings)
    assert warnings == {f"{KEY}: key state unreadable (AccessDeniedException), not counted"}


class AccountSession:
    def __init__(self, tagged: list[str], kms, tags: dict[str, list[dict]] | None = None) -> None:
        tags = tags or {}
        self.clients = {
            "cloudformation": Client("list_stacks", [{"StackSummaries": []}]),
            "resourcegroupstaggingapi": Client("get_resources", [
                {"ResourceTagMappingList": [{"ResourceARN": arn, "Tags": tags.get(arn, [])}
                                            for arn in tagged]}]),
            "kms": kms,
        }  # fmt: skip

    def client(self, name: str):
        return self.clients[name]


TABLE = "arn:aws:dynamodb:us-east-2:123456789012:table/pii-token-test-vault"


def test_unbootstrap_refuses_while_a_key_of_the_project_is_not_scheduled_for_deletion(
    monkeypatch,
):
    """The administrators of the keys are deleted with the bootstrap; the account itself may
    only describe the vault, HMAC and backup keys, so one left enabled could no longer be
    managed."""
    monkeypatch.setattr("builtins.input", lambda prompt: pytest.fail("asked to confirm"))
    with pytest.raises(SystemExit, match="make keys-destroy") as refused:
        unbootstrap(AccountSession([TABLE, KEY], Kms("Enabled")))
    assert KEY in str(refused.value)


def test_keys_scheduled_for_deletion_leave_unbootstrap_free():
    assert keys_left(AccountSession([TABLE, KEY], Kms("PendingDeletion"))) == []


def test_the_key_of_the_account_layer_does_not_hold_unbootstrap_back():
    """make unbootstrap deletes the stack of the account layer itself, and its key with it."""
    layer = [{"Key": "project", "Value": "pii-tokenization"},
             {"Key": "layer", "Value": "account"}]  # fmt: skip
    assert keys_left(AccountSession([KEY], Kms("Enabled"), tags={KEY: layer})) == []


def test_a_key_whose_state_cannot_be_read_counts_as_left_for_unbootstrap():
    class Unreadable:
        def describe_key(self, KeyId: str) -> dict:
            raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": "m"}},
                              "DescribeKey")  # fmt: skip

    assert keys_left(AccountSession([KEY], Unreadable())) == [KEY]


def test_a_stack_adopted_by_an_import_counts_as_deployed():
    class Session:
        def client(self, name: str) -> Client:
            return cloudformation

    cloudformation = Client("list_stacks", [{"StackSummaries": [
        {"StackName": "PiiToken-prod-Vault", "StackStatus": "IMPORT_COMPLETE"}]}])  # fmt: skip

    assert project_stacks(Session()) == ["PiiToken-prod-Vault"]
    asked = cloudformation.pager.kwargs["StackStatusFilter"]
    assert {"IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE", "IMPORT_IN_PROGRESS"} <= set(asked)
