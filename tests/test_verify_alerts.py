import json
from types import SimpleNamespace

import pytest

from infra.naming import PROJECT, Names
from scripts.verify_alerts import (
    inbox,
    is_alarm,
    is_key_event,
    notification,
    queue_policy,
    raise_alarm,
    repeat_key_policy,
)

ACCOUNT = "123456789012"
NAMES = Names("dev", ACCOUNT, "us-east-2", "")
TOPIC = f"arn:aws:sns:us-east-2:{ACCOUNT}:pii-token-dev-alerts"
QUEUE = f"arn:aws:sqs:us-east-2:{ACCOUNT}:pii-token-dev-alerts-test"
KEY = f"arn:aws:kms:us-east-2:{ACCOUNT}:key/0a1b"
ALARM = {"AlarmName": "pii-token-dev-answer-unavailable", "NewStateReason": "run 1"}
KEY_EVENT = {"detail": {"eventName": "PutKeyPolicy", "resources": [{"ARN": KEY}]}}


def envelope(message: dict) -> dict:
    body = json.dumps({"Type": "Notification", "Message": json.dumps(message)})
    return {"Body": body, "ReceiptHandle": f"handle-{message.get('AlarmName', 'event')}"}


class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def monotonic(self) -> float:
        return self.now


class Account:
    """The SQS and SNS calls of inbox; each receive returns the next batch and takes 20 s."""

    def __init__(self, clock: Clock, batches: list[list[dict]]) -> None:
        self.clock, self.batches = clock, list(batches)
        self.calls: list[tuple[str, dict]] = []

    def client(self, service: str) -> SimpleNamespace:
        def call(name: str, result: dict | None = None):
            def made(**arguments: object) -> dict:
                self.calls.append((name, arguments))
                return result or {}

            return made

        def receive_message(**arguments: object) -> dict:
            self.calls.append(("receive_message", arguments))
            self.clock.now += 20
            return {"Messages": self.batches.pop(0)} if self.batches else {}

        return SimpleNamespace(
            create_queue=call("create_queue", {"QueueUrl": "https://queue.invalid"}),
            delete_queue=call("delete_queue"),
            delete_message=call("delete_message"),
            receive_message=receive_message,
            subscribe=call("subscribe", {"SubscriptionArn": f"{TOPIC}:subscription"}),
            unsubscribe=call("unsubscribe"),
        )

    def made(self, name: str) -> list[dict]:
        return [arguments for called, arguments in self.calls if called == name]


def test_the_queue_accepts_messages_of_the_alerts_topic_only():
    (statement,) = queue_policy(QUEUE, TOPIC)["Statement"]
    assert statement["Principal"] == {"Service": "sns.amazonaws.com"}
    assert statement["Action"] == "sqs:SendMessage"
    assert statement["Resource"] == QUEUE
    assert statement["Condition"] == {"ArnEquals": {"aws:SourceArn": TOPIC}}


def test_a_notification_is_the_parsed_message_of_the_envelope():
    assert notification(envelope(ALARM)["Body"]) == ALARM


@pytest.mark.parametrize(
    "body",
    ["not json", "[]", '{"Type": "Notification"}', '{"Message": "plain text"}', '{"Message": "7"}'],
)
def test_a_body_that_is_not_a_notification_with_a_json_object_is_none(body):
    assert notification(body) is None


def test_an_alarm_matches_by_its_name_and_the_reason_of_this_run():
    matches = is_alarm(ALARM["AlarmName"], "run 1")
    assert matches(ALARM)
    assert not matches({**ALARM, "NewStateReason": "run 0"})
    assert not matches({**ALARM, "AlarmName": "pii-token-dev-tokenizer-errors"})
    assert not matches(KEY_EVENT)


def test_a_key_event_matches_by_its_name_and_the_key():
    matches = is_key_event("PutKeyPolicy", KEY)
    assert matches(KEY_EVENT)
    assert not matches({"detail": {"eventName": "DisableKey", "resources": [{"ARN": KEY}]}})
    assert not matches({"detail": {"eventName": "PutKeyPolicy", "resources": [{"ARN": "other"}]}})
    assert not matches({"detail": {"eventName": "PutKeyPolicy"}})
    assert not matches(ALARM)


def test_the_queue_is_made_for_the_topic_subscribed_and_removed_on_leaving():
    account = Account(Clock(), [])
    with inbox(account, NAMES, TOPIC, clock=account.clock):
        (created,) = account.made("create_queue")
        assert created["QueueName"] == "pii-token-dev-alerts-test"
        assert json.loads(created["Attributes"]["Policy"]) == queue_policy(QUEUE, TOPIC)
        assert created["tags"] == {"project": PROJECT, "env": "dev"}
        (subscribed,) = account.made("subscribe")
        assert (subscribed["TopicArn"], subscribed["Endpoint"]) == (TOPIC, QUEUE)
        assert not account.made("delete_queue")
    assert account.made("unsubscribe") == [{"SubscriptionArn": f"{TOPIC}:subscription"}]
    assert account.made("delete_queue") == [{"QueueUrl": "https://queue.invalid"}]
    assert [name for name, _ in account.calls][-2:] == ["unsubscribe", "delete_queue"]


def test_the_first_matching_notification_is_returned_and_read_messages_are_deleted():
    account = Account(Clock(), [[envelope(KEY_EVENT)], [envelope(ALARM)]])
    with inbox(account, NAMES, TOPIC, clock=account.clock) as read:
        assert read(is_alarm(ALARM["AlarmName"], "run 1"), 120) == ALARM
    assert len(account.made("receive_message")) == 2
    assert len(account.made("delete_message")) == 2


def test_a_notification_received_while_waiting_for_another_is_kept_for_a_later_read():
    account = Account(Clock(), [[envelope(KEY_EVENT), envelope(ALARM)]])
    with inbox(account, NAMES, TOPIC, clock=account.clock) as read:
        assert read(is_alarm(ALARM["AlarmName"], "run 1"), 120) == ALARM
        assert read(is_key_event("PutKeyPolicy", KEY), 120) == KEY_EVENT
    assert len(account.made("receive_message")) == 1


def test_no_matching_notification_within_the_wait_is_none():
    account = Account(Clock(), [[envelope(KEY_EVENT)]])
    with inbox(account, NAMES, TOPIC, clock=account.clock) as read:
        assert read(is_alarm(ALARM["AlarmName"], "run 1"), 60) is None
    assert account.clock.now == 80


def test_the_queue_is_removed_when_the_test_using_it_fails():
    account = Account(Clock(), [])
    with pytest.raises(AssertionError), inbox(account, NAMES, TOPIC, clock=account.clock):
        raise AssertionError
    assert account.made("unsubscribe") and account.made("delete_queue")


def test_an_alarm_is_raised_through_ok_so_that_its_state_changes():
    states = []
    cloudwatch = SimpleNamespace(set_alarm_state=lambda **arguments: states.append(arguments))
    raise_alarm(SimpleNamespace(client=lambda service: cloudwatch), "alarm", "run 1")
    assert [(s["AlarmName"], s["StateValue"], s["StateReason"]) for s in states] == [
        ("alarm", "OK", "run 1"),
        ("alarm", "ALARM", "run 1"),
    ]


def test_the_key_policy_is_written_back_unchanged():
    written = []
    kms = SimpleNamespace(
        get_key_policy=lambda KeyId, PolicyName: {"Policy": '{"Statement": []}'},  # noqa: N803
        put_key_policy=lambda **arguments: written.append(arguments),
    )
    repeat_key_policy(SimpleNamespace(client=lambda service: kms), KEY)
    assert written == [{"KeyId": KEY, "PolicyName": "default", "Policy": '{"Statement": []}'}]
