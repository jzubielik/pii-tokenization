"""Whether a notification of the alerts topic reaches a subscriber (docs/runbook.md, section
8.1): a queue of the test's own is subscribed to the topic for the time of the measurement, and
the messages it receives are read. A message that arrives was published through the topic's
policy and its encryption key, by the alarm or by the rule on changes of the data keys.

The functions are called by the acceptance tests (acceptance/test_alerts.py).
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

from infra.naming import PROJECT, Names
from scripts.probe_support import Cleanup

ALARM_WAIT = 120
# CloudTrail delivers a management event to EventBridge within minutes of the call.
KEY_EVENT_WAIT = 900
POLL_SECONDS = 20

Read = Callable[[Callable[[dict[str, Any]], bool], int], dict[str, Any] | None]


def queue_policy(queue_arn: str, topic_arn: str) -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "sns.amazonaws.com"},
                "Action": "sqs:SendMessage",
                "Resource": queue_arn,
                "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
            }
        ],
    }


def notification(body: str) -> dict[str, Any] | None:
    """The message a notification of the topic carries, parsed; None for any other body."""
    try:
        envelope = json.loads(body)
        message = json.loads(envelope["Message"])
    except (ValueError, KeyError, TypeError):
        return None
    return message if isinstance(message, dict) else None


def is_alarm(name: str, reason: str) -> Callable[[dict[str, Any]], bool]:
    return lambda m: m.get("AlarmName") == name and m.get("NewStateReason") == reason


def is_key_event(event: str, key_arn: str) -> Callable[[dict[str, Any]], bool]:
    def matches(m: dict[str, Any]) -> bool:
        detail = m.get("detail") or {}
        arns = [r.get("ARN") for r in detail.get("resources") or []]
        return detail.get("eventName") == event and key_arn in arns

    return matches


@contextmanager
def inbox(session: Any, names: Names, topic_arn: str, clock: Any = time) -> Iterator[Read]:
    """read(matches, seconds): the first notification received that matches, waited for up to
    the given seconds, or None. The queue and its subscription are deleted on leaving."""
    sqs, sns = session.client("sqs"), session.client("sns")
    name = names.resource("alerts-test")
    queue_arn = f"arn:aws:sqs:{names.region}:{names.account}:{name}"
    seen: list[dict[str, Any]] = []
    with Cleanup() as cleanup:
        url = sqs.create_queue(
            QueueName=name,
            Attributes={"Policy": json.dumps(queue_policy(queue_arn, topic_arn))},
            tags={"project": PROJECT, "env": names.env},
        )["QueueUrl"]
        cleanup.add(f"queue {name}", lambda: sqs.delete_queue(QueueUrl=url))
        subscription = sns.subscribe(
            TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True
        )["SubscriptionArn"]
        cleanup.add(
            f"subscription of {name}", lambda: sns.unsubscribe(SubscriptionArn=subscription)
        )

        def read(matches: Callable[[dict[str, Any]], bool], seconds: int) -> dict[str, Any] | None:
            deadline = clock.monotonic() + seconds
            while True:
                found = next((m for m in seen if matches(m)), None)
                if found or clock.monotonic() > deadline:
                    return found
                received = sqs.receive_message(
                    QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=POLL_SECONDS
                ).get("Messages", [])
                for message in received:
                    parsed = notification(message["Body"])
                    if parsed is not None:
                        seen.append(parsed)
                    sqs.delete_message(QueueUrl=url, ReceiptHandle=message["ReceiptHandle"])

        yield read


def raise_alarm(session: Any, alarm: str, reason: str) -> None:
    """Sets the alarm to ALARM, through OK so that the state changes and the action runs also
    when the alarm was raised already. The alarm returns to its own state at its next
    evaluation."""
    cloudwatch = session.client("cloudwatch")
    for state in ("OK", "ALARM"):
        cloudwatch.set_alarm_state(AlarmName=alarm, StateValue=state, StateReason=reason)


def repeat_key_policy(key_session: Any, key_arn: str) -> None:
    """Writes the key's policy back as it is: a PutKeyPolicy call that changes nothing."""
    kms = key_session.client("kms")
    policy = kms.get_key_policy(KeyId=key_arn, PolicyName="default")["Policy"]
    kms.put_key_policy(KeyId=key_arn, PolicyName="default", Policy=policy)
