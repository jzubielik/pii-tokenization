"""The alerts of an environment (docs/runbook.md, section 8.1): every alarm and the rule on
changes of the data keys notify the alerts topic, and an outcome the tokenizer logs reaches its
metric. A notification of an alarm and one of the rule reach a queue subscribed to the topic
for the run (scripts/verify_alerts.py); the second waits for CloudTrail, up to 15 minutes."""

from __future__ import annotations

import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import boto3

from acceptance.conftest import Environment
from acceptance.support import Asked, wait_for
from infra.stacks.alerts import ALARMS, OUTCOMES, metric_namespace
from scripts.verify_alerts import (
    ALARM_WAIT,
    KEY_EVENT_WAIT,
    Read,
    is_alarm,
    is_key_event,
    raise_alarm,
    repeat_key_policy,
)

METRIC_WAIT = 300
WITHHELD = next(o for o in OUTCOMES if o.alarm == "result-withheld")
# No test produces this alarm's outcome, so the run does not raise it by itself.
RAISED = "answer-unavailable"


def test_every_alarm_exists_and_notifies_the_alerts_topic(
    environment: Environment, alerts_topic: str
) -> None:
    names = [environment.names.resource(alarm) for alarm in ALARMS]
    cloudwatch = environment.session.client("cloudwatch")
    found = {
        a["AlarmName"]: a["AlarmActions"]
        for a in cloudwatch.describe_alarms(AlarmNames=names)["MetricAlarms"]
    }
    assert sorted(found) == sorted(names)
    assert {name: actions for name, actions in found.items() if actions != [alerts_topic]} == {}


def test_key_changes_rule_is_enabled_and_notifies_the_alerts_topic(
    environment: Environment, alerts_topic: str
) -> None:
    events = environment.session.client("events")
    rule = environment.names.resource("key-changes")
    assert events.describe_rule(Name=rule)["State"] == "ENABLED"
    targets = events.list_targets_by_rule(Rule=rule)["Targets"]
    assert [t["Arn"] for t in targets] == [alerts_topic]


def test_withheld_result_is_counted_by_its_metric(
    environment: Environment, withheld_run: Asked, record_property: Callable[[str, object], None]
) -> None:
    assert withheld_run.status == 200
    cloudwatch = environment.session.client("cloudwatch")
    start = datetime.fromtimestamp(withheld_run.start_ms / 1000, UTC) - timedelta(minutes=1)

    def counted() -> float:
        points = cloudwatch.get_metric_statistics(
            Namespace=metric_namespace(environment.names),
            MetricName=WITHHELD.metric,
            StartTime=start,
            EndTime=datetime.now(UTC) + timedelta(minutes=1),
            Period=60,
            Statistics=["Sum"],
        )["Datapoints"]
        return sum(p["Sum"] for p in points)

    total = wait_for(counted, METRIC_WAIT)
    record_property("counted", total)
    assert total >= 1


def test_alarm_notification_reaches_a_subscriber(
    environment: Environment, alerts_inbox: Read, record_property: Callable[[str, object], None]
) -> None:
    alarm = environment.names.resource(RAISED)
    reason = f"acceptance test {time.time_ns()}"
    raise_alarm(environment.session, alarm, reason)
    received = alerts_inbox(is_alarm(alarm, reason), ALARM_WAIT)
    record_property("received", received is not None)
    assert received is not None, f"no notification of {alarm} within {ALARM_WAIT} s"
    assert received["NewStateValue"] == "ALARM"


def test_key_policy_change_reaches_a_subscriber(
    key_admin: boto3.Session,
    memory_key: str,
    alerts_inbox: Read,
    record_property: Callable[[str, object], None],
) -> None:
    repeat_key_policy(key_admin, memory_key)
    received = alerts_inbox(is_key_event("PutKeyPolicy", memory_key), KEY_EVENT_WAIT)
    record_property("received", received is not None)
    assert received is not None, f"no notification of PutKeyPolicy within {KEY_EVENT_WAIT} s"
