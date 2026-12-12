"""The alerts of an environment (docs/runbook.md, section 8.1): every alarm and the rule on
changes of the data keys notify the alerts topic, and an outcome the tokenizer logs reaches its
metric. Delivery to a subscriber is tested by hand, with a confirmed subscription."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from acceptance.conftest import Environment
from acceptance.support import Asked, wait_for
from infra.stacks.alerts import ALARMS, OUTCOMES, metric_namespace

METRIC_WAIT = 300
WITHHELD = next(o for o in OUTCOMES if o.alarm == "result-withheld")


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
