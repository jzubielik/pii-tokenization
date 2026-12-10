"""Alerts of an environment: one SNS topic, pii-token-<env>-alerts, encrypted with the project
key, that every alarm of the environment and the rule on changes of its data keys notify. The
stack creates no subscription; the owner of the environment subscribes the people who answer.

Interceptor outcomes are counted by metric filters on the categories the interceptor already
logs (direction, status, error type, outcome), never on a value. CloudWatch filter patterns
cannot test that a field exists (CloudWatch Logs guide, "Filter pattern syntax": EXISTS is not
supported), so each outcome is an equality of fields with a fixed value.
"""

from __future__ import annotations

from dataclasses import dataclass

from aws_cdk import ArnFormat, Stack
from aws_cdk import aws_cloudwatch as cloudwatch
from aws_cdk import aws_cloudwatch_actions as cloudwatch_actions
from aws_cdk import aws_logs as logs
from aws_cdk import aws_sns as sns

from infra.naming import PREFIX, Names


@dataclass(frozen=True)
class Outcome:
    metric: str
    alarm: str
    # The interceptor function that logs the outcome: its filter is on that log group only.
    function: str
    fields: dict[str, str | int]
    threshold: int
    reason: str


OUTCOMES = (
    Outcome(
        "TokenizationUnavailable",
        "tokenization-unavailable",
        "tokenizer",
        {"direction": "agent-reply", "status": 503},
        1,
        "A question was refused with 503: the vault, the HMAC key or the guardrail failed. No "
        "rate is expected in normal operation, so one occurrence alarms.",
    ),
    Outcome(
        "ResultWithheld",
        "result-withheld",
        "tokenizer",
        {"direction": "tool-response", "outcome": "result_withheld"},
        1,
        "A tool result was withheld: a field is not classified, the guardrail failed, or it "
        "detected an instruction in the result. A released tool never produces it, so one "
        "occurrence alarms.",
    ),
    Outcome(
        "ArgumentsRefused",
        "arguments-refused",
        "restorer",
        {"direction": "tool-request", "error": "ArgumentsRefused"},
        5,
        "Tool calls were refused for their arguments. The agent corrects a single refusal "
        "itself; five in five minutes point to a schema mismatch or to tokens sent to "
        "arguments that do not accept them.",
    ),
    Outcome(
        "AnswerUnavailable",
        "answer-unavailable",
        "restorer",
        {"direction": "agent-reply", "status": 502},
        1,
        "An answer was replaced with 502: its tokens could not be restored from the vault. "
        "The function answers instead of failing, so its error alarm does not see it; no rate "
        "is expected in normal operation, so one occurrence alarms.",
    ),
    Outcome(
        "PromptAttack",
        "prompt-attack",
        "tokenizer",
        {"direction": "agent-reply", "status": 400, "error": "PromptAttack"},
        1,
        "A question was refused with 400: the guardrail detected an instruction meant to "
        "override the agent's own. One occurrence alarms.",
    ),
    Outcome(
        "TokensInLinks",
        "tokens-in-links",
        "restorer",
        {"direction": "agent-response", "outcome": "tokens_in_links"},
        1,
        "An answer held a token in a link, URL or HTML tag, which the restorer kept as a token: "
        "the model followed an instruction to send data elsewhere. One occurrence alarms.",
    ),
)

# Every alarm of the environment, by the component of its name (pii-token-<env>-<component>):
# the topic and the project key accept notifications from exactly these.
ALARMS = (
    "agent-log-findings",
    "tokenizer-errors",
    "restorer-errors",
    "tools-errors",
    *(o.alarm for o in OUTCOMES),
)

KEY_EVENTS = ("PutKeyPolicy", "ScheduleKeyDeletion", "DisableKey")


def metric_namespace(n: Names) -> str:
    return f"{PREFIX}/{n.env}"


def alarm_arns(stack: Stack, n: Names) -> list[str]:
    return [
        stack.format_arn(
            service="cloudwatch",
            resource="alarm",
            resource_name=n.resource(alarm),
            arn_format=ArnFormat.COLON_RESOURCE_NAME,
        )
        for alarm in ALARMS
    ]


def filter_pattern(fields: dict[str, str | int]) -> logs.IFilterPattern:
    return logs.FilterPattern.all(
        *(
            logs.FilterPattern.number_value(f"$.{k}", "=", v)
            if isinstance(v, int)
            else logs.FilterPattern.string_value(f"$.{k}", "=", v)
            for k, v in fields.items()
        )
    )


def notify(alarm: cloudwatch.Alarm, topic: sns.ITopic) -> None:
    alarm.add_alarm_action(cloudwatch_actions.SnsAction(topic))
