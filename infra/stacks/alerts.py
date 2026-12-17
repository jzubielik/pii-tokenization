"""Alerts of an environment: one SNS topic, pii-token-<env>-alerts, encrypted with the project key,
that every alarm of the environment and the rule on changes of its data keys notify. The Masking
stack creates it without a subscription; the owner of the environment subscribes the people who
answer.

Interceptor outcomes are counted by metric filters on the categories the two functions already
log (direction, status, error type, outcome) and on their count of replacements, never on a
value. CloudWatch filter patterns cannot test that a field exists (CloudWatch Logs guide,
"Filter pattern syntax": EXISTS is not supported), so each outcome is an equality of fields
with a fixed value, and one of them also a count above a bound.
"""

from __future__ import annotations

from dataclasses import dataclass, field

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
    # Numeric fields that must be above a bound for the entry to count.
    above: dict[str, int] = field(default_factory=dict)


# Tokens restored in one answer above which the answer is reported. Chosen for the demo's
# tools and not measured on traffic (docs/threat-model.md, section 10).
RESTORES_IN_ONE_ANSWER = 20

OUTCOMES = (
    Outcome(
        "TokenizationUnavailable",
        "tokenization-unavailable",
        "tokenizer",
        {"direction": "agent-reply", "status": 503},
        1,
        "A question was refused with 503: the vault, the HMAC key or the detector failed. No "
        "rate is expected in normal operation, so one occurrence alarms.",
    ),
    Outcome(
        "ResultWithheld",
        "result-withheld",
        "tokenizer",
        {"direction": "tool-response", "outcome": "result_withheld"},
        1,
        "A tool result was withheld: a field is not classified, the vault, the HMAC key or the "
        "detector failed, or the detector found an instruction in the result. A released tool "
        "does not produce it in normal operation, so one occurrence alarms.",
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
        "An answer was replaced with 502: its tokens could not be restored from the vault, or "
        "the agent returned no answer text. "
        "The function answers instead of failing, so its error alarm does not see it; no rate "
        "is expected in normal operation, so one occurrence alarms.",
    ),
    Outcome(
        "PromptAttack",
        "prompt-attack",
        "tokenizer",
        {"direction": "agent-reply", "status": 400, "error": "PromptAttack"},
        1,
        "A question was refused with 400: the detector found an instruction meant to "
        "override the agent's own. One occurrence alarms.",
    ),
    Outcome(
        "LinksRemoved",
        "links-removed",
        "restorer",
        {"direction": "agent-response", "outcome": "links_removed"},
        1,
        "An answer held a link, an image, a URL or an HTML tag, which the restorer replaced "
        "with a notice: the model followed an instruction in its data. One occurrence alarms.",
    ),
    Outcome(
        "RestoresUnusual",
        "restores-unusual",
        "restorer",
        {"direction": "agent-response"},
        1,
        f"One answer restored more than {RESTORES_IN_ONE_ANSWER} tokens to their values: more "
        "personal data than an answer about one claim holds. The record of the answer names "
        "the caller and the tokens. One occurrence alarms.",
        {"replacements": RESTORES_IN_ONE_ANSWER},
    ),
    *(
        Outcome(
            f"{function.capitalize()}Failed",
            f"{function}-failed",
            function,
            {"direction": "interceptor-failed"},
            1,
            f"The {function} failed on an event of a gateway and answered with a refusal: 500 "
            "for a question or an answer, a JSON-RPC error for an MCP request. The function "
            "answers instead of failing, so its error alarm does not see it; the entry names "
            "the type of the exception. One occurrence alarms, and the alarm rolls back a "
            "deployment as the error alarm does.",
        )
        for function in ("tokenizer", "restorer")
    ),
)

# The outcome by which a function reports its own failure, per function.
FAILED = {o.function: o.alarm for o in OUTCOMES if o.fields == {"direction": "interceptor-failed"}}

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


def filter_pattern(outcome: Outcome) -> logs.IFilterPattern:
    return logs.FilterPattern.all(
        *(
            logs.FilterPattern.number_value(f"$.{k}", "=", v)
            if isinstance(v, int)
            else logs.FilterPattern.string_value(f"$.{k}", "=", v)
            for k, v in outcome.fields.items()
        ),
        *(logs.FilterPattern.number_value(f"$.{k}", ">", v) for k, v in outcome.above.items()),
    )


def notify(alarm: cloudwatch.Alarm, topic: sns.ITopic) -> None:
    alarm.add_alarm_action(cloudwatch_actions.SnsAction(topic))
