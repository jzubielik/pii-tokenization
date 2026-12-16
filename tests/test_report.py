import json
from datetime import UTC, datetime
from types import SimpleNamespace

from botocore.exceptions import ClientError

from infra.naming import Names
from scripts import report

N = Names("dev", "111111111111", "eu-central-1", "0a1b2c3d", "test")
TOKENIZER = "/aws/lambda/pii-token-dev-tokenizer"
RESTORER = "/aws/lambda/pii-token-dev-restorer"
CALLER = "3f0c2a4e-1111-4222-8333-444455556666"


def paged(operation, pages_of):
    """A client whose paginator of ``operation`` returns pages_of(**query) and keeps the queries."""
    asked = []

    def paginate(**query):
        asked.append(query)
        return pages_of(**query)

    def get_paginator(name):
        assert name == operation
        return SimpleNamespace(paginate=paginate)

    return SimpleNamespace(get_paginator=get_paginator), asked


def log_event(at_ms: int, record: dict) -> dict:
    line = f"[INFO]\t2026-12-16T10:00:00.000Z\trequest-1\t{json.dumps(record)}\n"
    return {"timestamp": at_ms, "message": line}


def logs_with(groups: dict[str, list[dict]]):
    return paged("filter_log_events", lambda **q: [{"events": groups[q["logGroupName"]]}])


def test_one_filter_becomes_a_filter_pattern():
    assert report.filter_pattern("CLM-1001", "", False) == '"CLM-1001"'
    assert report.filter_pattern("", "mcp-refused", False) == '{ $.direction = "mcp-refused" }'
    assert report.filter_pattern("", "", True) == '{ $.error = "*" }'
    assert report.filter_pattern("", "", False) == ""


def test_the_record_is_read_after_the_columns_of_the_lambda_runtime():
    assert report.record_of(log_event(1, {"direction": "tool-response"})["message"]) == {
        "direction": "tool-response"
    }
    assert report.record_of("START RequestId: 1") is None
    assert report.record_of("[INFO] {not json") is None


def test_events_are_read_unmasked_and_from_the_start_only_when_asked():
    logs, asked = logs_with({TOKENIZER: []})
    report.events(logs, TOKENIZER, "", None, unmask=False)
    report.events(logs, TOKENIZER, '"x"', 5, unmask=True)
    assert asked == [
        {"logGroupName": TOKENIZER},
        {"logGroupName": TOKENIZER, "filterPattern": '"x"', "startTime": 5, "unmask": True},
    ]


def test_audit_names_who_received_a_record_and_what_was_restored_for_them(monkeypatch):
    monkeypatch.setattr(report, "user_name", lambda session, n, caller: "adjuster")
    result = {"direction": "tool-response", "caller": CALLER, "tool": "Claims___get_claim",
              "records": {"claimId": ["CLM-1001"]}, "tokens": ["NAME_a", "ADDRESS_b"]}  # fmt: skip
    logs, asked = logs_with(
        {
            TOKENIZER: [
                log_event(1_000, result),
                # The identifier in the text of another record's entry is no match.
                log_event(2_000, {**result, "records": {"claimId": ["CLM-10019"]}}),
                log_event(3_000, {**result, "direction": "tool-request"}),
            ],
            RESTORER: [
                log_event(
                    4_000,
                    {
                        "direction": "agent-response",
                        "caller": CALLER,
                        "tokens": ["NAME_a", "ADDRESS_b"],
                    },
                ),  # fmt: skip
                log_event(
                    5_000, {"direction": "tool-request", "caller": CALLER, "tokens": ["NAME_a"]}
                ),  # fmt: skip
                log_event(
                    6_000, {"direction": "agent-response", "caller": CALLER, "tokens": ["PHONE_c"]}
                ),  # fmt: skip
            ],
        }
    )
    assert report.audit(None, logs, N, "CLM-1001") == [
        f"1970-01-01T00:00:01Z returned to {CALLER} (adjuster) by Claims___get_claim: 2 token(s)",
        "  1970-01-01T00:00:04Z shown in an answer: 2 of them",
        "  1970-01-01T00:00:05Z passed to a tool: 1 of them",
    ]
    assert asked[0] == {"logGroupName": TOKENIZER, "filterPattern": '"CLM-1001"', "unmask": True}
    assert asked[1]["filterPattern"] == f'{{ $.caller = "{CALLER}" }}'


def test_generate_mac_calls_are_counted_per_role_for_the_key_only():
    key = "arn:aws:kms:eu-central-1:111111111111:key/hmac"

    def trail_event(role: str, key_arn: str) -> dict:
        issuer = f"arn:aws:iam::111111111111:role/pii-token/{role}"
        detail = {
            "userIdentity": {
                "arn": f"arn:aws:sts::111111111111:assumed-role/{role}/s",
                "sessionContext": {"sessionIssuer": {"arn": issuer}},
            },  # fmt: skip
            "resources": [{"ARN": key_arn}],
        }
        return {"CloudTrailEvent": json.dumps(detail)}

    events = [trail_event("pii-token-dev-tokenizer", key)] * 2 + [
        trail_event("other", key),
        trail_event("pii-token-dev-tokenizer", "arn:aws:kms:eu-central-1:111111111111:key/x"),
    ]
    cloudtrail, asked = paged("lookup_events", lambda **q: [{"Events": events}])
    start = datetime(2026, 12, 16, tzinfo=UTC)
    assert report.key_callers(cloudtrail, key, start) == {
        "arn:aws:iam::111111111111:role/pii-token/pii-token-dev-tokenizer": 2,
        "arn:aws:iam::111111111111:role/pii-token/other": 1,
    }
    assert asked[0]["StartTime"] == start


def test_a_stack_that_does_not_exist_is_reported_as_not_deployed():
    def describe_stacks(StackName):
        if StackName.endswith("-Backup"):
            error = {"Error": {"Code": "ValidationError", "Message": f"{StackName} does not exist"}}
            raise ClientError(error, "DescribeStacks")
        return {"Stacks": [{"StackStatus": "UPDATE_COMPLETE"}]}

    found = dict(report.stacks(SimpleNamespace(describe_stacks=describe_stacks), N))
    assert found["PiiToken-dev-Backup"] == "not deployed"
    assert found["PiiToken-dev-Keys"] == "UPDATE_COMPLETE" and len(found) == 7


def test_only_the_alarms_of_this_environment_are_reported():
    alarms = [{"AlarmName": "pii-token-dev-prompt-attack"},
              {"AlarmName": "pii-token-dev-2-prompt-attack"}]  # fmt: skip
    cloudwatch, asked = paged("describe_alarms", lambda **q: [{"MetricAlarms": alarms}])
    assert report.raised_alarms(cloudwatch, N) == ["pii-token-dev-prompt-attack"]
    assert asked == [{"AlarmNamePrefix": "pii-token-dev-", "StateValue": "ALARM"}]
