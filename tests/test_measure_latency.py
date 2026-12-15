import json

from scripts.measure_latency import (
    function_summary,
    gateway_metrics,
    phase_summary,
    records,
    reports,
    spread,
)

WARM = (
    "REPORT RequestId: req-2\tDuration: 41.50 ms\tBilled Duration: 42 ms\t"
    "Memory Size: 256 MB\tMax Memory Used: 90 MB\t\n"
)
COLD = (
    "REPORT RequestId: req-1\tDuration: 120.00 ms\tBilled Duration: 700 ms\t"
    "Memory Size: 256 MB\tMax Memory Used: 90 MB\tInit Duration: 580.25 ms\t\n"
)


def line(timestamp: int, message: str) -> dict:
    return {"timestamp": timestamp, "message": message}


def own_record(request_id: str, **fields) -> str:
    record = {"requestId": request_id, "direction": "agent-request", "replacements": 1, **fields}
    return f"[INFO]\t2026-12-13T10:00:00.000Z\t{request_id}\t{json.dumps(record)}\n"


def test_spread_uses_the_nearest_rank():
    assert spread([]) == {"n": 0}
    assert spread([5]) == {"n": 1, "min": 5, "p50": 5, "p90": 5, "max": 5}
    assert spread(list(range(1, 11))) == {"n": 10, "min": 1, "p50": 5, "p90": 9, "max": 10}


def test_report_lines_give_the_duration_and_the_init_time_of_a_cold_start():
    found = reports([line(1, COLD), line(2, WARM), line(3, "START RequestId: req-3")])
    assert found == [
        {"timestamp": 1, "requestId": "req-1", "ms": 120.0, "initMs": 580.25},
        {"timestamp": 2, "requestId": "req-2", "ms": 41.5, "initMs": None},
    ]


def test_only_the_interceptors_own_records_are_read():
    events = [line(1, own_record("req-1", kmsCalls=2, kmsMs=30)), line(2, WARM),
              line(3, "[INFO] {not json"), line(4, '[INFO] {"other": 1}')]  # fmt: skip
    [record] = records(events)
    assert record["requestId"] == "req-1" and record["kmsCalls"] == 2


def test_a_function_is_summarised_from_the_events_of_the_phases_window():
    events = [
        line(1000, own_record("req-1", kmsCalls=2, kmsMs=30, detectorCalls=1, detectorMs=60)),
        line(1001, COLD),
        line(1500, own_record("req-2")),
        line(1501, WARM),
        line(9000, own_record("req-9", kmsCalls=5, kmsMs=99)),
    ]
    found = function_summary(events, (900, 1600), asked=2)
    assert found["invocations"] == 2 and found["invocationsPerQuestion"] == 1.0
    assert found["coldStarts"] == 1 and found["initMs"]["max"] == 580.25
    assert (found["kmsCalls"], found["detectorCalls"]) == (2, 1)
    assert found["kmsCallsPerQuestion"] == 1.0 and found["detectorCallsPerQuestion"] == 0.5
    assert found["kmsMsPerInvocation"] == {"n": 1, "min": 30, "p50": 30, "p90": 30, "max": 30}
    # 120 ms without 30 ms of KMS and 60 ms of the detector; the warm call made none.
    assert sorted(found["ownMs"][k] for k in ("min", "max")) == [30.0, 41.5]
    assert found["directions"] == {"agent-request": 2}


def test_the_first_sequential_question_is_reported_apart():
    asked = [{"start": 10 * n, "end": 10 * n + 5, "status": 200, "ms": ms}
             for n, ms in enumerate([900, 300, 320])]  # fmt: skip
    sequential = phase_summary("sequential", asked)
    assert sequential["firstClientMs"] == 900 and sequential["clientMs"]["max"] == 320
    assert sequential["window"] == [0, 25] and sequential["statuses"] == {"200": 3}
    burst = phase_summary("concurrent-1", [*asked, {"start": 1, "end": 2, "status": 429, "ms": 4}])
    assert "firstClientMs" not in burst and burst["clientMs"]["n"] == 4
    assert burst["statuses"] == {"200": 3, "429": 1}


class FakeCloudWatch:
    def __init__(self, metrics: list[dict]) -> None:
        self.metrics = metrics
        self.queries: list[dict] = []

    def get_paginator(self, name: str):
        assert name == "list_metrics"
        return self

    def paginate(self, Namespace: str):  # noqa: N803 - the name of the boto3 parameter
        assert Namespace == "AWS/Bedrock-AgentCore"
        return [{"Metrics": self.metrics}]

    def get_metric_data(self, MetricDataQueries, StartTime, EndTime):  # noqa: N803
        self.queries = MetricDataQueries
        return {"MetricDataResults": [{"Id": q["Id"], "Values": [1.0]} for q in MetricDataQueries]}


def test_gateway_metrics_are_those_listed_for_the_gateway():
    arn = (
        "arn:aws:bedrock-agentcore:us-east-2:111122223333:gateway/"
        "pii-token-dev-gateway-entry-k3x9p2m7qa"
    )
    mine = [{"Name": "Resource", "Value": arn}, {"Name": "Operation", "Value": "InvokeGateway"}]
    other = [{"Name": "Resource", "Value": arn.replace("entry-k3x9p2m7qa", "tools-a1b2c3d4e5")}]
    cloudwatch = FakeCloudWatch([
        {"Namespace": "AWS/Bedrock-AgentCore", "MetricName": "Duration", "Dimensions": mine},
        {"Namespace": "AWS/Bedrock-AgentCore", "MetricName": "Throttles", "Dimensions": mine},
        {"Namespace": "AWS/Bedrock-AgentCore", "MetricName": "Throttles", "Dimensions": other},
    ])  # fmt: skip
    found = gateway_metrics(cloudwatch, arn, 0, 120000)
    assert [(m["metric"], m["statistic"]) for m in found] == [
        ("Duration", "p50"), ("Duration", "p90"), ("Throttles", "Sum"),
    ]  # fmt: skip
    masked = arn.replace("-k3x9p2m7qa", "-<id>")
    assert all(m["values"] == [1.0] and m["dimensions"]["Resource"] == masked for m in found)
    assert len(cloudwatch.queries) == 3
