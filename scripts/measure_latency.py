"""Latency and call counts of the deployed path, run by make measure-latency (runbook,
Check the environment).

SEQUENTIAL questions of the agent evaluation's dataset go one at a time through the entry
gateway with the login of adjuster, then BURSTS bursts of CONCURRENT questions at once, the
reserved concurrency of each interceptor function. Every question is answered by the model and
has a session of its own.

Per phase the record holds what the client saw (status, time), and from the two functions' log
groups in the phase's time window: the invocations and their duration (the REPORT line of
Lambda), cold starts, and the calls to KMS and to the detector with their time (the
interceptor's own record, lambdas/interceptor.py Calls). For the whole run it holds the
throttles, errors and concurrency of both functions (AWS/Lambda) and every metric the two
gateways published (AWS/Bedrock-AgentCore), read after METRICS_DELAY seconds because the
gateway's metrics are batched by the minute.

The result goes to docs/evidence/latency.json. It has no gate: the numbers are the input of the
cost and capacity statements of docs/operations.md.
"""

from __future__ import annotations

import json
import math
import re
import sys
import time
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from functools import partial
from typing import Any

from infra.naming import PREFIX
from scripts.auth import Endpoints, access_token
from scripts.mcp_call import gateway_url, post, stack_outputs
from scripts.probe_support import ROOT, start, write_evidence
from scripts.run import SESSION_HEADER

NAME = "latency"
USER = "adjuster"
QUESTIONS = ROOT / "evals" / "data" / "agent_eval.json"
SEQUENTIAL, BURSTS, CONCURRENT = 20, 3, 10
PAUSE, METRICS_DELAY, MARGIN_MS = 5, 180, 2000
FUNCTIONS = ("tokenizer", "restorer")
REPORT = re.compile(
    r"REPORT RequestId: (?P<id>\S+)\s+Duration: (?P<ms>[0-9.]+) ms"
    r"(?:.*?Init Duration: (?P<init>[0-9.]+) ms)?",
    re.DOTALL,
)
LAMBDA_METRICS = (("Throttles", "Sum"), ("Errors", "Sum"), ("ConcurrentExecutions", "Maximum"))
GATEWAY_NAMESPACE = "AWS/Bedrock-AgentCore"
# The suffix AgentCore appends to the name of a gateway, a policy or a policy engine.
GENERATED_ID = re.compile(r"-[a-z0-9]{10}\b")
GATEWAY_STATISTICS = {
    "Duration": ("p50", "p90"),
    "Latency": ("p50", "p90"),
    "TargetExecutionTime": ("p50", "p90"),
}


def spread(values: list[float]) -> dict[str, Any]:
    """Count, minimum, median, 90th percentile (nearest rank) and maximum."""
    if not values:
        return {"n": 0}
    ordered = sorted(values)

    def rank(q: float) -> float:
        return ordered[max(0, math.ceil(q * len(ordered)) - 1)]

    return {"n": len(ordered), "min": ordered[0], "p50": rank(0.5), "p90": rank(0.9),
            "max": ordered[-1]}  # fmt: skip


def reports(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The REPORT lines of Lambda: one per invocation, with the init time of a cold start."""
    found = []
    for event in events:
        match = REPORT.search(event["message"])
        if match:
            found.append(
                {
                    "timestamp": event["timestamp"],
                    "requestId": match["id"],
                    "ms": float(match["ms"]),
                    "initMs": float(match["init"]) if match["init"] else None,
                }
            )
    return found


def records(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The interceptor's own records: the JSON object at the end of a log line."""
    found = []
    for event in events:
        at = event["message"].find("{")
        if at < 0:
            continue
        try:
            record = json.loads(event["message"][at:])
        except ValueError:
            continue
        if isinstance(record, dict) and "direction" in record:
            found.append({"timestamp": event["timestamp"], **record})
    return found


def function_summary(
    events: list[dict[str, Any]], window: tuple[int, int], asked: int
) -> dict[str, Any]:
    """One function in one phase: its invocations in the window and the calls they made."""
    start_ms, end_ms = window[0], window[1] + MARGIN_MS
    inside = [e for e in events if start_ms <= e["timestamp"] <= end_ms]
    invoked, logged = reports(inside), records(inside)
    by_id = {r["requestId"]: r for r in logged}
    calls = {kind: sum(r.get(f"{kind}Calls", 0) for r in logged) for kind in ("kms", "detector")}
    # What the function itself took: its duration without the measured calls.
    own = [
        i["ms"] - by_id[i["requestId"]].get("kmsMs", 0) - by_id[i["requestId"]].get("detectorMs", 0)
        for i in invoked
        if i["requestId"] in by_id
    ]
    return {
        "invocations": len(invoked),
        "invocationsPerQuestion": round(len(invoked) / asked, 2),
        "coldStarts": sum(i["initMs"] is not None for i in invoked),
        "initMs": spread([i["initMs"] for i in invoked if i["initMs"] is not None]),
        "durationMs": spread([i["ms"] for i in invoked]),
        "ownMs": spread(own),
        "directions": dict(Counter(r["direction"] for r in logged)),
        **{f"{kind}Calls": n for kind, n in calls.items()},
        **{f"{kind}CallsPerQuestion": round(n / asked, 2) for kind, n in calls.items()},
        **{
            f"{kind}MsPerInvocation": spread([r[f"{kind}Ms"] for r in logged if f"{kind}Ms" in r])
            for kind in ("kms", "detector")
        },
    }


def phase_summary(name: str, asked: list[dict[str, Any]]) -> dict[str, Any]:
    """What the client saw in one phase; the first question apart in the sequential phase,
    where it may meet instances not yet started."""
    times = [a["ms"] for a in asked]
    summary: dict[str, Any] = {
        "phase": name,
        "asked": len(asked),
        "window": [min(a["start"] for a in asked), max(a["end"] for a in asked)],
        "statuses": dict(Counter(str(a["status"]) for a in asked)),
        "clientMs": spread(times),
    }
    if name == "sequential" and len(times) > 1:
        summary["firstClientMs"], summary["clientMs"] = times[0], spread(times[1:])
    return summary


def ask(url: str, token: str, question: str) -> dict[str, Any]:
    start_ms = int(time.time() * 1000)
    begun = time.perf_counter()
    reply = post(url, token, {"prompt": question, "mode": "model"},
                 {SESSION_HEADER: str(uuid.uuid4())})  # fmt: skip
    return {"start": start_ms, "end": int(time.time() * 1000), "status": reply["status"],
            "ms": round((time.perf_counter() - begun) * 1000)}  # fmt: skip


def log_events(logs: Any, group: str, start_ms: int, end_ms: int) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    pages = logs.get_paginator("filter_log_events").paginate(
        logGroupName=group, startTime=start_ms, endTime=end_ms
    )
    for page in pages:
        found += page["events"]
    return found


def datapoints(
    cloudwatch: Any, queries: list[dict[str, Any]], start_ms: int, end_ms: int
) -> dict[str, list[float]]:
    if not queries:
        return {}
    answer = cloudwatch.get_metric_data(
        MetricDataQueries=queries,
        StartTime=datetime.fromtimestamp(start_ms // 60000 * 60, UTC),
        EndTime=datetime.fromtimestamp((end_ms // 60000 + 2) * 60, UTC),
    )
    return {r["Id"]: r["Values"] for r in answer["MetricDataResults"]}


def query(query_id: str, metric: dict[str, Any], statistic: str) -> dict[str, Any]:
    return {"Id": query_id, "MetricStat": {"Metric": metric, "Period": 60, "Stat": statistic}}


def lambda_metrics(cloudwatch: Any, env: str, start_ms: int, end_ms: int) -> dict[str, Any]:
    found: dict[str, Any] = {}
    for function in FUNCTIONS:
        dimensions = [{"Name": "FunctionName", "Value": f"{PREFIX}-{env}-{function}"}]
        queries = [
            query(
                f"m{n}",
                {"Namespace": "AWS/Lambda", "MetricName": name, "Dimensions": dimensions},
                statistic,
            )
            for n, (name, statistic) in enumerate(LAMBDA_METRICS)
        ]
        values = datapoints(cloudwatch, queries, start_ms, end_ms)
        found[function] = {
            name: (sum if statistic == "Sum" else max)(values.get(f"m{n}") or [0])
            for n, (name, statistic) in enumerate(LAMBDA_METRICS)
        }
    return found


def gateway_metrics(
    cloudwatch: Any, gateway_arn: str, start_ms: int, end_ms: int
) -> list[dict[str, Any]]:
    """Every metric CloudWatch lists for the gateway, per minute of the run: the dimension sets
    are taken from the listing, not assumed. Generated resource IDs in the dimension values are
    replaced by <id>."""
    gateway_id = gateway_arn.rsplit("/", 1)[-1]
    listed = [
        metric
        for page in cloudwatch.get_paginator("list_metrics").paginate(Namespace=GATEWAY_NAMESPACE)
        for metric in page["Metrics"]
        if any(d["Value"].endswith(gateway_id) for d in metric["Dimensions"])
    ]
    series = [
        (metric, statistic)
        for metric in listed
        for statistic in GATEWAY_STATISTICS.get(metric["MetricName"], ("Sum",))
    ]
    found = []
    # GetMetricData takes at most 500 queries; a gateway of this project lists far fewer.
    for at in range(0, len(series), 500):
        part = series[at : at + 500]
        queries = [query(f"m{n}", metric, statistic) for n, (metric, statistic) in enumerate(part)]
        values = datapoints(cloudwatch, queries, start_ms, end_ms)
        found += [
            {
                "metric": metric["MetricName"],
                "statistic": statistic,
                "dimensions": {
                    d["Name"]: GENERATED_ID.sub("-<id>", d["Value"]) for d in metric["Dimensions"]
                },
                "values": values.get(f"m{n}", []),
            }
            for n, (metric, statistic) in enumerate(part)
        ]
    return sorted(found, key=lambda m: (m["metric"], m["statistic"], sorted(m["dimensions"])))


def main() -> int:
    env, session, account = start()
    users = stack_outputs(session, f"PiiToken-{env}-Users")
    gateways = stack_outputs(session, f"PiiToken-{env}-Gateway")
    login = Endpoints(users["LoginDomain"], users["LoginClientId"])
    url = f"{gateway_url(session, env, 'Entry')}/Agent/invocations"
    data = json.loads(QUESTIONS.read_text(encoding="utf-8"))
    questions = [q["question"] for q in data["questions"]]
    needed = SEQUENTIAL + BURSTS * CONCURRENT
    if len(questions) < needed:
        raise SystemExit(f"{QUESTIONS.name} holds {len(questions)} questions, {needed} needed")

    phases: list[tuple[str, list[dict[str, Any]]]] = []
    token = access_token(login, env, USER)
    phases.append(("sequential", [ask(url, token, q) for q in questions[:SEQUENTIAL]]))
    for burst in range(BURSTS):
        time.sleep(PAUSE)
        token = access_token(login, env, USER)
        first = SEQUENTIAL + burst * CONCURRENT
        at_once = questions[first : first + CONCURRENT]
        with ThreadPoolExecutor(max_workers=CONCURRENT) as pool:
            asked = list(pool.map(partial(ask, url, token), at_once))
        phases.append((f"concurrent-{burst + 1}", asked))
        print(f"concurrent-{burst + 1}: {dict(Counter(a['status'] for a in asked))}")

    print(f"waiting {METRICS_DELAY} s for the logs and the metrics of the run")
    time.sleep(METRICS_DELAY)
    start_ms = min(a["start"] for _, asked in phases for a in asked)
    end_ms = max(a["end"] for _, asked in phases for a in asked)
    logs, cloudwatch = session.client("logs"), session.client("cloudwatch")
    events = {
        f: log_events(logs, f"/aws/lambda/{PREFIX}-{env}-{f}", start_ms, end_ms + MARGIN_MS)
        for f in FUNCTIONS
    }
    summaries = []
    for name, asked in phases:
        summary = phase_summary(name, asked)
        window = (summary["window"][0], summary["window"][1])
        summary["functions"] = {
            f: function_summary(events[f], window, len(asked)) for f in FUNCTIONS
        }
        summaries.append(summary)
    record = {
        "questions": {"sequential": SEQUENTIAL, "bursts": BURSTS, "concurrent": CONCURRENT},
        "model": stack_outputs(session, f"PiiToken-{env}-Agent")["ModelId"],
        "phases": summaries,
        "lambda": lambda_metrics(cloudwatch, env, start_ms, end_ms),
        "gateways": {
            kind: gateway_metrics(cloudwatch, gateways[f"{kind}GatewayArn"], start_ms, end_ms)
            for kind in ("Entry", "Tools")
        },
    }
    out = write_evidence(NAME, record, account, session.region_name)
    for s in summaries:
        print(f"{s['phase']:<13} {s['statuses']}  client ms {s['clientMs']}")
    print(f"lambda: {record['lambda']}")
    print(f"measure-latency: {out.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
