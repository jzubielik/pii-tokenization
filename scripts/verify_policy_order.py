"""Does the Cedar rule of a tool see the data token or the restored value?
Run by make verify-policy-order.

The request interceptor restores tokens to values before the tool runs; whether Policy decides
before or after it is not documented for MCP targets. The rule of find_by_national_id gets one
more condition: p1 requires nationalId like "NATIONAL_ID_*", p2 its negation. With the
exchanged token of adjuster, under each variant:

  data:    nationalId = a NATIONAL_ID_ token from the vault (taken from get_claim)
  control: nationalId = "00000000000" (never a token; under p1 it must be denied)

Allowed for data under p1 (and denied under p2) means Policy sees the token, so it decides
before the interceptor; the opposite means it sees the value. Equal results under p1 and p2
make the test invalid. Ends with the variant final. Also reads the AllowDecisions and
DenyDecisions metrics of the policy engine for the tool, per variant window. The result goes
to results/policy-order.json.
"""

from __future__ import annotations

import json
import os
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import boto3

from infra.naming import validate_env
from piitoken.vault import TOKEN
from scripts.deploy import deploy
from scripts.exchange import exchanged_token
from scripts.mcp_call import TOKENS, call_tool, gateway_url, stack_outputs
from scripts.verify_client_id import outcome

ROOT = Path(__file__).resolve().parents[1]
USER = "adjuster"
TOOL = "Policies___find_by_national_id"
CONTROL = "00000000000"
VARIANTS = ("p1", "p2")
METRICS = ("AllowDecisions", "DenyDecisions")
METRIC_WAIT = 360


def data_token(url: str, token: str) -> str:
    result = call_tool(url, token, "Claims___get_claim", {"claimId": "CLM-1001"})
    text = json.dumps(result.get("body"))
    found: list[str] = [t for t in TOKEN.findall(text) if t.startswith("NATIONAL_ID_")]
    if not found:
        raise SystemExit(f"no NATIONAL_ID_ token in get_claim: HTTP {result['status']}")
    return found[0]


# The order the project is built on: its rules and its documents assume it.
SEES_VALUE = "Policy sees the value: it decides after the request interceptor"


def verdict(results: dict[str, Any]) -> str:
    p1, p2 = results["p1"], results["p2"]
    if p1["control"] != "denied":
        return "invalid: the control call was not denied under p1"
    if p1["data"] == p2["data"]:
        return "invalid: data gave the same result under p1 and p2"
    if p1["data"] == "allowed":
        return "Policy sees the token: it decides before the request interceptor"
    return SEES_VALUE


def exit_code(outcome: str) -> int:
    """0 only for the order the project is built on; another order, like an invalid run, is a
    finding."""
    return 0 if outcome == SEES_VALUE else 1


def metric_sums(cw: Any, engine_id: str, start: datetime, end: datetime) -> dict[str, Any]:
    """Decisions of the policy engine in [start, end), per minute. The metrics have no ToolName
    dimension (seen 2026-12-06) and CloudWatch publishes each decision under several dimension
    sets, so exactly one set is read: OperationName + PolicyEngine. It counts every tool, so
    the window must hold only the calls of one variant."""
    dims = [{"Name": "OperationName", "Value": "AuthorizeAction"},
            {"Name": "PolicyEngine", "Value": engine_id}]  # fmt: skip
    sums = {}
    for name in METRICS:
        points = cw.get_metric_statistics(
            Namespace="AWS/Bedrock-AgentCore", MetricName=name, Dimensions=dims,
            StartTime=start, EndTime=end, Period=60, Statistics=["Sum"],
        )["Datapoints"]  # fmt: skip
        sums[name] = sum(p["Sum"] for p in points)
    return sums


def main() -> int:
    env = validate_env(os.environ["ENV"])
    session = boto3.Session()
    account = session.client("sts").get_caller_identity()["Account"]
    if account != os.environ["ACCOUNT"]:
        raise SystemExit(f"profile is not in ACCOUNT of [env.{env}] (local.toml); nothing done")
    users = stack_outputs(session, f"PiiToken-{env}-Users")
    login = json.loads((TOKENS / env / f"{USER}.json").read_text())["access_token"]
    token = exchanged_token(session, account, env, users, login)

    results: dict[str, dict[str, Any]] = {}
    windows: dict[str, tuple[datetime, datetime]] = {}
    data = None
    try:
        for variant in VARIANTS:
            deploy(session, ["Gateway"], variant)
            url = f"{gateway_url(session, env, 'Tools')}/mcp"
            data = data or data_token(url, token)
            # Metrics are per minute: start the variant's calls on a fresh minute, so the window
            # holds them alone (the get_claim call above stays in the minute before).
            time.sleep(61 - datetime.now(UTC).second)
            start = datetime.now(UTC).replace(second=0, microsecond=0)
            calls = {name: call_tool(url, token, TOOL, {"nationalId": value})
                     for name, value in (("data", data), ("control", CONTROL))}  # fmt: skip
            windows[variant] = (start, start + timedelta(minutes=1))
            time.sleep(max(0, (windows[variant][1] - datetime.now(UTC)).total_seconds()))
            results[variant] = {name: outcome(r) for name, r in calls.items()}
            results[variant]["bodies"] = {name: r["body"] for name, r in calls.items()}
            print(f"--- {variant}: data {results[variant]['data']}, "
                  f"control {results[variant]['control']}")  # fmt: skip
    finally:
        deploy(session, ["Gateway"], "final")

    engine = stack_outputs(session, f"PiiToken-{env}-Gateway")["PolicyEngineArn"].split("/")[-1]
    cw = session.client("cloudwatch")
    print(f"--- metrics of {engine} for {TOOL} (they arrive with a delay; up to {METRIC_WAIT} s)")
    deadline = time.monotonic() + METRIC_WAIT
    while True:
        metrics = {v: metric_sums(cw, engine, s, e) for v, (s, e) in windows.items()}
        if all(sum(per.values()) >= 2 for per in metrics.values()):
            break
        if time.monotonic() > deadline:
            print("    not all metrics arrived; recorded as they are")
            break
        time.sleep(30)
    for variant in VARIANTS:
        results[variant]["metrics"] = metrics[variant]
        results[variant]["window"] = [t.isoformat() for t in windows[variant]]

    outcome_text = verdict(results)
    out = ROOT / "results" / "policy-order.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps({
        "test": "verify-policy-order", "time": datetime.now(UTC).isoformat(timespec="seconds"),
        "tool": TOOL, "dataToken": data, "control": CONTROL, "variants": results,
        "verdict": outcome_text,
    }, indent=2, ensure_ascii=False, default=str) + "\n")  # fmt: skip
    for variant in VARIANTS:
        m = results[variant]["metrics"]
        print(
            f"{variant}: data {results[variant]['data']}, control {results[variant]['control']}, "
            f"AllowDecisions {m['AllowDecisions']:.0f}, DenyDecisions {m['DenyDecisions']:.0f}"
        )
    print(f"verify-policy-order: {outcome_text} ({out.relative_to(ROOT)})")
    return exit_code(outcome_text)


if __name__ == "__main__":
    sys.exit(main())
