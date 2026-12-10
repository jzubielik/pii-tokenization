"""Whether the gateways' application logs hold plain values, run by make
verify-gateway-logs.

One scripted question as adjuster through the Agent target of the entry gateway (the agent then
calls both tools through the tools gateway), then the log groups of both gateways read by
pii-token-<env>-auditor with unmask, so masking cannot hide a value. Expected since the
delivery leaves out body: entries for the run, none with requestBody or responseBody, no plain
value of the example (national ID, name, address) anywhere in them. A plain value fails the
test (exit code 1); so do missing entries after WAIT seconds.

When bodies are logged (before the change), each target's requestBody and responseBody are also
classified as value, token, none or absent: grouped by request_id, the Agent target by its
InvokeHttpGateway entry, a tool by the tools/call request naming it.

Results: results/gateway-logs.json, with the markers found and never the unmasked entries.
"""

from __future__ import annotations

import json
import os
import sys
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path

import boto3

from infra.naming import PREFIX, Names, validate_env
from scripts.flow import QUESTION
from scripts.mcp_call import TOKENS, gateway_url, post
from scripts.run import SESSION_HEADER

ROOT = Path(__file__).resolve().parents[1]
WAIT = 300
SETTLE = 90
USER = "adjuster"
PLAIN = ("12345678903", "Jane Doe", "12 Example Street")
TOKENS_MARKS = ("NATIONAL_ID_", "NAME_", "ADDRESS_")
TOOLS = ("Claims___get_claim", "Policies___find_by_national_id")
TARGETS = ("Agent", *TOOLS)


def exit_code(plain: list[str], with_body: int) -> int:
    """A plain value in the log is a finding, and so is any entry that holds a body: a body
    with tokens only would hold a value the day the interceptor misses one."""
    return 1 if plain or with_body else 0


def role_session(
    session, account: str, env: str, name: str, session_name: str = "verify-gateway-logs"
):
    """A session of pii-token-<env>-<name>; CloudTrail records session_name with it."""
    role = f"arn:aws:iam::{account}:role/{PREFIX}/{PREFIX}-{env}-{name}"
    c = session.client("sts").assume_role(RoleArn=role, RoleSessionName=session_name)["Credentials"]
    return boto3.Session(
        aws_access_key_id=c["AccessKeyId"],
        aws_secret_access_key=c["SecretAccessKey"],
        aws_session_token=c["SessionToken"],
        region_name=session.region_name,
    )


def gateway_groups(logs, env: str) -> dict[str, str]:
    """The application log group of each gateway (Entry, Tools), named after its id."""
    n = Names(env, "", "", "")
    found = {}
    for kind, name in (("Entry", n.entry_gateway), ("Tools", n.tools_gateway)):
        prefix = f"/aws/vendedlogs/bedrock-agentcore/gateway/APPLICATION_LOGS/{name}-"
        groups = logs.describe_log_groups(logGroupNamePrefix=prefix)["logGroups"]
        if len(groups) != 1:
            raise SystemExit(f"expected one gateway log group under {prefix}, found {len(groups)}")
        found[kind] = groups[0]["logGroupName"]
    return found


def read_entries(logs, groups: list[str], start_ms: int) -> list[dict]:
    entries = []
    for group in groups:
        for page in logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, startTime=start_ms, unmask=True
        ):
            for e in page["events"]:
                entries.append(json.loads(e["message"]))
    return entries


def by_target(entries: list[dict]) -> dict[str, list[dict]]:
    requests: dict[str, list[dict]] = {}
    for e in entries:
        requests.setdefault(e.get("request_id", ""), []).append(e)
    found: dict[str, list[dict]] = {t: [] for t in TARGETS}
    for group in requests.values():
        text = json.dumps(group, ensure_ascii=False)
        if "InvokeHttpGateway" in text:
            found["Agent"].extend(group)
        for tool in TOOLS:
            if "method=tools/call" in text and f"name={tool}" in text:
                found[tool].extend(group)
    return found


def classify(entries: list[dict], field: str) -> str:
    texts = [e["body"][field] for e in entries if field in e.get("body", {})]
    if not texts:
        return "absent"
    joined = "\n".join(texts)
    if any(v in joined for v in PLAIN):
        return "value"
    if any(t in joined for t in TOKENS_MARKS):
        return "token"
    return "none"


def markers(entries: list[dict], field: str) -> list[str]:
    joined = "\n".join(e["body"][field] for e in entries if field in e.get("body", {}))
    return [m for m in (*PLAIN, *TOKENS_MARKS) if m in joined]


def main() -> int:
    env = validate_env(os.environ["ENV"])
    session = boto3.Session()
    account = session.client("sts").get_caller_identity()["Account"]
    if account != os.environ["ACCOUNT"]:
        raise SystemExit(f"profile is not in ACCOUNT_{env}; nothing done")
    url = f"{gateway_url(session, env, 'Entry')}/Agent/invocations"
    groups = list(gateway_groups(session.client("logs"), env).values())
    logs = role_session(session, account, env, "auditor").client("logs")

    token = json.loads((TOKENS / env / f"{USER}.json").read_text())["access_token"]
    start_ms = int(time.time() * 1000)
    reply = post(url, token, {"prompt": QUESTION, "mode": "scripted"},
                 {SESSION_HEADER: str(uuid.uuid4())})  # fmt: skip
    print(f"gateway Agent target: HTTP {reply['status']}")
    if reply["status"] != 200:
        raise SystemExit(f"the scripted run failed: {reply['body']}")

    print(f"waiting up to {WAIT}s for the gateway's entries...", flush=True)
    deadline = time.monotonic() + WAIT
    while not read_entries(logs, groups, start_ms):
        if time.monotonic() > deadline:
            print(f"no entries after {WAIT}s")
            return 1
        time.sleep(15)
    # The tool calls follow the first entry by seconds; delivery batches them.
    time.sleep(SETTLE)
    entries = read_entries(logs, groups, start_ms)
    found = by_target(entries)
    text = json.dumps(entries, ensure_ascii=False)
    plain = [v for v in PLAIN if v in text]
    with_body = sum(1 for e in entries if {"requestBody", "responseBody"} & set(e.get("body", {})))
    table = {
        t: {f: classify(found[t], f) for f in ("requestBody", "responseBody")} for t in TARGETS
    }
    out = ROOT / "results" / "gateway-logs.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(
        json.dumps(
            {
                "test": "verify-gateway-logs",
                "time": datetime.now(UTC).isoformat(timespec="seconds"),
                "groups": groups,
                "entries": len(entries),
                "entriesWithBody": with_body,
                "plainValues": plain,
                "result": table,
                "markers": {
                    t: {f: markers(found[t], f) for f in ("requestBody", "responseBody")}
                    for t in TARGETS
                },
                "requestIds": {t: sorted({e.get("request_id") for e in found[t]}) for t in TARGETS},
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n"
    )
    for t, fields in table.items():
        for f, form in fields.items():
            print(f"{t:<32} {f:<13} {form}")
    print(f"entries: {len(entries)}; with requestBody/responseBody: {with_body}")
    print(f"verify-gateway-logs: {out.relative_to(ROOT)}; plain values: {plain or 'none'}")
    if plain:
        print(f"  FAIL plain values in the gateway's log: {plain}")
    if with_body:
        print(f"  FAIL {with_body} entries hold a request or response body")
    return exit_code(plain, with_body)


if __name__ == "__main__":
    sys.exit(main())
