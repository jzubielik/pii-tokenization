"""Read-only reports of a deployed environment, run by make:

  status    the stacks of the environment with their status, and its alarms in the state ALARM
  logs      the entries of one log group (GROUP) of the last SINCE minutes, all of them or those
            that hold PATTERN, have the direction DIRECTION, or name an error (ERRORS=1)
  audit-record  who received the record RECORD, and whether its values were shown to them
  backups   the recovery points of the environment's backup vault
  key-use   who called GenerateMac with the HMAC key in the last SINCE minutes, and how often

logs and audit-record read a log group as the role that may read it (docs/runbook.md, Read the
logs), so the caller must be named in the principals of that role; the tools
group is read with the caller's own profile. An entry of the interceptor
functions holds tokens, never values; the auditor reads it unmasked because the mask of the log
group covers part of some identifiers.
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any

import boto3
from botocore.exceptions import ClientError

from infra.naming import BACKUP_STACK_PART, INVOCATION_LOG_GROUP, PREFIX, STACK_PARTS, Names
from scripts.deploy import environment
from scripts.observability import agent_log_group, outputs
from scripts.verify_gateway_logs import gateway_groups, role_session

# GROUP of make logs: the role that reads the group; None reads with the caller's own profile.
GROUPS: dict[str, str | None] = {
    "tokenizer": "auditor",
    "restorer": "auditor",
    "tools": None,
    "agent": "developer",
    "gateway-entry": "gw-operator",
    "gateway-tools": "gw-operator",
    "invocations": "auditor",
}
RECORD = re.compile(r"[A-Za-z0-9-]+")
SESSION_NAME = "report"


def stacks(cfn: Any, n: Names) -> list[tuple[str, str]]:
    found = []
    for part in (*STACK_PARTS, BACKUP_STACK_PART):
        try:
            status = cfn.describe_stacks(StackName=n.stack(part))["Stacks"][0]["StackStatus"]
        except ClientError as error:
            if "does not exist" not in str(error):
                raise
            status = "not deployed"
        found.append((n.stack(part), status))
    return found


def raised_alarms(cloudwatch: Any, n: Names) -> list[str]:
    pages = cloudwatch.get_paginator("describe_alarms").paginate(
        AlarmNamePrefix=f"{PREFIX}-{n.env}-", StateValue="ALARM"
    )
    names = [a["AlarmName"] for page in pages for a in page["MetricAlarms"]]
    return sorted(name for name in names if n.owns(name))


def group_name(session: Any, n: Names, group: str) -> str:
    if group in ("tokenizer", "restorer", "tools"):
        return f"/aws/lambda/{n.resource(group)}"
    if group == "agent":
        return agent_log_group(session, n.env)
    if group == "invocations":
        return INVOCATION_LOG_GROUP
    kind = {"gateway-entry": "Entry", "gateway-tools": "Tools"}[group]
    return gateway_groups(session.client("logs"), n.env)[kind]


def filter_pattern(pattern: str, direction: str, errors: bool) -> str:
    """The CloudWatch Logs filter pattern of the one filter given; empty for every entry."""
    if pattern:
        return json.dumps(pattern)
    if direction:
        return f"{{ $.direction = {json.dumps(direction)} }}"
    return '{ $.error = "*" }' if errors else ""


def events(
    logs: Any, group: str, pattern: str, start_ms: int | None, unmask: bool
) -> list[dict[str, Any]]:
    query: dict[str, Any] = {"logGroupName": group}
    if pattern:
        query["filterPattern"] = pattern
    if start_ms is not None:
        query["startTime"] = start_ms
    if unmask:
        query["unmask"] = True
    pages = logs.get_paginator("filter_log_events").paginate(**query)
    return [event for page in pages for event in page["events"]]


def record_of(message: str) -> dict[str, Any] | None:
    """The record an interceptor function logged: one JSON object, after the columns the Lambda
    runtime writes before it."""
    at = message.find("{")
    if at < 0:
        return None
    try:
        record = json.loads(message[at:])
    except ValueError:
        return None
    return record if isinstance(record, dict) else None


def when(timestamp_ms: int) -> str:
    return datetime.fromtimestamp(timestamp_ms / 1000, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def records(logs: Any, group: str, pattern: str) -> list[tuple[int, dict[str, Any]]]:
    found = []
    for event in events(logs, group, pattern, None, unmask=True):
        record = record_of(event["message"])
        if record is not None:
            found.append((event["timestamp"], record))
    return sorted(found, key=lambda entry: entry[0])


def received(logs: Any, n: Names, record_id: str) -> list[tuple[int, dict[str, Any]]]:
    """The tool results that held the record: each names the caller and the tokens issued."""
    group = f"/aws/lambda/{n.resource('tokenizer')}"
    return [
        (at, entry)
        for at, entry in records(logs, group, json.dumps(record_id))
        if entry.get("direction") == "tool-response"
        and any(record_id in ids for ids in entry.get("records", {}).values())
    ]


def restores(logs: Any, n: Names, caller: str, tokens: set[str]) -> list[tuple[int, str, int]]:
    """(time, direction, number of the tokens) of each restore for the caller that turned one of
    the tokens back into its value."""
    group = f"/aws/lambda/{n.resource('restorer')}"
    found = []
    for at, entry in records(logs, group, f"{{ $.caller = {json.dumps(caller)} }}"):
        shared = tokens & set(entry.get("tokens", []))
        if shared:
            found.append((at, entry.get("direction", ""), len(shared)))
    return found


def user_name(session: Any, n: Names, caller: str) -> str:
    """The user name of a token's subject; unknown when the profile may not read the pool."""
    try:
        pool = outputs(session, n.stack("Users"))["UserPoolId"]
        users = session.client("cognito-idp").list_users(
            UserPoolId=pool, Filter=f'sub = "{caller}"'
        )["Users"]
    except ClientError:
        return "unknown"
    return users[0]["Username"] if users else "unknown"


def audit(session: Any, logs: Any, n: Names, record_id: str) -> list[str]:
    lines = []
    for at, entry in received(logs, n, record_id):
        caller, tokens = entry.get("caller", ""), set(entry.get("tokens", []))
        lines.append(
            f"{when(at)} returned to {caller} ({user_name(session, n, caller)}) by "
            f"{entry.get('tool', '')}: {len(tokens)} token(s)"
        )
        for restored_at, direction, count in restores(logs, n, caller, tokens):
            shown = "shown in an answer" if direction == "agent-response" else "passed to a tool"
            lines.append(f"  {when(restored_at)} {shown}: {count} of them")
    return lines


def recovery_points(backup: Any, n: Names) -> list[tuple[str, str, str]]:
    pages = backup.get_paginator("list_recovery_points_by_backup_vault")
    return [
        (p["RecoveryPointArn"], p["Status"], p["CreationDate"].strftime("%Y-%m-%dT%H:%M:%SZ"))
        for page in pages.paginate(BackupVaultName=n.resource("backup"))
        for p in page["RecoveryPoints"]
    ]


def key_callers(cloudtrail: Any, key_arn: str, start: datetime) -> Counter[str]:
    """How often each principal called GenerateMac with the key. An assumed role is counted
    under the role, not under each of its sessions."""
    pages = cloudtrail.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "GenerateMac"}],
        StartTime=start,
    )
    callers: Counter[str] = Counter()
    for page in pages:
        for event in page["Events"]:
            detail = json.loads(event["CloudTrailEvent"])
            if key_arn not in [r.get("ARN") for r in detail.get("resources", [])]:
                continue
            identity = detail.get("userIdentity", {})
            issuer = identity.get("sessionContext", {}).get("sessionIssuer", {})
            callers[issuer.get("arn") or identity.get("arn", "unknown")] += 1
    return callers


def minutes(default: int) -> int:
    return int(os.environ.get("SINCE") or default)


def main(argv: list[str] | None = None) -> int:
    (command,) = argv or sys.argv[1:]
    session = boto3.Session()
    me, n = environment(session)
    if command == "status":
        for stack, status in stacks(session.client("cloudformation"), n):
            print(f"status: {stack} {status}")
        alarms = raised_alarms(session.client("cloudwatch"), n)
        print(f"status: alarms in ALARM: {', '.join(alarms) or 'none'}")
    elif command == "logs":
        group = os.environ["GROUP"]
        role = GROUPS[group]
        name = group_name(session, n, group)
        reader = (
            role_session(session, me["Account"], n.env, role, SESSION_NAME) if role else session
        )
        pattern = filter_pattern(
            os.environ.get("PATTERN", ""),
            os.environ.get("DIRECTION", ""),
            os.environ.get("ERRORS") == "1",
        )
        since = minutes(60)
        start_ms = int((time.time() - since * 60) * 1000)
        found = events(reader.client("logs"), name, pattern, start_ms, unmask=role == "auditor")
        for event in found:
            print(f"{when(event['timestamp'])} {event['message'].rstrip()}")
        print(f"logs: {len(found)} entries of {name} in the last {since} minute(s)")
    elif command == "audit-record":
        record_id = os.environ["RECORD"]
        auditor = role_session(session, me["Account"], n.env, "auditor", SESSION_NAME)
        lines = audit(session, auditor.client("logs"), n, record_id)
        for line in lines:
            print(f"audit-record: {line}")
        if not lines:
            print(f"audit-record: no tool result held {record_id} within the log retention")
    elif command == "backups":
        try:
            points = recovery_points(session.client("backup"), n)
        except ClientError as error:
            # AWS Backup answers AccessDeniedException for a vault that does not exist.
            code = error.response["Error"]["Code"]
            if code not in ("AccessDeniedException", "ResourceNotFoundException"):
                raise
            raise SystemExit(
                f"backups: {n.resource('backup')} cannot be read ({code}): the vault exists "
                "after make backup"
            ) from None
        for arn, status, created in points:
            print(f"backups: {created} {status} {arn}")
        print(f"backups: {len(points)} recovery point(s) in {n.resource('backup')}")
    elif command == "key-use":
        since = minutes(1440)
        key_arn = outputs(session, n.stack("Keys"))["HmacKeyArn"]
        start = datetime.now(UTC) - timedelta(minutes=since)
        callers = key_callers(session.client("cloudtrail"), key_arn, start)
        expected = {n.resource("tokenizer"), n.resource("eraser")}
        for arn, count in sorted(callers.items()):
            known = arn.rsplit("/", 1)[-1] in expected
            print(f"key-use: {count} call(s) by {arn}{'' if known else ' (UNEXPECTED)'}")
        print(f"key-use: {sum(callers.values())} GenerateMac call(s) in the last {since} minute(s)")
    else:
        raise SystemExit(f"unknown report {command!r}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
