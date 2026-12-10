"""Measures candidate identifier patterns on temporary resources, run by make probe-patterns.

Target: every engine matches a run of exactly 11 digits, as the Python tokenizer does
(piitoken/identifiers.py adds digit-run boundaries), and nothing inside a longer run
(timestamps, account ids). CloudWatch forbids parentheses in a custom identifier, so it gets
one identifier per position of the number in the event; the guardrail is tried with lookarounds.

Creates a guardrail and a log group named pii-token-<env>-pattern-probe, writes the samples,
reads the results and deletes both, also when a step fails. Results:
results/pattern-probe.json. Read-only for the project's own resources.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import string
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

from infra.config import cloudwatch_identifiers
from infra.naming import PREFIX, validate_env
from piitoken.identifiers import Identifiers
from scripts.verify_regex_engines import maskable, python_spans

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "tests/data/regex_samples.json"
EXTRA = [
    {"id": "only", "text": "12345678903"},
    {"id": "at_start", "text": "12345678903 is the ID."},
    {"id": "at_end", "text": "The ID is 12345678903"},
    {"id": "comma_pair", "text": "IDs 12345678903,98765432106 match."},
    {"id": "timestamp_13", "text": '{"event_timestamp":1796548976773,"id":"0"}'},
    {"id": "account_12", "text": '{"account_id":"123456789012"}'},
    {"id": "nanos_19", "text": '{"timeUnixNano":1796549092736245248}'},
]
CLOUDWATCH_PATTERNS = {rule["name"]: rule["regex"] for rule in cloudwatch_identifiers()}
# Lookarounds are refused by CreateGuardrail ("Regex pattern is invalid", 2026-12-06).
GUARDRAIL_PATTERNS = {
    "NATIONAL_ID_ALL": "^[0-9]{11}$",
    "NATIONAL_ID_START": "^[0-9]{11}[^0-9]",
    "NATIONAL_ID_END": "[^0-9][0-9]{11}$",
    "NATIONAL_ID_MID": "[^0-9][0-9]{11}[^0-9]",
}
CONTROL_PATTERNS = {"NATIONAL_ID": "[0-9]{11}"}
STARS = re.compile(r"\*+")
WAIT = 120
# A policy set a second before the events masked nothing; the control group tells whether it
# was the delay.
POLICY_SETTLE = 60


def python_matches(text: str) -> list[str]:
    [pattern] = Identifiers.load().patterns
    return [m.group(0) for m in pattern.regex.finditer(text)]


def make_guardrail(bedrock, name: str, patterns: dict[str, str]) -> str:
    out = bedrock.create_guardrail(
        name=name,
        blockedInputMessaging="blocked",
        blockedOutputsMessaging="blocked",
        sensitiveInformationPolicyConfig={
            "regexesConfig": [
                # As the Masking stack sets them: without explicit input settings the
                # guardrail detected nothing (free-text test, 2026-12-05).
                {
                    "name": n,
                    "pattern": r,
                    "action": "ANONYMIZE",
                    "inputAction": "ANONYMIZE",
                    "inputEnabled": True,
                    "outputAction": "ANONYMIZE",
                    "outputEnabled": True,
                }
                for n, r in patterns.items()
            ]
        },
    )
    gid = out["guardrailId"]
    for _ in range(30):
        if bedrock.get_guardrail(guardrailIdentifier=gid)["status"] == "READY":
            return gid
        time.sleep(2)
    raise SystemExit(f"guardrail {gid} not READY")


def guardrail_matches(runtime, gid: str, text: str) -> tuple[list[str], str]:
    out = runtime.apply_guardrail(
        guardrailIdentifier=gid,
        guardrailVersion="DRAFT",
        source="INPUT",
        content=[{"text": {"text": text}}],
    )
    matches = [
        f"{r.get('name')}={r.get('match')}"
        for a in out.get("assessments", [])
        for r in a.get("sensitiveInformationPolicy", {}).get("regexes", [])
    ]
    output = out["outputs"][0]["text"] if out.get("outputs") else text
    return matches, output


def protection_policy(patterns: dict[str, str]) -> str:
    names = list(patterns)
    return json.dumps({
        "Name": "pattern-probe", "Version": "2021-06-01",
        "Statement": [
            {"Sid": "audit", "DataIdentifier": names,
             "Operation": {"Audit": {"FindingsDestination": {}}}},
            {"Sid": "redact", "DataIdentifier": names,
             "Operation": {"Deidentify": {"MaskConfig": {}}}},
        ],
        "Configuration": {"CustomDataIdentifier": [
            {"Name": n, "Regex": r} for n, r in patterns.items()]},
    })  # fmt: skip


def masked_events(logs, group: str, samples: list[dict]) -> dict[str, str]:
    nonce = "".join(secrets.choice(string.ascii_lowercase) for _ in range(12))
    logs.create_log_stream(logGroupName=group, logStreamName="probe")
    now = int(time.time() * 1000)
    # One event per sample, the sample alone, so ^ and $ meet the number where the sample has it;
    # the sample is found again by its position in the batch, through the timestamp.
    logs.put_log_events(
        logGroupName=group,
        logStreamName="probe",
        logEvents=[{"timestamp": now + i, "message": s["text"]} for i, s in enumerate(samples)],
    )
    deadline = time.monotonic() + WAIT
    while True:
        events = logs.get_log_events(logGroupName=group, logStreamName="probe", startFromHead=True)[
            "events"
        ]
        if len(events) == len(samples):
            by_time = {e["timestamp"] - now: e["message"] for e in events}
            return {s["id"]: by_time[i] for i, s in enumerate(samples)}
        if time.monotonic() > deadline:
            raise SystemExit(f"{len(events)} of {len(samples)} events after {WAIT}s ({nonce})")
        time.sleep(5)


def mask_verdict(text: str, masked: str) -> dict:
    if len(masked) != len(text):
        return {"verdict": "length changed", "masked": masked}
    stars = {i for m in STARS.finditer(masked) for i in range(*m.span())}
    spans = {i for a, b in python_spans(text) for i in range(a, b)}
    missed = sorted(spans - stars)
    extra = sorted(stars - spans - maskable(text))
    if missed:
        verdict = "misses"
    elif not extra:
        verdict = "exact"
    elif all(not text[i].isdigit() for i in extra):
        verdict = "masks neighbours"
    else:
        verdict = "masks other digits"
    return {"verdict": verdict, "masked": masked, "extra": "".join(text[i] for i in extra)}


def main() -> int:
    env = validate_env(os.environ["ENV"])
    session = boto3.Session()
    if session.client("sts").get_caller_identity()["Account"] != os.environ["ACCOUNT"]:
        raise SystemExit(f"profile is not in ACCOUNT_{env}; nothing done")
    name = f"{PREFIX}-{env}-pattern-probe"
    group = f"/{PREFIX}/{env}/pattern-probe"
    bedrock, logs = session.client("bedrock"), session.client("logs")
    runtime = session.client("bedrock-runtime")
    samples = json.loads(SAMPLES.read_text()) + EXTRA

    gids: dict[str, str] = {}
    rows: list[dict] = []
    guardrail_error = None
    groups = {"candidate": group, "control": f"{group}-control"}
    created: list[str] = []
    try:
        for kind in groups:
            patterns = GUARDRAIL_PATTERNS if kind == "candidate" else CONTROL_PATTERNS
            try:
                gids[kind] = make_guardrail(bedrock, f"{name}-{kind}", patterns)
            except ClientError as e:
                guardrail_error = str(e)
                print(f"guardrail ({kind}) refused the patterns: {guardrail_error}")
        for kind, g in groups.items():
            logs.create_log_group(logGroupName=g)
            created.append(g)
            logs.put_retention_policy(logGroupName=g, retentionInDays=1)
            patterns = CLOUDWATCH_PATTERNS if kind == "candidate" else CONTROL_PATTERNS
            logs.put_data_protection_policy(
                logGroupIdentifier=g, policyDocument=protection_policy(patterns)
            )
        print(f"waiting {POLICY_SETTLE}s for the data protection policies...", flush=True)
        time.sleep(POLICY_SETTLE)
        masked = {kind: masked_events(logs, g, samples) for kind, g in groups.items()}
        for s in samples:
            expected = python_matches(s["text"])
            row = {"id": s["id"], "text": s["text"], "python": expected}
            for kind, gid in gids.items():
                got, output = guardrail_matches(runtime, gid, s["text"])
                row[f"guardrail-{kind}"] = {"matches": got, "output": output}
            for kind in groups:
                row[kind] = mask_verdict(s["text"], masked[kind][s["id"]])
            rows.append(row)
    finally:
        for gid in gids.values():
            bedrock.delete_guardrail(guardrailIdentifier=gid)
            print(f"deleted guardrail {gid}")
        for g in created:
            logs.delete_log_group(logGroupName=g)
            print(f"deleted log group {g}")

    out = ROOT / "results" / "pattern-probe.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps({
        "time": datetime.now(UTC).isoformat(timespec="seconds"),
        "guardrailPatterns": GUARDRAIL_PATTERNS, "guardrailError": guardrail_error,
        "cloudwatchPatterns": CLOUDWATCH_PATTERNS, "samples": rows,
    }, indent=2, ensure_ascii=False) + "\n")  # fmt: skip
    for r in rows:
        print(f"{r['id']}: python {r['python']}")
        for kind in groups:
            g = r.get(f"guardrail-{kind}")
            if g:
                print(f"    guardrail-{kind:<10} {g['matches']}  {g['output']!r}")
        for kind in groups:
            print(f"    logs-{kind:<15} {r[kind]['verdict']:<18} {r[kind]['masked']!r}")
    print(f"pattern-probe: {out.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
