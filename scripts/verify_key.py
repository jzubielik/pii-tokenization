"""Is the HMAC key a KMS HMAC key, and do only the tokenizer and the eraser use it? Run by
make verify-key after a call through the gateways (make run or make smoke-interceptor).

1. DescribeKey of HmacKeyArn (vault key stack): spec HMAC_256, usage GENERATE_VERIFY_MAC,
   Enabled;
2. CloudTrail event history: GenerateMac events on this key in the last LOOKBACK hours, by
   caller role. CloudTrail delivers events within minutes, so the lookup is repeated for up to
   WAIT seconds until the tokenizer's role shows up. Calls by the eraser (make erase) are
   counted and allowed; a call by any other role, the restorer's included, fails the check.

Who may not use the key is measured by verify-read-access (row "key GenerateMac").
Results: results/key.json with the key's metadata and event counts per role, never a request.
"""

from __future__ import annotations

import json
import os
import sys
import time
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path

import boto3

from infra.naming import Names, validate_env
from scripts.mcp_call import stack_outputs

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = {"KeySpec": "HMAC_256", "KeyUsage": "GENERATE_VERIFY_MAC", "KeyState": "Enabled"}
LOOKBACK = 6
WAIT = 900


def key_failures(metadata: dict) -> list[str]:
    return [f"{k}: {metadata.get(k)}, expected {v}" for k, v in EXPECTED.items()
            if metadata.get(k) != v]  # fmt: skip


def callers(events: list[dict], key_arn: str) -> Counter:
    """Successful GenerateMac events on key_arn, counted by the role that called. Refused calls
    (verify-read-access makes them on purpose) carry an errorCode and are left out."""
    found: Counter = Counter()
    for e in events:
        detail = json.loads(e["CloudTrailEvent"])
        if detail.get("errorCode"):
            continue
        if detail.get("requestParameters", {}).get("keyId") != key_arn and not any(
            r.get("ARN") == key_arn for r in detail.get("resources", [])
        ):
            continue
        issuer = detail.get("userIdentity", {}).get("sessionContext", {}).get("sessionIssuer", {})
        found[issuer.get("userName", detail.get("userIdentity", {}).get("arn", "?"))] += 1
    return found


def caller_failures(found: Counter, tokenizer: str, eraser: str) -> list[str]:
    """The tokenizer computes MACs, and the eraser for make erase; any other caller, the
    restorer included, is a failure."""
    failures = []
    if not found[tokenizer]:
        failures.append(f"no GenerateMac by {tokenizer} in the last {LOOKBACK} h")
    others = {r: n for r, n in found.items() if r not in (tokenizer, eraser)}
    if others:
        failures.append(f"GenerateMac by other callers: {others}")
    return failures


def lookup(trail, since: datetime) -> list[dict]:
    pages = trail.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "GenerateMac"}],
        StartTime=since,
    )
    return [e for page in pages for e in page["Events"]]


def main() -> int:
    env = validate_env(os.environ["ENV"])
    session = boto3.Session()
    if session.client("sts").get_caller_identity()["Account"] != os.environ["ACCOUNT"]:
        raise SystemExit(f"profile is not in ACCOUNT_{env}; nothing done")
    key_arn = stack_outputs(session, Names(env, "", "", "").stack("Keys"))["HmacKeyArn"]
    tokenizer = Names(env, "", "", "").resource("tokenizer")
    eraser = Names(env, "", "", "").resource("eraser")

    metadata = session.client("kms").describe_key(KeyId=key_arn)["KeyMetadata"]
    failures = key_failures(metadata)
    print(f"key: {metadata['KeySpec']}, {metadata['KeyUsage']}, {metadata['KeyState']}")

    trail = session.client("cloudtrail")
    since = datetime.now(UTC) - timedelta(hours=LOOKBACK)
    print(f"waiting up to {WAIT}s for GenerateMac by {tokenizer} in CloudTrail...", flush=True)
    deadline = time.monotonic() + WAIT
    while True:
        found = callers(lookup(trail, since), key_arn)
        if found[tokenizer] or time.monotonic() > deadline:
            break
        time.sleep(30)
    failures += caller_failures(found, tokenizer, eraser)

    out = ROOT / "results" / "key.json"
    out.write_text(json.dumps({
        "test": "verify-key",
        "time": datetime.now(UTC).isoformat(timespec="seconds"),
        "key": {k: metadata.get(k) for k in EXPECTED},
        "generateMacByCaller": dict(found),
        "failures": failures,
    }, indent=2) + "\n")  # fmt: skip
    for role, count in found.items():
        print(f"  GenerateMac by {role}: {count}")
    for f in failures:
        print(f"  FAIL {f}")
    print(f"verify-key: {out.relative_to(ROOT)}; failures: {len(failures)}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
