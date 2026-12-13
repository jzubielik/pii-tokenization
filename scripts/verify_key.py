"""Is the HMAC key a KMS HMAC key, and do only the tokenizer and the eraser use it? What
acceptance/test_hmac_key.py measures after a question through the gateways.

1. DescribeKey of HmacKeyArn (vault key stack): spec HMAC_256, usage GENERATE_VERIFY_MAC,
   Enabled;
2. CloudTrail event history: GenerateMac events on this key in the last LOOKBACK hours, by
   caller role. CloudTrail delivers events within minutes, so the lookup is repeated for up to
   WAIT seconds until the tokenizer's role shows up. Calls by the eraser (make erase) are
   counted and allowed; a call by any other role, the restorer's included, is a failure.

Who may not use the key is measured by the access matrix (row "key GenerateMac").
"""

from __future__ import annotations

import json
import time
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any

from infra.naming import Names
from scripts.mcp_call import stack_outputs

EXPECTED = {"KeySpec": "HMAC_256", "KeyUsage": "GENERATE_VERIFY_MAC", "KeyState": "Enabled"}
LOOKBACK = 6
WAIT = 900


def key_failures(metadata: dict[str, Any]) -> list[str]:
    return [f"{k}: {metadata.get(k)}, expected {v}" for k, v in EXPECTED.items()
            if metadata.get(k) != v]  # fmt: skip


def callers(events: list[dict[str, Any]], key_arn: str) -> Counter[str]:
    """Successful GenerateMac events on key_arn, counted by the role that called. Refused calls
    (the access matrix makes them on purpose) carry an errorCode and are left out."""
    found: Counter[str] = Counter()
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


def caller_failures(found: Counter[str], tokenizer: str, eraser: str) -> list[str]:
    """The tokenizer computes MACs, and the eraser for make erase; any other caller, the
    restorer included, is a failure."""
    failures = []
    if not found[tokenizer]:
        failures.append(f"no GenerateMac by {tokenizer} in the last {LOOKBACK} h")
    others = {r: n for r, n in found.items() if r not in (tokenizer, eraser)}
    if others:
        failures.append(f"GenerateMac by other callers: {others}")
    return failures


def lookup(trail: Any, since: datetime) -> list[dict[str, Any]]:
    pages = trail.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "GenerateMac"}],
        StartTime=since,
    )
    return [e for page in pages for e in page["Events"]]


def hmac_key_arn(session: Any, env: str) -> str:
    return stack_outputs(session, Names(env, "", "", "").stack("Keys"))["HmacKeyArn"]


def key_metadata(session: Any, key_arn: str) -> dict[str, Any]:
    metadata: dict[str, Any] = session.client("kms").describe_key(KeyId=key_arn)["KeyMetadata"]
    return metadata


def recent_callers(session: Any, key_arn: str, tokenizer: str, clock: Any = time) -> Counter[str]:
    """The callers of GenerateMac on the key in the last LOOKBACK hours, looked up until the
    tokenizer is among them or WAIT seconds have passed."""
    trail = session.client("cloudtrail")
    since = datetime.now(UTC) - timedelta(hours=LOOKBACK)
    deadline = clock.monotonic() + WAIT
    while True:
        found = callers(lookup(trail, since), key_arn)
        if found[tokenizer] or clock.monotonic() > deadline:
            return found
        clock.sleep(30)
