import json
from collections import Counter

from scripts.verify_key import caller_failures, callers, key_failures

KEY = "arn:aws:kms:us-east-2:123456789012:key/0a1b"


def event(role: str, key: str = KEY, error: str | None = None) -> dict:
    detail = {
        "userIdentity": {"sessionContext": {"sessionIssuer": {"userName": role}}},
        "requestParameters": {"keyId": key},
        "resources": [{"ARN": key}],
    }
    if error:
        detail["errorCode"] = error
    return {"CloudTrailEvent": json.dumps(detail)}


def test_successful_calls_on_the_key_are_counted_by_role():
    events = [event("pii-token-dev-tokenizer"), event("pii-token-dev-tokenizer")]
    assert callers(events, KEY) == {"pii-token-dev-tokenizer": 2}


def test_refused_calls_and_other_keys_are_left_out():
    other = "arn:aws:kms:us-east-2:1:key/other"
    events = [
        event("pii-token-dev-developer", error="AccessDenied"),
        event("pii-token-dev-tokenizer", key=other),
    ]
    assert callers(events, KEY) == {}


def test_only_the_tokenizer_computes_macs():
    tokenizer = "pii-token-dev-tokenizer"
    assert caller_failures(Counter({tokenizer: 3}), tokenizer) == []
    assert caller_failures(Counter(), tokenizer) == [
        f"no GenerateMac by {tokenizer} in the last 6 h"
    ]
    assert caller_failures(Counter({tokenizer: 1, "pii-token-dev-restorer": 1}), tokenizer) == [
        "GenerateMac by other callers: {'pii-token-dev-restorer': 1}"
    ]


def test_key_must_be_an_enabled_hmac_key():
    good = {"KeySpec": "HMAC_256", "KeyUsage": "GENERATE_VERIFY_MAC", "KeyState": "Enabled"}
    assert key_failures(good) == []
    assert key_failures({**good, "KeyState": "PendingDeletion"}) == [
        "KeyState: PendingDeletion, expected Enabled"
    ]
