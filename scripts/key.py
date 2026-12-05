"""The environment's HMAC key: 32 random bytes as hex in SSM /pii-token/<env>/hmac-key
(SecureString, Standard tier, key aws/ssm), outside CDK so the value is in no template.
The interceptor reads it with bytes.fromhex (lambdas/interceptor.py). The value is never
printed.

An existing key is kept unless ROTATE=1: a new key gives every value a new token, so the
tokens already in the vault no longer match any new request.
"""

from __future__ import annotations

import os
import secrets
import sys

import boto3

from infra.naming import PROJECT, validate_env

KEY_BYTES = 32


def exists(ssm, name: str) -> bool:
    found = ssm.describe_parameters(
        ParameterFilters=[{"Key": "Name", "Option": "Equals", "Values": [name]}]
    )["Parameters"]
    return bool(found)


def put_key(ssm, name: str, rotate: bool) -> str:
    present = exists(ssm, name)
    if present and not rotate:
        raise SystemExit(
            f"{name} exists; nothing changed. ROTATE=1 replaces it "
            "(tokens already in the vault stop matching)"
        )
    args = {
        "Name": name,
        "Value": secrets.token_bytes(KEY_BYTES).hex(),
        "Type": "SecureString",
        "Tier": "Standard",
        "Overwrite": present,
    }
    if not present:
        args["Tags"] = [{"Key": "project", "Value": PROJECT}]
    ssm.put_parameter(**args)
    return "replaced" if present else "created"


def main() -> int:
    env = validate_env(os.environ["ENV"])
    session = boto3.Session()
    if session.client("sts").get_caller_identity()["Account"] != os.environ["ACCOUNT"]:
        raise SystemExit(f"profile is not in ACCOUNT_{env}; nothing done")
    name = f"/pii-token/{env}/hmac-key"
    result = put_key(session.client("ssm"), name, os.environ.get("ROTATE") == "1")
    print(f"key: {name} {result} (SecureString, Standard); the value is not shown")
    return 0


if __name__ == "__main__":
    sys.exit(main())
