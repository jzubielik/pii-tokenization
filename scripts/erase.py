"""make erase ENV=<env> KIND=<kind>: deletes every vault entry that holds one value (ADR 0004).

The decision to erase belongs to the data controller; this command carries it out (runbook,
section 18.2). It runs as pii-token-<env>-eraser, which the caller's
profile must be permitted to assume (ERASER_PRINCIPALS in [account.<name>]):

1. the value is read from standard input, never from the command line, so that it stays out of
   the shell history and the process list; on a terminal it is not echoed;
2. KMS computes the MAC of the kind and the normalized value with the HMAC key;
3. the index entry of that MAC gives the current token and the earlier ones still alive;
4. one transaction deletes the index entry and those tokens.

The role reads no token entry, so the value is never read back. Only the number of entries
deleted is printed. Spellings the normalization does not join (piitoken/vault.py normalize)
are other values: each needs its own run.
"""

from __future__ import annotations

import getpass
import os
import sys
import time
from typing import Any

import boto3

from infra.naming import Names, validate_env
from piitoken.identifiers import Identifiers
from piitoken.vault import DynamoStore, ErasureInterrupted, erase, kms_mac
from scripts.verify_gateway_logs import role_session


def checked_kind(kind: str, kinds: set[str]) -> str:
    if kind not in kinds:
        raise SystemExit(f"KIND must be one of {', '.join(sorted(kinds))}; nothing done")
    return kind


def read_value(stream: Any, interactive: bool) -> str:
    """One value: typed without echo on a terminal, else the whole input without its final
    line break."""
    value = getpass.getpass("value: ") if interactive else stream.read().removesuffix("\n")
    if not value.strip():
        raise SystemExit("no value given; nothing done")
    return value


def hmac_key_arn(cfn: Any, n: Names) -> str:
    outputs = cfn.describe_stacks(StackName=n.stack("Keys"))["Stacks"][0].get("Outputs", [])
    return next(str(o["OutputValue"]) for o in outputs if o["OutputKey"] == "HmacKeyArn")


def main() -> int:
    env = validate_env(os.environ["ENV"])
    kind = checked_kind(os.environ.get("KIND", ""), Identifiers.load().kinds())
    session = boto3.Session()
    account = session.client("sts").get_caller_identity()["Account"]
    if account != os.environ["ACCOUNT"]:
        raise SystemExit(f"profile is not in ACCOUNT of [env.{env}] (local.toml); nothing done")
    n = Names(env, account, session.region_name, "")
    key_arn = hmac_key_arn(session.client("cloudformation"), n)
    eraser = role_session(session, account, env, "eraser", "make-erase")
    value = read_value(sys.stdin, sys.stdin.isatty())
    try:
        restorable = erase(
            kms_mac(eraser.client("kms"), key_arn),
            DynamoStore(eraser.resource("dynamodb"), n.resource("vault")),
            kind,
            value,
            int(time.time()),
        )
    except ErasureInterrupted:
        raise SystemExit(
            "make erase: the entries of this value changed during every attempt; "
            "not erased, run the command again"
        ) from None
    if restorable is None:
        print("make erase: the vault holds no entry for this value")
    else:
        print(f"make erase: the entries of this value are deleted; {restorable} of its tokens "
              "could still be restored")  # fmt: skip
    return 0


if __name__ == "__main__":
    sys.exit(main())
