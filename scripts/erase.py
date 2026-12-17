"""make erase ENV=<env> KIND=<kind>: deletes every vault entry that holds one value (ADR 0004).

The decision to erase belongs to the data controller; this command carries it out (runbook,
Erase a person's data). It runs as pii-token-<env>-eraser, which the caller's
profile must be permitted to assume (ERASER_PRINCIPALS in [account.<name>]):

1. the value is read from standard input, never from the command line, so that it stays out of
   the shell history and the process list; on a terminal it is not echoed;
2. KMS computes the MAC of the kind and the normalized value with the HMAC key;
3. the index entry of that MAC gives the current token and the earlier ones still alive;
4. one transaction deletes the index entry and those tokens.

Before the delete, the index key is recorded in the register of erasures,
pii-token-<env>-erasures (infra/stacks/vault.py), without the value, for one day longer
than the backup plan keeps a recovery point. make erase-replay (replay) deletes again the
entries of every index key in the register: after a restore of the vault, which returns the
entries erased after the restored time (runbook, Erase a person's data).

The role reads no token entry, so the value is never read back. Only the number of tokens
still restorable is printed. Spellings the normalization does not join (piitoken/vault.py
normalize) are other values: each needs its own run, except the digits of an identifier
written in groups, which the free-text search stores and erase_spellings deletes as well.
"""

from __future__ import annotations

import getpass
import os
import sys
import time
from typing import Any, Protocol

import boto3

from infra.naming import Names, validate_env
from infra.retention import DAY
from infra.stacks.backup import RETENTION_DAYS
from piitoken.identifiers import Identifiers
from piitoken.vault import (
    EXPIRES_AT,
    DynamoStore,
    ErasureInterrupted,
    Mac,
    Store,
    erase_index,
    index_of,
    kms_mac,
)
from scripts.verify_gateway_logs import role_session

# An entry of the register outlives the recovery points of the backup plan and the
# point-in-time recovery window of the vault taken before the erasure, with a day for TTL to run
# late.
REGISTER_SECONDS = (RETENTION_DAYS + 1) * DAY


class Register(Protocol):
    def record(self, index: str, now: int) -> None: ...

    def indexes(self) -> list[str]: ...


class DynamoRegister:
    def __init__(self, resource: Any, table_name: str) -> None:
        self.table = resource.Table(table_name)

    def record(self, index: str, now: int) -> None:
        self.table.put_item(
            Item={"index": index, "erasedAt": now, EXPIRES_AT: now + REGISTER_SECONDS}
        )

    def indexes(self) -> list[str]:
        found: list[str] = []
        request: dict[str, Any] = {"ProjectionExpression": "#i", "ExpressionAttributeNames": {
            "#i": "index"}, "ConsistentRead": True}  # fmt: skip
        while True:
            page = self.table.scan(**request)
            found += [str(item["index"]) for item in page.get("Items", [])]
            if "LastEvaluatedKey" not in page:
                return found
            request["ExclusiveStartKey"] = page["LastEvaluatedKey"]


def erase_recorded(register: Register, store: Store, index: str, now: int) -> int | None:
    """Records the index key, then deletes its entries (erase_index). Recorded first: a run
    that stops after the record leaves a key that make erase-replay deletes harmlessly, while
    a delete without a record would return with the next restore."""
    register.record(index, now)
    return erase_index(store, index, now)


def erase_spellings(
    register: Register, store: Store, mac: Mac, ids: Identifiers, kind: str, value: str, now: int
) -> int | None:
    """erase_recorded for the value as entered and for each identifier of the kind that the
    free-text search finds in it, under the spelling that search stores: the digits of an
    identifier written in groups (piitoken/identifiers.py). None when no spelling had entries,
    else the tokens still restorable."""
    found = [m.value for m in ids.find(value) if m.kind == kind]
    indexes = dict.fromkeys(index_of(mac, kind, v) for v in (value, *found))
    counts = [erase_recorded(register, store, index, now) for index in indexes]
    erased = [n for n in counts if n is not None]
    return sum(erased) if erased else None


def replay(register: Register, store: Store, now: int) -> tuple[int, int, list[str]]:
    """Deletes again the entries of every recorded index key: the keys in the register, the
    keys whose entries existed and were deleted, and the keys whose entries changed during
    every attempt (ErasureInterrupted), which are left for another run."""
    indexes = register.indexes()
    deleted, interrupted = 0, []
    for index in indexes:
        try:
            if erase_index(store, index, now) is not None:
                deleted += 1
        except ErasureInterrupted:
            interrupted.append(index)
    return len(indexes), deleted, interrupted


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


def main(argv: list[str] | None = None) -> int:
    (command,) = argv or sys.argv[1:] or ["erase"]
    if command not in ("erase", "replay"):
        raise SystemExit(f"unknown command {command}; nothing done")
    env = validate_env(os.environ["ENV"])
    session = boto3.Session()
    account = session.client("sts").get_caller_identity()["Account"]
    if account != os.environ["ACCOUNT"]:
        raise SystemExit(f"profile is not in ACCOUNT of [env.{env}] (local.toml); nothing done")
    n = Names(env, account, session.region_name, "")
    if command == "replay":
        return run_replay(session, account, env, n)
    ids = Identifiers.load()
    kind = checked_kind(os.environ.get("KIND", ""), ids.kinds())
    key_arn = hmac_key_arn(session.client("cloudformation"), n)
    eraser = role_session(session, account, env, "eraser", "make-erase")
    value = read_value(sys.stdin, sys.stdin.isatty())
    try:
        restorable = erase_spellings(
            DynamoRegister(eraser.resource("dynamodb"), n.resource("erasures")),
            DynamoStore(eraser.resource("dynamodb"), n.resource("vault")),
            kms_mac(eraser.client("kms"), key_arn),
            ids,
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


def run_replay(session: Any, account: str, env: str, n: Names) -> int:
    eraser = role_session(session, account, env, "eraser", "make-erase-replay")
    recorded, deleted, interrupted = replay(
        DynamoRegister(eraser.resource("dynamodb"), n.resource("erasures")),
        DynamoStore(eraser.resource("dynamodb"), n.resource("vault")),
        int(time.time()),
    )
    print(f"make erase-replay: {recorded} recorded erasures, entries found and deleted for "
          f"{deleted}")  # fmt: skip
    if interrupted:
        raise SystemExit(
            f"make erase-replay: the entries of {len(interrupted)} recorded erasures changed "
            "during every attempt; not deleted, run the command again"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
