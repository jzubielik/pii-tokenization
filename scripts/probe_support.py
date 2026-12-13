"""What the probes (make probe-*) share.

A probe measures how an AWS service behaves, on temporary resources it creates and deletes; the
record is evidence for a design decision and is kept in the repository, in
docs/evidence/<probe>.json. A verify-* target checks a property of the deployed environment
instead and fails when the property does not hold.

The temporary resources are named pii-token-<env>-<component> with a component of
infra.naming.PROBE_COMPONENTS, roles under the project's role path: make verify-destroyed
reports one a probe failed to delete.
"""

from __future__ import annotations

import json
import os
import sys
import traceback
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Any

import boto3

from infra.naming import PREFIX, validate_env

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "docs" / "evidence"
ACCOUNT_MASK = "<account>"


def start() -> tuple[str, boto3.Session, str]:
    """The environment, a session and the account, after the check that the profile is in the
    environment's account."""
    env = validate_env(os.environ["ENV"])
    session = boto3.Session()
    account = session.client("sts").get_caller_identity()["Account"]
    if account != os.environ["ACCOUNT"]:
        raise SystemExit(f"profile is not in the account of {env}; nothing done")
    return env, session, account


def probe_session(session: boto3.Session, account: str, env: str, name: str) -> boto3.Session:
    """A session of the role pii-token-<env>-probe, the role of the measurements on the
    deployed environment."""
    role = f"arn:aws:iam::{account}:role/{PREFIX}/{PREFIX}-{env}-probe"
    creds = session.client("sts").assume_role(RoleArn=role, RoleSessionName=name)
    c = creds["Credentials"]
    return boto3.Session(
        aws_access_key_id=c["AccessKeyId"],
        aws_secret_access_key=c["SecretAccessKey"],
        aws_session_token=c["SessionToken"],
        region_name=session.region_name,
    )


class Cleanup:
    """Deletes what a probe created, in the reverse order of creation, also when a step failed.
    Every deletion is tried; one that fails is printed and does not stop the others. When the
    probe itself succeeded, a failed deletion fails it."""

    def __init__(self) -> None:
        self._steps: list[tuple[str, Callable[[], object]]] = []
        self.failed: list[str] = []

    def add(self, what: str, delete: Callable[[], object]) -> None:
        self._steps.append((what, delete))

    def __enter__(self) -> Cleanup:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        for what, delete in reversed(self._steps):
            try:
                delete()
            except Exception as error:  # noqa: BLE001 - every deletion is tried
                self.failed.append(f"{what}: {type(error).__name__}: {error}")
                print(f"not deleted: {what}: {error}", file=sys.stderr)
                traceback.print_exc(file=sys.stderr)
            else:
                print(f"deleted: {what}")
        self._steps.clear()
        if self.failed:
            print(
                "left in the account: " + "; ".join(self.failed)
                + " (make verify-destroyed lists them)",
                file=sys.stderr,
            )  # fmt: skip
            if exc_type is None:
                raise SystemExit(1)


def write_evidence(probe: str, record: dict[str, Any], account: str, region: str) -> Path:
    """docs/evidence/<probe>.json: when and where the probe ran, and its record. The account ID
    is replaced by <account> wherever it appears."""
    document = {
        "probe": probe,
        "time": datetime.now(UTC).isoformat(timespec="seconds"),
        "region": region,
        **record,
    }
    text = json.dumps(document, indent=2, ensure_ascii=False) + "\n"
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    path = EVIDENCE / f"{probe}.json"
    path.write_text(text.replace(account, ACCOUNT_MASK))
    return path
