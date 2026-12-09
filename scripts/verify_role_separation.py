"""Does each account role let in exactly the identities its list names? Run by
make verify-role-separation ACCOUNT=<name>, after make bootstrap.

The account roles (pii-token-key-admin, pii-token-pipeline-sso, and in the prod release stage
pii-token-backup-admin and pii-token-restore) each trust the principals of their own setting in
local.mk (<ROLE>_PRINCIPALS_<account>). That separates the duties only where the settings name
different identities and where each identity may assume nothing but its own role.

SEPARATION_PROFILES_<account> lists the AWS CLI profiles of the identities to try: the people
who hold the roles, and the account administrator. Each of them calls sts:AssumeRole on every
role; the session it gets is not used. For each pair the outcome must be what the settings
say: allowed when the identity matches a pattern of the role's setting, denied otherwise. The
check also fails when one identity is let into more than one role (no separation), and when a
role lets in none of the identities tried (nothing shows that the role can be assumed at all).

An identity on a role's list also needs sts:AssumeRole on that role in its own permissions:
the trust policy names the account and narrows it by aws:PrincipalArn.

Results: results/role-separation.json. Exit code 0 only when every pair is as expected and
the duties are separated.
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from fnmatch import fnmatchcase
from pathlib import Path

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from infra.naming import ROLE_PATH
from scripts.bootstrap import account_role_principals

ROOT = Path(__file__).resolve().parents[1]


def trusted_by(identity: str, patterns: list[str]) -> bool:
    """Whether a role whose trust policy has these ArnLike patterns lets the identity in. The
    patterns are full ARNs with * and ?, which here match as in a file name pattern."""
    return any(fnmatchcase(identity, pattern) for pattern in patterns)


def identity_arn(caller_arn: str, role_arn_of: Callable[[str], str]) -> str:
    """The identity as aws:PrincipalArn sees it: for an assumed role the IAM role with its
    path, which the caller's own ARN leaves out (role_arn_of looks it up by name)."""
    if ":assumed-role/" in caller_arn:
        return role_arn_of(caller_arn.split(":assumed-role/", 1)[1].split("/", 1)[0])
    return caller_arn


def evaluate(
    identities: dict[str, str],
    trusted: dict[str, list[str]],
    attempt: Callable[[str, str], str],
) -> tuple[list[dict], list[str]]:
    """One row per (profile, role) with the expected and the actual outcome, and the problems.
    identities: profile -> identity ARN; trusted: role -> patterns; attempt(profile, role) is
    "allowed", "denied" or what went wrong."""
    rows, problems = [], []
    for profile, arn in identities.items():
        for role, patterns in trusted.items():
            expected = "allowed" if trusted_by(arn, patterns) else "denied"
            actual = attempt(profile, role)
            rows.append({"profile": profile, "identity": arn, "role": role,
                         "expected": expected, "actual": actual})  # fmt: skip
            if actual != expected:
                problems.append(f"{profile} on {role}: {actual}, expected {expected}")
    for profile in identities:
        held = [r["role"] for r in rows if r["profile"] == profile and r["actual"] == "allowed"]
        if len(held) > 1:
            roles = ", ".join(held)
            problems.append(f"{profile} is let into {roles}: the duties are not separated")
    for role in trusted:
        if not [r for r in rows if r["role"] == role and r["actual"] == "allowed"]:
            problems.append(f"{role} lets in none of the identities tried")
    return rows, problems


def assume(session, role_arn: str) -> str:
    try:
        session.client("sts").assume_role(RoleArn=role_arn, RoleSessionName="verify-separation")
    except ClientError as e:
        code = e.response["Error"]["Code"]
        return "denied" if code == "AccessDenied" else code
    return "allowed"


def main() -> int:
    account, name = os.environ["ACCOUNT"], os.environ["ACCOUNT_NAME"]
    stage = os.environ["BOOTSTRAP_RELEASE_STAGE"]
    profiles = os.environ.get("SEPARATION_PROFILES", "").replace(",", " ").split()
    if not profiles:
        raise SystemExit(f"SEPARATION_PROFILES_{name} is missing in local.mk: the AWS CLI "
                         "profiles of the identities to try (local.mk.example)")  # fmt: skip
    admin = boto3.Session()
    me = admin.client("sts").get_caller_identity()
    if me["Account"] != account:
        raise SystemExit(f"profile is not in account {name}; nothing done")
    partition = me["Arn"].split(":")[1]
    iam = admin.client("iam")
    trusted = {role: found for role, (_, found) in account_role_principals(account, stage).items()}
    path = ROLE_PATH.strip("/")

    sessions, identities = {}, {}
    for profile in profiles:
        try:
            sessions[profile] = boto3.Session(profile_name=profile)
            caller = sessions[profile].client("sts").get_caller_identity()
        except (BotoCoreError, ClientError) as e:
            raise SystemExit(f"profile {profile}: no usable session ({type(e).__name__}); "
                             f"aws sso login --profile {profile}") from None  # fmt: skip
        if caller["Account"] != account:
            raise SystemExit(f"profile {profile} is not in account {name}; nothing done")
        identities[profile] = identity_arn(
            caller["Arn"], lambda role: iam.get_role(RoleName=role)["Role"]["Arn"]
        )

    def attempt(profile: str, role: str) -> str:
        return assume(sessions[profile], f"arn:{partition}:iam::{account}:role/{path}/{role}")

    rows, problems = evaluate(identities, trusted, attempt)
    print(f"{'profile':<28} {'role':<26} {'expected':<9} {'actual':<9} match")
    for r in rows:
        match = "yes" if r["actual"] == r["expected"] else "NO"
        print(f"{r['profile']:<28} {r['role']:<26} {r['expected']:<9} {r['actual']:<9} {match}")
    for problem in problems:
        print(f"  {problem}")
    out = ROOT / "results" / "role-separation.json"
    out.write_text(
        json.dumps(
            {
                "test": "verify-role-separation",
                "time": datetime.now(UTC).isoformat(timespec="seconds"),
                "releaseStage": stage,
                "rows": rows,
                "problems": problems,
            },
            indent=2,
        )
        + "\n"
    )
    print(f"verify-role-separation: {out.relative_to(ROOT)}; problems: {len(problems)}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
