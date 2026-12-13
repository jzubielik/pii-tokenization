"""Does each account role let in exactly the identities its list names? What
acceptance/test_account_roles.py measures after make bootstrap.

The account roles (pii-token-key-admin, pii-token-pipeline-sso, and in the prod release stage
pii-token-backup-admin and pii-token-restore) each trust the principals of their own setting in
the account's table of local.toml (<ROLE>_PRINCIPALS). That separates the duties only where the
settings name different identities and where each identity may assume nothing but its own role.

SEPARATION_PROFILES lists the AWS CLI profiles of the identities to try: the people who hold
the roles, and the account administrator. Each of them calls sts:AssumeRole on every role; the
session it gets is not used. For each pair the outcome must be what the settings say: allowed
when the identity matches a pattern of the role's setting, denied otherwise. It is also a
problem when one identity is let into more than one role (no separation), and when a role lets
in none of the identities tried (nothing shows that the role can be assumed at all).

An identity on a role's list also needs sts:AssumeRole on that role in its own permissions:
the trust policy names the account and narrows it by aws:PrincipalArn.
"""

from __future__ import annotations

from collections.abc import Callable
from fnmatch import fnmatchcase
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from infra.naming import ROLE_PATH
from scripts.bootstrap import account_role_principals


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


def attempts(
    identities: dict[str, str],
    trusted: dict[str, list[str]],
    attempt: Callable[[str, str], str],
) -> list[dict[str, Any]]:
    """One row per (profile, role) with the expected and the actual outcome. identities:
    profile -> identity ARN; trusted: role -> patterns; attempt(profile, role) is "allowed",
    "denied" or what went wrong."""
    return [
        {
            "profile": profile,
            "identity": arn,
            "role": role,
            "expected": "allowed" if trusted_by(arn, patterns) else "denied",
            "actual": attempt(profile, role),
        }
        for profile, arn in identities.items()
        for role, patterns in trusted.items()
    ]


def unexpected(rows: list[dict[str, Any]]) -> list[str]:
    return [
        f"{r['profile']} on {r['role']}: {r['actual']}, expected {r['expected']}"
        for r in rows
        if r["actual"] != r["expected"]
    ]


def unseparated(rows: list[dict[str, Any]]) -> list[str]:
    """The identities let into more than one role."""
    problems = []
    for profile in dict.fromkeys(r["profile"] for r in rows):
        held = [r["role"] for r in rows if r["profile"] == profile and r["actual"] == "allowed"]
        if len(held) > 1:
            roles = ", ".join(held)
            problems.append(f"{profile} is let into {roles}: the duties are not separated")
    return problems


def unentered(rows: list[dict[str, Any]]) -> list[str]:
    """The roles that let in none of the identities tried."""
    return [
        f"{role} lets in none of the identities tried"
        for role in dict.fromkeys(r["role"] for r in rows)
        if not [r for r in rows if r["role"] == role and r["actual"] == "allowed"]
    ]


def evaluate(
    identities: dict[str, str],
    trusted: dict[str, list[str]],
    attempt: Callable[[str, str], str],
) -> tuple[list[dict[str, Any]], list[str]]:
    rows = attempts(identities, trusted, attempt)
    return rows, unexpected(rows) + unseparated(rows) + unentered(rows)


def assume(session: Any, role_arn: str) -> str:
    try:
        session.client("sts").assume_role(RoleArn=role_arn, RoleSessionName="verify-separation")
    except ClientError as e:
        code = e.response["Error"]["Code"]
        return "denied" if code == "AccessDenied" else code
    return "allowed"


def measure(account: str, name: str, stage: str, profiles: list[str]) -> list[dict[str, Any]]:
    """The rows of every profile on every account role, with real sts:AssumeRole calls. A
    precondition that does not hold (no profiles, a profile without a session or of another
    account) is a SystemExit with what to do."""
    if not profiles:
        raise SystemExit(
            f"SEPARATION_PROFILES is missing in [account.{name}] of local.toml: the AWS CLI "
            "profiles of the identities to try (local.toml.example)"
        )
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
            raise SystemExit(
                f"profile {profile}: no usable session ({type(e).__name__}); "
                f"aws sso login --profile {profile}"
            ) from None
        if caller["Account"] != account:
            raise SystemExit(f"profile {profile} is not in account {name}; nothing done")
        identities[profile] = identity_arn(
            caller["Arn"], lambda role: iam.get_role(RoleName=role)["Role"]["Arn"]
        )

    def attempt(profile: str, role: str) -> str:
        return assume(sessions[profile], f"arn:{partition}:iam::{account}:role/{path}/{role}")

    return attempts(identities, trusted, attempt)
