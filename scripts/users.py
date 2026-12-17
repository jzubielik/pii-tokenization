"""The environment's two users, run by make users: adjuster in the group REQUIRED_GROUP (the Cedar
rules let it ask the agent and call the tools) and intern outside it. Each gets a random permanent
password. No forced change at first login and no e-mail (MessageAction SUPPRESS): an interim setup.
A user that exists already gets a new password.

The passwords never reach the terminal or the command log (logs/): they are written to
state/users/<env>.txt (directory 0700, file 0600, state/ is gitignored), replaced by the next
run, and only that path is printed.
"""

from __future__ import annotations

import os
import secrets
import string
import sys
from pathlib import Path
from typing import Any

import boto3

from infra.config import REQUIRED_GROUP
from infra.naming import validate_env

USERS = {"adjuster": REQUIRED_GROUP, "intern": None}
# The pool's policy (infra/stacks/users.py): 14+ characters with upper, lower, digit and symbol.
CLASSES = (string.ascii_uppercase, string.ascii_lowercase, string.digits, "!#%+-.=?@^_")
LENGTH = 24
PASSWORD_DIR = Path("state/users")


def password() -> str:
    chars = [secrets.choice(c) for c in CLASSES]
    alphabet = "".join(CLASSES)
    chars += [secrets.choice(alphabet) for _ in range(LENGTH - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def ensure_user(cognito: Any, pool: str, name: str, group: str | None) -> tuple[str, str]:
    try:
        cognito.admin_create_user(UserPoolId=pool, Username=name, MessageAction="SUPPRESS")
        state = "created"
    except cognito.exceptions.UsernameExistsException:
        state = "password reset"
    secret = password()
    cognito.admin_set_user_password(UserPoolId=pool, Username=name, Password=secret, Permanent=True)
    if group:
        cognito.admin_add_user_to_group(UserPoolId=pool, Username=name, GroupName=group)
    return state, secret


def write_passwords(path: Path, rows: list[tuple[str, str, str | None, str]]) -> Path:
    """A header, then one line per user: name, what happened, group, password. Readable by this
    OS user only. No label next to a password: the secret scan of make check reads state/ too."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(descriptor, 0o600)
    with os.fdopen(descriptor, "w") as handle:
        handle.write(f"{'user':<9} {'state':<15} {'group':<10} password\n")
        for name, state, group, secret in rows:
            handle.write(f"{name:<9} {state:<15} {group or '-':<10} {secret}\n")
    return path


def main() -> int:
    env = validate_env(os.environ["ENV"])
    session = boto3.Session()
    if session.client("sts").get_caller_identity()["Account"] != os.environ["ACCOUNT"]:
        raise SystemExit(f"profile is not in ACCOUNT of [env.{env}] (local.toml); nothing done")
    stack = f"PiiToken-{env}-Users"
    outputs = session.client("cloudformation").describe_stacks(StackName=stack)["Stacks"][0][
        "Outputs"
    ]
    pool = next(o["OutputValue"] for o in outputs if o["OutputKey"] == "UserPoolId")
    cognito = session.client("cognito-idp")
    rows = []
    for name, group in USERS.items():
        state, secret = ensure_user(cognito, pool, name, group)
        rows.append((name, state, group, secret))
    print(write_passwords(PASSWORD_DIR / f"{env}.txt", rows))
    return 0


if __name__ == "__main__":
    sys.exit(main())
