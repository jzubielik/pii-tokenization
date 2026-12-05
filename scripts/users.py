"""The environment's two users, run by make users: adjuster in the group REQUIRED_GROUP (the
Cedar policy lets it call the tools) and intern outside it. Each gets a random permanent
password, printed once and stored nowhere. No forced change at first login and no e-mail
(MessageAction SUPPRESS): an interim setup. A user that exists already gets
a new password.
"""

from __future__ import annotations

import os
import secrets
import string
import sys

import boto3

from infra.config import REQUIRED_GROUP
from infra.naming import validate_env

USERS = {"adjuster": REQUIRED_GROUP, "intern": None}
# Cognito's default policy: 8+ characters with upper, lower, digit and symbol.
CLASSES = (string.ascii_uppercase, string.ascii_lowercase, string.digits, "!#%+-.=?@^_")
LENGTH = 24


def password() -> str:
    chars = [secrets.choice(c) for c in CLASSES]
    alphabet = "".join(CLASSES)
    chars += [secrets.choice(alphabet) for _ in range(LENGTH - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def ensure_user(cognito, pool: str, name: str, group: str | None) -> tuple[str, str]:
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


def main() -> int:
    env = validate_env(os.environ["ENV"])
    session = boto3.Session()
    if session.client("sts").get_caller_identity()["Account"] != os.environ["ACCOUNT"]:
        raise SystemExit(f"profile is not in ACCOUNT_{env}; nothing done")
    stack = f"PiiToken-{env}-Users"
    outputs = session.client("cloudformation").describe_stacks(StackName=stack)["Stacks"][0][
        "Outputs"
    ]
    pool = next(o["OutputValue"] for o in outputs if o["OutputKey"] == "UserPoolId")
    cognito = session.client("cognito-idp")
    print(f"users: pool of {stack}; passwords are shown once and stored nowhere")
    for name, group in USERS.items():
        state, secret = ensure_user(cognito, pool, name, group)
        print(f"  {name:<9} {state:<15} group={group or '-':<10} password: {secret}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
