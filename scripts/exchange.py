"""Exchange a user's login token the way the entry gateway does: with the
role pii-token-<env>-tester, read the exchange client's secret and call the Cognito token
endpoint (RFC 8693 token exchange) for the internal audience. Used by make verify-policy-order,
make verify-client-id, make run-direct, the access matrix of make test-env and make mcp, to call
a tool with the token the agent would hold.
"""

from __future__ import annotations

import base64
import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

import boto3

from infra.naming import PREFIX

GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
ACCESS_TOKEN = "urn:ietf:params:oauth:token-type:access_token"  # noqa: S105 - a token type


def https_only(url: str) -> str:
    """The URL of a request that carries a token or a secret; any other scheme is refused, so
    urlopen never reads a local file or sends the token in clear."""
    if not url.startswith("https://"):
        raise ValueError("only https URLs are requested")
    return url


def claims(token: str) -> dict[str, Any]:
    payload = token.split(".")[1]
    padded = payload + "=" * (-len(payload) % 4)
    decoded: dict[str, Any] = json.loads(base64.urlsafe_b64decode(padded))
    return decoded


def tester_session(session: Any, account: str, env: str) -> Any:
    role = f"arn:aws:iam::{account}:role/{PREFIX}/{PREFIX}-{env}-tester"
    c = session.client("sts").assume_role(RoleArn=role, RoleSessionName="exchange")["Credentials"]
    return boto3.Session(
        aws_access_key_id=c["AccessKeyId"],
        aws_secret_access_key=c["SecretAccessKey"],
        aws_session_token=c["SessionToken"],
        region_name=session.region_name,
    )


def exchange_form(subject_token: str, audience: str) -> dict[str, Any]:
    return {
        "grant_type": GRANT,
        "subject_token": subject_token,
        "subject_token_type": ACCESS_TOKEN,
        "audience": audience,
        "scope": "openid",
    }


def exchange(outputs: dict[str, Any], subject_token: str, audience: str, secret: str) -> str:
    """The exchanged access token; SystemExit with the OAuth error code, or the HTTP status, when
    the token endpoint refuses."""
    form = {**exchange_form(subject_token, audience),
            "client_id": outputs["ExchangeClientId"], "client_secret": secret}  # fmt: skip
    request = urllib.request.Request(  # noqa: S310 - https_only
        https_only(f"{outputs['LoginDomain']}/oauth2/token"),
        urllib.parse.urlencode(form).encode(),
        {"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310 - https_only
            return str(json.load(response)["access_token"])
    except urllib.error.HTTPError as error:
        with error:
            try:
                code = json.load(error).get("error", "")
            except ValueError:
                code = ""
        raise SystemExit(f"token exchange refused: {code or error.code}") from None


def exchanged_token(
    session: Any, account: str, env: str, outputs: dict[str, Any], subject_token: str
) -> str:
    tester = tester_session(session, account, env)
    secret_string = tester.client("secretsmanager").get_secret_value(
        SecretId=outputs["ExchangeSecretArn"]
    )["SecretString"]
    secret = json.loads(secret_string)["client_secret"]
    return exchange(outputs, subject_token, f"https://{PREFIX}-{env}.invalid/internal", secret)
