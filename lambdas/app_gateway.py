"""HTTP API integration: the only place where tokens are turned back into plain values.

The JWT authorizer has already verified the token's signature, issuer, client and expiry,
so the claims are read from the token payload without verifying it again. The payload is
used instead of requestContext.authorizer.jwt.claims because the documented claims format
covers only string values, and cognito:groups is a list.
"""

import base64
import json
import logging
from collections.abc import Callable
from typing import Any

from piitoken.identifiers import Identifiers
from piitoken.vault import Vault

logger = logging.getLogger()
logger.setLevel(logging.INFO)

REQUIRED_GROUP = "adjusters"
MODES = {"model", "scripted"}

# (question with tokens, bearer token, mode) -> answer with tokens
InvokeAgent = Callable[[str, str, str], str]


def make_handler(
    identifiers: Identifiers, vault: Vault, invoke_agent: InvokeAgent
) -> Callable[[dict, Any], dict]:
    def handler(event: dict, context: Any) -> dict:
        request_id = getattr(context, "aws_request_id", None)
        token = _bearer(event.get("headers") or {})
        if token is None:
            return _reply(request_id, 401, {"error": "missing bearer token"})
        if REQUIRED_GROUP not in _claims(token).get("cognito:groups", []):
            return _reply(request_id, 403, {"error": f"group {REQUIRED_GROUP} required"})

        request = json.loads(_body(event))
        mode = request.get("mode", "scripted")
        if mode not in MODES:
            return _reply(request_id, 400, {"error": f"mode must be one of {sorted(MODES)}"})

        question = identifiers.replace(request["question"], vault.tokenize)
        answer = invoke_agent(question, token, mode)
        return _reply(request_id, 200, {"answer": vault.detokenize(answer)})

    return handler


def _bearer(headers: dict) -> str | None:
    value = headers.get("authorization", "")
    scheme, _, token = value.partition(" ")
    return token if scheme.lower() == "bearer" and token else None


def _claims(token: str) -> dict:
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def _body(event: dict) -> str:
    body = event.get("body") or "{}"
    return base64.b64decode(body).decode() if event.get("isBase64Encoded") else body


def _reply(request_id: str | None, status: int, body: dict) -> dict:
    logger.info(json.dumps({"requestId": request_id, "status": status}))
    return {
        "statusCode": status,
        "headers": {"content-type": "application/json"},
        "body": json.dumps(body, ensure_ascii=False),
    }
