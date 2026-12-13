"""The Authorization header of a caller in the given groups, for events built without the
gateway (make flow, the smoke test of the interceptor, tests). The token is not signed: the
gateway's authorizer, which checks signatures, is not on these paths, and the interceptor
uses the groups only to refuse."""

import base64
import json
from typing import Any


def bearer(groups: list[str]) -> str:
    def part(document: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(document).encode()).rstrip(b"=").decode()

    return f"Bearer {part({'alg': 'none'})}.{part({'cognito:groups': groups})}.unsigned"


def headers(groups: list[str]) -> dict[str, str]:
    return {"Authorization": bearer(groups)}
