"""The Authorization header of a caller in the given groups, for events built without the
gateways (make flow, the smoke test of the interceptor functions, tests). The token is not signed:
the gateways' authorizers, which check signatures, are not on these paths. Both functions refuse
a caller outside the group, the restorer also a caller without a subject; their log records name
the subject."""

import base64
import json
from typing import Any

# A subject in the form a Cognito user pool assigns, for a caller that no user pool issued.
SUBJECT = "00000000-0000-4000-8000-000000000000"


def bearer(groups: list[str], sub: Any = None) -> str:
    def part(document: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(document).encode()).rstrip(b"=").decode()

    claims: dict[str, Any] = {"cognito:groups": groups}
    if sub is not None:
        claims["sub"] = sub
    return f"Bearer {part({'alg': 'none'})}.{part(claims)}.unsigned"


def headers(groups: list[str], sub: Any = None) -> dict[str, str]:
    return {"Authorization": bearer(groups, sub)}
