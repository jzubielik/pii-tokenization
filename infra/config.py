"""Settings that do not depend on the environment; names are in infra/naming.py."""

import json

from piitoken.identifiers import DEFAULT_CONFIG

REQUIRED_GROUP = "adjusters"
PROBE_STREAM = "probe"
CALLBACK_URL = "http://localhost:8976/callback"


def identifier_patterns() -> list[dict]:
    """The pattern entries from identifiers.json; Guardrails and CloudWatch Logs get these."""
    return json.loads(DEFAULT_CONFIG.read_text())["patterns"]
