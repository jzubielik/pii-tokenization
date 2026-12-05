import json

from piitoken.identifiers import DEFAULT_CONFIG

PROJECT = "pii-tokenization"
REGION = "us-east-1"

KEY_PARAMETER = "/pii-token/hmac-key"
PROBE_GROUP = "/pii-token/regex-probe"
PROBE_STREAM = "probe"


def identifier_patterns() -> list[dict]:
    """The pattern entries from identifiers.json; Guardrails and CloudWatch Logs get these."""
    return json.loads(DEFAULT_CONFIG.read_text())["patterns"]
