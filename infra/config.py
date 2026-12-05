import json

from piitoken.identifiers import DEFAULT_CONFIG

PROJECT = "pii-tokenization"
REGION = "us-east-1"
BOOTSTRAP_QUALIFIER = "piitoken"

REQUIRED_GROUP = "adjusters"
KEY_PARAMETER = "/pii-token/hmac-key"
VAULT_TABLE = "pii-token-vault"
PROBE_GROUP = "/pii-token/regex-probe"
PROBE_STREAM = "probe"
INVOCATION_LOG_GROUP = "/pii-token/bedrock-invocations"

# Identity. The login domain is public: a random suffix keeps the account id out.
DOMAIN_PREFIX = "pii-token-ti62zu3l"
CALLBACK_URL = "http://localhost:8976/callback"
AUDIENCE_EXTERNAL = "https://pii-token.invalid/agent"
AUDIENCE_INTERNAL = "https://pii-token.invalid/internal"
EXCHANGE_SECRET = "pii-token/exchange-client"


def identifier_patterns() -> list[dict]:
    """The pattern entries from identifiers.json; Guardrails and CloudWatch Logs get these."""
    return json.loads(DEFAULT_CONFIG.read_text())["patterns"]
