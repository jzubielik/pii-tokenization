"""Settings that do not depend on the environment; names are in infra/naming.py."""

import json

from piitoken.identifiers import DEFAULT_CONFIG

REQUIRED_GROUP = "adjusters"
# The only MCP version the tools gateway accepts (docs/adr/0009).
MCP_PROTOCOL_VERSION = "2026-07-28"
# The model the agent uses; how it is reached depends on the Region
# (scripts/model_route.py).
MODEL = "amazon.nova-micro-v1:0"
PROBE_STREAM = "probe"
CALLBACK_URL = "http://localhost:8976/callback"
# The roles a person assumes in an environment, and the setting of local.mk that names who may
# assume each (context readerPrincipals): three read its logs, the eraser deletes a person's
# entries from the vault (make erase).
READER_PRINCIPALS = {
    "developer": "DEVELOPER_PRINCIPALS",
    "gw-operator": "GW_OPERATOR_PRINCIPALS",
    "auditor": "AUDITOR_PRINCIPALS",
    "eraser": "ERASER_PRINCIPALS",
}


def guardrail_types() -> list[str]:
    """The personal data types of the guardrail, from identifiers.json: the interceptor checks
    each answer of the guardrail against the same list."""
    return json.loads(DEFAULT_CONFIG.read_text())["guardrailTypes"]


def identifier_patterns() -> list[dict]:
    """The pattern entries from identifiers.json."""
    return json.loads(DEFAULT_CONFIG.read_text())["patterns"]


def cloudwatch_identifiers() -> list[dict]:
    """CloudWatch Logs custom data identifiers: one per position of the number in the event.

    CloudWatch forbids parentheses, so a digit-run boundary is a [^0-9] that is part of the
    match, and the eleven digits are written out, each but the first after an optional
    separator (space, period, slash or hyphen): the mask covers a run of 11 digits in any of
    these spellings and one character on each side, and never a longer run such as a
    timestamp. It checks no check digit.
    """
    return [rule for p in identifier_patterns() for rule in p["cloudwatch"]]


def cloudwatch_managed_identifiers() -> list[str]:
    """CloudWatch Logs managed data identifiers, from identifiers.json: the mask for a name, an
    address, an e-mail address or a phone number that reached a log group in plain form."""
    return json.loads(DEFAULT_CONFIG.read_text())["cloudwatchManaged"]
