"""Settings that do not depend on the environment; names are in infra/naming.py."""

import json
from collections.abc import Mapping
from typing import Any

from piitoken.identifiers import DEFAULT_CONFIG

REQUIRED_GROUP = "adjusters"
# The only MCP version the tools gateway accepts (docs/adr/0009).
MCP_PROTOCOL_VERSION = "2026-07-28"
# The model the agent uses is a setting of the environment (MODEL in local.toml), with this
# default (docs/adr/0014); how it is reached depends on the Region (scripts/model_route.py).
DEFAULT_MODEL = "amazon.nova-micro-v1:0"
MODEL_SETTING = "MODEL"
PROBE_STREAM = "probe"
# The setting of an environment (SCRIPTED_MODEL in local.toml) and its context key: 1 deploys
# the scripted model, which answers the example question without a model call. Without it the
# tokenizer refuses a request for that mode and the agent does not build that model.
SCRIPTED_MODEL_SETTING, SCRIPTED_MODEL_CONTEXT = "SCRIPTED_MODEL", "scriptedModel"


def model(environ: Mapping[str, str]) -> str:
    """The environment's model: its setting, or the default."""
    return environ.get(MODEL_SETTING) or DEFAULT_MODEL


def scripted_model(value: object) -> bool:
    if value in (None, "", "0"):
        return False
    if value == "1":
        return True
    raise ValueError(f"{SCRIPTED_MODEL_CONTEXT}: 0 or 1")


def scripted_model_context(environ: Mapping[str, str]) -> list[str]:
    """The context argument for an environment deployed with the scripted model."""
    value = environ.get(SCRIPTED_MODEL_SETTING)
    try:
        return ["-c", f"{SCRIPTED_MODEL_CONTEXT}=1"] if scripted_model(value) else []
    except ValueError:
        raise ValueError(f"{SCRIPTED_MODEL_SETTING}: 0 or 1") from None


CALLBACK_URL = "http://localhost:8976/callback"
# The roles a person assumes in an environment, and the setting of local.toml that names who may
# assume each (context readerPrincipals): three read its logs, the eraser deletes a person's
# entries from the vault (make erase), and two serve the checks and the evaluations.
READER_PRINCIPALS = {
    "developer": "DEVELOPER_PRINCIPALS",
    "gw-operator": "GW_OPERATOR_PRINCIPALS",
    "auditor": "AUDITOR_PRINCIPALS",
    "eraser": "ERASER_PRINCIPALS",
    # The roles of the checks and the evaluations: one list, the people and the pipeline that
    # run them.
    "tester": "TESTER_PRINCIPALS",
    "probe": "TESTER_PRINCIPALS",
}
CHECK_ROLES = ("tester", "probe")


def reader_roles(checks: bool) -> dict[str, str]:
    """The reader roles of an environment and their settings: without the roles of the checks
    in the prod release stage (Names.checks)."""
    return {r: s for r, s in READER_PRINCIPALS.items() if checks or r not in CHECK_ROLES}


def guardrail_types() -> list[str]:
    """The personal data types the detector is asked for, from identifiers.json."""
    types: list[str] = json.loads(DEFAULT_CONFIG.read_text())["guardrailTypes"]
    return types


def identifier_patterns() -> list[dict[str, Any]]:
    """The pattern entries from identifiers.json."""
    patterns: list[dict[str, Any]] = json.loads(DEFAULT_CONFIG.read_text())["patterns"]
    return patterns


def cloudwatch_identifiers() -> list[dict[str, Any]]:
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
    managed: list[str] = json.loads(DEFAULT_CONFIG.read_text())["cloudwatchManaged"]
    return managed
