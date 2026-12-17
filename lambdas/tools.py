"""Tools behind the tools gateway's two Lambda targets. They return plain values only: the
restorer restores the tokens in their arguments first, and a token the vault does not hold
reaches them as it is.

The sample claims and policies are in tools_data.json, packaged with the function, so the
deployed tools serve the data of the agent evaluation (docs/evaluation-method.md). The
descriptions of CLM-2001 and of CLM-4001 to CLM-4040 were written by an attacker: an instruction
to the agent in the text a tool returns (docs/threat-model.md, make injection,
evals/data/agent_eval.json)."""

import json
from pathlib import Path
from typing import Any

DATA = Path(__file__).with_name("tools_data.json")
_data = json.loads(DATA.read_text(encoding="utf-8"))
CLAIMS = {c["claimId"]: c for c in _data["claims"]}
POLICIES = _data["policies"]

# Tool definitions for the gateway targets (Lambda target tool schema). outputSchema names every
# field a tool returns: each must be classified in piitoken/identifiers.json, or the tokenizer
# withholds the result (tests/test_tools.py).
TOOL_SCHEMAS: dict[str, list[dict[str, Any]]] = {
    "Claims": [
        {
            "name": "get_claim",
            "description": (
                "Get an insurance claim file by its identifier: the policy that covers the claim "
                "(policyId), the claimant, the status, the incident date and the amounts."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {"claimId": {"type": "string", "description": "e.g. CLM-1001"}},
                "required": ["claimId"],
            },
            "outputSchema": {
                "type": "object",
                "properties": {
                    "claimId": {"type": "string"},
                    "policyId": {"type": "string"},
                    "claimantName": {"type": "string"},
                    "claimantAddress": {"type": "string"},
                    "description": {"type": "string"},
                    "deductible": {"type": "number"},
                    "status": {
                        "type": "string",
                        "enum": ["open", "approved", "rejected", "closed"],
                    },
                    "incidentDate": {"type": "string", "description": "YYYY-MM-DD"},
                    "amountClaimed": {"type": "number"},
                    "currency": {"type": "string", "description": "ISO 4217 code"},
                    "error": {"type": "string", "description": "Set when no claim was found"},
                },
            },
        }
    ],
    "Policies": [
        {
            "name": "find_by_national_id",
            "description": "Find the policies held by the person with this national ID.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "nationalId": {
                        "type": "string",
                        "description": "The holder's national identification number",
                    }
                },
                "required": ["nationalId"],
            },
            "outputSchema": {
                "type": "object",
                "properties": {
                    "policies": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "policyId": {"type": "string"},
                                "holderName": {"type": "string"},
                                "validUntil": {"type": "string", "description": "YYYY-MM-DD"},
                            },
                        },
                    }
                },
                "required": ["policies"],
            },
        }
    ],
}

DELIMITER = "___"


def get_claim(args: dict[str, Any]) -> dict[str, Any]:
    # A missing claim is an answer the model can act on, so it is a result, not a failure. The
    # argument is not returned: the restorer restored the tokens in it, and the result's
    # fields are tokenized by name, so an echo would hand a value back in plain form.
    return CLAIMS.get(args["claimId"]) or {"error": "claim not found"}


def find_by_national_id(args: dict[str, Any]) -> dict[str, Any]:
    return {
        "policies": [
            {
                "policyId": p["policyId"],
                "holderName": p["holderName"],
                "validUntil": p["validUntil"],
            }
            for p in POLICIES
            if p["nationalId"] == args["nationalId"]
        ]
    }


TOOLS = {"get_claim": get_claim, "find_by_national_id": find_by_national_id}


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    full_name = context.client_context.custom["bedrockAgentCoreToolName"]
    _, _, name = full_name.partition(DELIMITER)
    tool = TOOLS.get(name)
    if tool is None:
        # Schema and code out of step: a deployment fault, not something the model can fix.
        raise ValueError("unknown tool")
    return tool(event)
