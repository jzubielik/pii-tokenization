"""Tools behind the gateway's two Lambda targets. They see and return plain values only;
tokens never reach them because the request interceptor restores values first."""

from typing import Any

CLAIMS = {
    "CLM-1001": {
        "claimId": "CLM-1001",
        "policyId": "POL-77",
        "claimantName": "Jane Doe",
        "claimantAddress": "12 Example Street, Springfield",
        "description": "Warehouse flooding. Claimant gave ID 12345678903 and phone 12025550143.",
        "deductible": 500,
    }
}
POLICIES = [{"policyId": "POL-77", "holderName": "Jane Doe", "nationalId": "12345678903"}]

# Tool definitions for the gateway targets (inputSchema per the Lambda target tool schema).
TOOL_SCHEMAS = {
    "Claims": [
        {
            "name": "get_claim",
            "description": "Get an insurance claim file by its identifier.",
            "inputSchema": {
                "type": "object",
                "properties": {"claimId": {"type": "string", "description": "e.g. CLM-1001"}},
                "required": ["claimId"],
            },
        }
    ],
    "Policies": [
        {
            "name": "find_by_national_id",
            "description": "Find the policies held by the person with this national ID.",
            "inputSchema": {
                "type": "object",
                "properties": {"nationalId": {"type": "string", "description": "National ID"}},
                "required": ["nationalId"],
            },
        }
    ],
}

DELIMITER = "___"


def get_claim(args: dict) -> dict:
    # A missing claim is an answer the model can act on, so it is a result, not a failure. The
    # argument is not returned: the interceptor restored the tokens in it, and the result's
    # fields are tokenized by name, so an echo would hand a value back in plain form.
    return CLAIMS.get(args["claimId"]) or {"error": "claim not found"}


def find_by_national_id(args: dict) -> dict:
    return {
        "policies": [
            {"policyId": p["policyId"], "holderName": p["holderName"]}
            for p in POLICIES
            if p["nationalId"] == args["nationalId"]
        ]
    }


TOOLS = {"get_claim": get_claim, "find_by_national_id": find_by_national_id}


def lambda_handler(event: dict, context: Any) -> dict:
    full_name = context.client_context.custom["bedrockAgentCoreToolName"]
    _, _, name = full_name.partition(DELIMITER)
    tool = TOOLS.get(name)
    if tool is None:
        # Schema and code out of step: a deployment fault, not something the model can fix.
        raise ValueError("unknown tool")
    return tool(event)
