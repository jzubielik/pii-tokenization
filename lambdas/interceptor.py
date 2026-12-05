"""Gateway REQUEST and RESPONSE interceptor for MCP targets.

Response: tool results get tokens in place of sensitive values; free-text fields are also
masked by ApplyGuardrail. Request: tokens in tool arguments are replaced by their values.
Only tools/call is transformed. The event body is never logged.
"""

import json
import logging
import os
from collections.abc import Callable
from typing import Any

from piitoken.tokenizer import Tokenizer

logger = logging.getLogger()
logger.setLevel(logging.INFO)

OUTPUT_VERSION = "1.0"
WITHHELD = "Tool result withheld: free-text masking failed."
REJECTED = "Tool call rejected: arguments could not be restored."


def make_handler(tokenizer: Tokenizer) -> Callable[[dict, Any], dict]:
    def handler(event: dict, context: Any) -> dict:
        mcp = event["mcp"]
        body = mcp["gatewayRequest"]["body"]
        is_call = body.get("method") == "tools/call"
        request_id = getattr(context, "aws_request_id", None)

        if "gatewayResponse" in mcp:
            response = mcp["gatewayResponse"]
            new_body, count = response["body"], 0
            if is_call:
                try:
                    new_body, count = tokenizer.tokenize(response["body"])
                except Exception as exc:
                    new_body = _tool_error(body.get("id"), WITHHELD)
                    _log(request_id, "response", 0, error=type(exc).__name__)
                else:
                    _log(request_id, "response", count)
            return _output(
                "transformedGatewayResponse",
                {"statusCode": response.get("statusCode", 200), "body": new_body},
            )

        if not is_call:
            return _output("transformedGatewayRequest", {"body": body})
        try:
            new_body, count = tokenizer.detokenize(body)
        except Exception as exc:
            # A transformedGatewayResponse from the request interceptor answers the call
            # at once; the tool is not invoked with tokens in place of values.
            _log(request_id, "request", 0, error=type(exc).__name__)
            return _output(
                "transformedGatewayResponse",
                {"statusCode": 200, "body": _tool_error(body.get("id"), REJECTED)},
            )
        _log(request_id, "request", count)
        return _output("transformedGatewayRequest", {"body": new_body})

    return handler


def _output(key: str, value: dict) -> dict:
    return {"interceptorOutputVersion": OUTPUT_VERSION, "mcp": {key: value}}


def _tool_error(rpc_id: Any, message: str) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": rpc_id,
        "result": {"content": [{"type": "text", "text": message}], "isError": True},
    }


def _log(request_id: str | None, direction: str, count: int, error: str | None = None) -> None:
    record = {"requestId": request_id, "direction": direction, "replacements": count}
    if error:
        record["error"] = error
    logger.info(json.dumps(record))


def guardrail_masker(client, guardrail_id: str, version: str) -> Callable[[str], str]:
    def mask(text: str) -> str:
        result = client.apply_guardrail(
            guardrailIdentifier=guardrail_id,
            guardrailVersion=version,
            source="INPUT",
            content=[{"text": {"text": text}}],
        )
        if result["action"] == "NONE":
            return text
        return result["outputs"][0]["text"]

    return mask


_handler: Callable[[dict, Any], dict] | None = None


def _build() -> Callable[[dict, Any], dict]:
    import boto3

    from piitoken.identifiers import Identifiers
    from piitoken.vault import DynamoStore, Vault

    key = boto3.client("ssm").get_parameter(Name=os.environ["KEY_PARAMETER"], WithDecryption=True)
    vault = Vault(
        bytes.fromhex(key["Parameter"]["Value"]),
        DynamoStore(boto3.resource("dynamodb"), os.environ["VAULT_TABLE"]),
    )
    mask = guardrail_masker(
        boto3.client("bedrock-runtime"),
        os.environ["GUARDRAIL_ID"],
        os.environ["GUARDRAIL_VERSION"],
    )
    return make_handler(Tokenizer(Identifiers.load(), vault, mask))


def lambda_handler(event: dict, context: Any) -> dict:
    global _handler
    if _handler is None:
        _handler = _build()
    return _handler(event, context)
