"""The two interceptor functions of the gateways, for the Agent target (http events, entry
gateway) and the tool targets (mcp events, tools gateway). The event body is never logged.

The tokenizer serves the entry gateway's REQUEST and the tools gateway's RESPONSE, the restorer
the other two points (served_by), so each function, and each role, has one direction: the
tokenizer computes MACs and writes to the vault, the restorer reads values from it.

Agent target: the question's identifiers become tokens before the agent sees it; tokens in
the answer become values again.

The gateway runs the request interceptor before Policy, so a caller outside the group that
may ask would have its question tokenized (guardrail, KMS, a write to the vault) and its tool
arguments restored before Cedar refuses it. The interceptor therefore reads the groups of the
caller's token and refuses such a call first. It does not check the token's signature: the
gateway's authorizer has done that, and the groups are used only to refuse, never to admit.
Cedar remains the decision to admit.

Tool targets: tool results get tokens in place of sensitive values and free-text fields are
masked by ApplyGuardrail; tokens in tool arguments are replaced by their values. Only
tools/call is transformed.
"""

import base64
import binascii
import json
import logging
import os
from collections.abc import Callable
from typing import Any

from piitoken.tokenizer import ArgumentsRefused, PromptAttack, Tokenizer
from piitoken.vault import TOKEN as _TOKEN

logger = logging.getLogger()
logger.setLevel(logging.INFO)

OUTPUT_VERSION = "1.0"
# What the agent gets when the interceptor itself cannot pass a call or a result on: a category
# as JSON, like every other error it sees.
RESULT_WITHHELD = "result_withheld"
WITHHELD = json.dumps({"error": RESULT_WITHHELD})
REJECTED = json.dumps({"error": "tool_failed"})
FORBIDDEN = json.dumps({"error": "forbidden"})
TOKENS_IN_LINKS = "tokens_in_links"
# The guardrail's content filter for instructions written into a text (infra/stacks/masking.py).
PROMPT_ATTACK = "PROMPT_ATTACK"
MODES = {"model", "scripted"}


TOKENIZE, RESTORE = "tokenize", "restore"


def served_by(event: dict) -> str:
    """The function a gateway calls with this event. The entry gateway calls the tokenizer with
    a question and the restorer with the answer; the tools gateway calls the restorer with a
    tool call and the tokenizer with its result. So the tokenizer never reads a value from the
    vault and the restorer never computes a MAC."""
    if "http" in event:
        return TOKENIZE if event["http"].get("gatewayResponse") is None else RESTORE
    # The request phase carries "gatewayResponse": null, not an absent key.
    return RESTORE if event["mcp"].get("gatewayResponse") is None else TOKENIZE


def without_mac(message: bytes) -> bytes:
    """The MAC of the restorer, whose role may not use the HMAC key."""
    raise RuntimeError("the restorer computes no MAC")


def make_handler(
    tokenizer: Tokenizer, required_group: str, serves: str
) -> Callable[[dict, Any], dict]:
    def handler(event: dict, context: Any) -> dict:
        request_id = getattr(context, "aws_request_id", None)
        if "mcp" in event and not _is_tool_call(event["mcp"]):
            # Not a tool call: passed unchanged, with no key, vault or guardrail, by either
            # function. The entry gateway sends these too: it lists the Agent target's tools
            # live through its interceptors when a Policy is created (measured).
            return _tool_event(tokenizer, event["mcp"], request_id, required_group)
        if served_by(event) != serves:
            # A gateway configured with the wrong function: fail, which the alarm reports.
            raise ValueError(f"an event for the {served_by(event)} function")
        if "http" in event:
            return _agent_event(tokenizer, event["http"], request_id, required_group)
        return _tool_event(tokenizer, event["mcp"], request_id, required_group)

    return handler


def caller_groups(request: dict) -> list[str]:
    """The cognito:groups claim of the bearer token in the request's headers; no groups for a
    request without a readable token."""
    found = request.get("headers")
    found = found if isinstance(found, dict) else {}
    value = next((v for k, v in found.items() if k.lower() == "authorization"), "")
    scheme, _, token = value.partition(" ") if isinstance(value, str) else ("", "", "")
    parts = token.split(".")
    if scheme.lower() != "bearer" or len(parts) != 3:
        return []
    try:
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except (binascii.Error, ValueError):
        return []
    groups = claims.get("cognito:groups") if isinstance(claims, dict) else None
    return [g for g in groups if isinstance(g, str)] if isinstance(groups, list) else []


def _agent_event(
    tokenizer: Tokenizer, http: dict, request_id: str | None, required_group: str
) -> dict:
    response = http.get("gatewayResponse")
    if response is None:
        if required_group not in caller_groups(http["gatewayRequest"]):
            return _agent_reply(request_id, 403, {"error": "forbidden"}, "CallerNotInGroup")
        return _agent_request(tokenizer, http["gatewayRequest"].get("body"), request_id)
    return _agent_response(tokenizer, response, request_id)


def _agent_request(tokenizer: Tokenizer, body: str | None, request_id: str | None) -> dict:
    try:
        request = json.loads(base64.b64decode(body or "", validate=True))
    except (binascii.Error, ValueError):
        return _agent_reply(request_id, 400, {"error": "body must be JSON"})
    if not isinstance(request, dict) or not isinstance(request.get("prompt"), str):
        return _agent_reply(request_id, 400, {"error": "field prompt (string) required"})
    if request.setdefault("mode", "scripted") not in MODES:
        return _agent_reply(request_id, 400, {"error": f"mode must be one of {sorted(MODES)}"})

    # Only the two fields the agent reads go on: any other would pass without tokenization.
    request = {"prompt": request["prompt"], "mode": request["mode"]}
    try:
        request["prompt"], count = tokenizer.tokenize_question(request["prompt"])
    except PromptAttack as exc:
        return _agent_reply(request_id, 400, {"error": "question refused"}, type(exc).__name__)
    except Exception as exc:
        # The question must not reach the agent with personal data left in it.
        return _agent_reply(
            request_id, 503, {"error": "tokenization unavailable"}, type(exc).__name__,
            reasons=getattr(exc, "reasons", None),
        )  # fmt: skip
    _log(request_id, "agent-request", count)
    return _output("http", "transformedGatewayRequest", {"body": _encode(request)})


def _agent_response(tokenizer: Tokenizer, response: dict, request_id: str | None) -> dict:
    unchanged = {"interceptorOutputVersion": OUTPUT_VERSION, "http": {}}
    if response.get("statusCode") != 200 or response.get("body") is None:
        return unchanged
    try:
        answer = json.loads(base64.b64decode(response["body"], validate=True))
    except (binascii.Error, ValueError):
        return unchanged
    if not isinstance(answer, dict) or not isinstance(answer.get("answer"), str):
        return unchanged
    try:
        count = len(_TOKEN.findall(answer["answer"]))
        answer["answer"], kept = tokenizer.vault.detokenize_answer(answer["answer"])
    except Exception as exc:
        return _agent_reply(request_id, 502, {"error": "answer unavailable"}, type(exc).__name__)
    # A token in a link is a model that followed an instruction: the outcome raises an alarm.
    _log(request_id, "agent-response", count - kept, outcome=TOKENS_IN_LINKS if kept else None)
    return _output(
        "http",
        "transformedGatewayResponse",
        {"statusCode": 200, "contentType": "application/json", "body": _encode(answer)},
    )


def _agent_reply(
    request_id: str | None, status: int, body: dict, error: str | None = None,
    reasons: list[str] | None = None,
) -> dict:  # fmt: skip
    """Answers the caller at once; from the request interceptor this skips Policy and the
    target."""
    _log(request_id, "agent-reply", 0, error=error, status=status, reasons=reasons)
    return _output(
        "http",
        "transformedGatewayResponse",
        {"statusCode": status, "contentType": "application/json", "body": _encode(body)},
    )


def _encode(document: dict) -> str:
    return base64.b64encode(json.dumps(document, ensure_ascii=False).encode()).decode()


def _is_tool_call(mcp: dict) -> bool:
    return mcp["gatewayRequest"]["body"].get("method") == "tools/call"


def _tool_event(
    tokenizer: Tokenizer, mcp: dict, request_id: str | None, required_group: str
) -> dict:
    body = mcp["gatewayRequest"]["body"]
    is_call = _is_tool_call(mcp)

    # The request phase carries "gatewayResponse": null, not an absent key.
    response = mcp.get("gatewayResponse")
    if response is not None:
        # A notification (no "id") gets no answer: the response has no body to transform.
        if "body" not in response:
            _log(
                request_id,
                "notification-response",
                0,
                status=response.get("statusCode"),
                keys=sorted(response),
            )
            # Only the documented output fields: the gateway answers 500 when the input fields
            # (httpMethod, path, isStreamingResponse) are echoed (measured).
            return _output(
                "mcp", "transformedGatewayResponse", {"statusCode": response.get("statusCode")}
            )
        new_body, count = response["body"], 0
        if is_call:
            try:
                new_body, count = tokenizer.tokenize_tool_result(
                    response["body"], argument_fields(body.get("params", {}).get("name"))
                )
            except Exception as exc:
                new_body = _tool_error(body.get("id"), WITHHELD)
                # The outcome is a fixed category: the metric filter of infra/stacks/alerts.py
                # counts it by equality.
                _log(request_id, "tool-response", 0, error=type(exc).__name__,
                     outcome=RESULT_WITHHELD, reasons=getattr(exc, "reasons", None))  # fmt: skip
            else:
                _log(request_id, "tool-response", count)
        return _output(
            "mcp",
            "transformedGatewayResponse",
            {"statusCode": response.get("statusCode", 200), "body": new_body},
        )

    if not is_call:
        return _output("mcp", "transformedGatewayRequest", {"body": body})
    if required_group not in caller_groups(mcp["gatewayRequest"]):
        _log(request_id, "tool-request", 0, error="CallerNotInGroup")
        return _output(
            "mcp",
            "transformedGatewayResponse",
            {"statusCode": 200, "body": _tool_error(body.get("id"), FORBIDDEN)},
        )
    params = body.get("params")
    params = params if isinstance(params, dict) else {}
    try:
        arguments, count = tokenizer.detokenize_arguments(
            params.get("arguments", {}), argument_fields(params.get("name"))
        )
    except ArgumentsRefused as refused:
        # The agent learns which fields the tool takes and where a token is not accepted,
        # and can correct the call; nothing was restored.
        _log(request_id, "tool-request", 0, error=type(refused).__name__)
        return _output(
            "mcp",
            "transformedGatewayResponse",
            {"statusCode": 200, "body": _tool_error(body.get("id"), json.dumps(refused.reason))},
        )
    except Exception as exc:
        # A transformedGatewayResponse from the request interceptor answers the call
        # at once; the tool is not invoked with tokens in place of values.
        _log(request_id, "tool-request", 0, error=type(exc).__name__)
        return _output(
            "mcp",
            "transformedGatewayResponse",
            {"statusCode": 200, "body": _tool_error(body.get("id"), REJECTED)},
        )
    _log(request_id, "tool-request", count)
    new_body = {**body, "params": {**params, "arguments": arguments}}
    return _output("mcp", "transformedGatewayRequest", {"body": new_body})


def argument_fields(tool: Any) -> set[str]:
    """The names in the input schema of a gateway tool (<target>___<tool>): the only names an
    error about its arguments may carry. None for a tool this package does not define."""
    from lambdas.tools import DELIMITER, TOOL_SCHEMAS

    target, _, name = tool.partition(DELIMITER) if isinstance(tool, str) else ("", "", "")
    for spec in TOOL_SCHEMAS.get(target, []):
        if spec["name"] == name:
            return _schema_fields(spec["inputSchema"])
    return set()


def _schema_fields(schema: dict) -> set[str]:
    found = set()
    for name, nested in schema.get("properties", {}).items():
        found |= {name} | _schema_fields(nested)
    return found | (_schema_fields(schema["items"]) if "items" in schema else set())


def _output(kind: str, key: str, value: dict) -> dict:
    return {"interceptorOutputVersion": OUTPUT_VERSION, kind: {key: value}}


def _tool_error(rpc_id: Any, message: str) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": rpc_id,
        "result": {"content": [{"type": "text", "text": message}], "isError": True},
    }


def _log(
    request_id: str | None,
    direction: str,
    count: int,
    error: str | None = None,
    status: int | None = None,
    keys: list[str] | None = None,
    outcome: str | None = None,
    reasons: list[str] | None = None,
) -> None:
    record: dict[str, Any] = {
        "requestId": request_id,
        "direction": direction,
        "replacements": count,
    }
    if status is not None:
        record["status"] = status
    if keys is not None:
        record["keys"] = keys
    if error:
        record["error"] = error
    if outcome:
        record["outcome"] = outcome
    if reasons:
        record["reasons"] = reasons
    logger.info(json.dumps(record))


def _assess(client, guardrail_id: str, version: str, types: list[str], text: str) -> dict:
    """ApplyGuardrail on a text, with proof that the text was assessed. A guardrail that does
    not assess its input answers NONE, the same as "nothing found"; with the full output scope
    the answer lists every configured type and filter, detected or not, and the coverage counts
    the characters assessed. Without both the text counts as not assessed and the call stops.
    A detected prompt attack raises PromptAttack: the filter only detects (inputAction NONE), so
    the decision is the caller's."""
    result = client.apply_guardrail(
        guardrailIdentifier=guardrail_id,
        guardrailVersion=version,
        source="INPUT",
        outputScope="FULL",
        content=[{"text": {"text": text}}],
    )
    covered = result.get("guardrailCoverage", {}).get("textCharacters", {})
    assessed = {entity["type"] for entity in _entities(result)}
    attacks = [f for f in _filters(result) if f.get("type") == PROMPT_ATTACK]
    if (
        not covered.get("total")
        or covered.get("guarded") != covered["total"]
        or not set(types) <= assessed
        or not attacks
    ):
        raise ValueError("the guardrail did not evaluate the text")
    if any(f.get("detected") for f in attacks):
        raise PromptAttack("the guardrail detected a prompt attack")
    return result


def _filters(result: dict) -> list[dict]:
    return [
        found
        for assessment in result.get("assessments", [])
        for found in assessment.get("contentPolicy", {}).get("filters", [])
    ]


def _entities(result: dict) -> list[dict]:
    return [
        entity
        for assessment in result.get("assessments", [])
        for entity in assessment.get("sensitiveInformationPolicy", {}).get("piiEntities", [])
    ]


def guardrail_masker(
    client, guardrail_id: str, version: str, types: list[str]
) -> Callable[[str], str]:
    def mask(text: str) -> str:
        if not text.strip():
            return text
        result = _assess(client, guardrail_id, version, types, text)
        if result["action"] == "NONE":
            return text
        return result["outputs"][0]["text"]

    return mask


def guardrail_detector(
    client, guardrail_id: str, version: str, types: list[str]
) -> Callable[[str], tuple[str, list[tuple[str, str]]]]:
    """The guardrail's masked text and its detections as (type, detected text): what a
    question's tokens are made from. The detections give no place in the text, the masked text
    does. An intervention that names no detection, or gives no masked text, stops."""

    def find(text: str) -> tuple[str, list[tuple[str, str]]]:
        if not text.strip():
            return text, []
        result = _assess(client, guardrail_id, version, types, text)
        # The full scope lists every type; the ones not detected carry no text.
        found = [(e["type"], e["match"]) for e in _entities(result) if e.get("detected")]
        if result["action"] == "NONE":
            return text, found
        if not found:
            raise ValueError("the guardrail intervened without a detection")
        if not result.get("outputs"):
            raise ValueError("the guardrail intervened without a masked text")
        return result["outputs"][0]["text"], found

    return find


def _no_guardrail(text: str) -> Any:
    raise RuntimeError("the restorer calls no guardrail")


_handlers: dict[str, Callable[[dict, Any], dict]] = {}


def _build(serves: str) -> Callable[[dict, Any], dict]:
    import boto3

    from piitoken.identifiers import Identifiers
    from piitoken.vault import DynamoStore, Vault, kms_mac

    store = DynamoStore(boto3.resource("dynamodb"), os.environ["VAULT_TABLE"])
    identifiers = Identifiers.load()
    if serves == RESTORE:
        tokenizer = Tokenizer(identifiers, Vault(without_mac, store), _no_guardrail, _no_guardrail)
    else:
        vault = Vault(
            kms_mac(boto3.client("kms"), os.environ["KEY_ARN"]),
            store,
            retention=int(os.environ["VAULT_RETENTION_SECONDS"]),
            reissue_window=int(os.environ["REISSUE_WINDOW_SECONDS"]),
        )
        guardrail = (
            boto3.client("bedrock-runtime"),
            os.environ["GUARDRAIL_ID"],
            os.environ["GUARDRAIL_VERSION"],
            identifiers.guardrail_types,
        )
        tokenizer = Tokenizer(
            identifiers, vault, guardrail_masker(*guardrail), guardrail_detector(*guardrail)
        )
    return make_handler(tokenizer, os.environ["REQUIRED_GROUP"], serves)


def _serve(serves: str, event: dict, context: Any) -> dict:
    if serves not in _handlers:
        _handlers[serves] = _build(serves)
    return _handlers[serves](event, context)


def tokenizer_handler(event: dict, context: Any) -> dict:
    return _serve(TOKENIZE, event, context)


def restorer_handler(event: dict, context: Any) -> dict:
    return _serve(RESTORE, event, context)
