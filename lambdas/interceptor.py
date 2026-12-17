"""The two interceptor functions of the gateways, for the Agent target (http events, entry
gateway) and the tool targets (mcp events, tools gateway). The event body is never logged.

The tokenizer serves the entry gateway's REQUEST and the tools gateway's RESPONSE, the restorer
the other two points (served_by), so each function, and each role, has one direction: the
tokenizer computes MACs and writes to the vault, the restorer reads values from it.

Agent target: the question's identifiers become tokens before the agent sees it; tokens in
the answer become values again.

Each gateway runs its request interceptor before Policy, so a caller outside the group that
may ask would have its question tokenized (detector, KMS, a write to the vault) and its tool
arguments restored before Cedar refuses it. Each function therefore reads the groups of the
caller's token and refuses such a call first. It does not check the token's signature: the
gateway's authorizer has done that, and the groups are used only to refuse, never to admit.
Cedar remains the decision to admit.

Tool targets: tool results get tokens in place of sensitive values, including the personal data
InvokeGuardrailChecks finds in free-text fields; tokens in tool arguments are replaced by their
values. Only tools/call is transformed.
"""

import base64
import binascii
import json
import logging
import os
import re
import time
from collections.abc import Callable
from typing import Any

from piitoken.tokenizer import ArgumentsRefused, Finding, PromptAttack, Tokenizer
from piitoken.vault import TOKEN as _TOKEN
from piitoken.vault import without_links

logger = logging.getLogger()
logger.setLevel(logging.INFO)


class Calls:
    """The calls one invocation made to other services, by kind, and the time they took; the
    log record of the invocation carries them (<kind>Calls, <kind>Ms). A function instance
    serves one invocation at a time, so one meter per process, reset at the start of each
    invocation, is enough."""

    def __init__(self, clock: Callable[[], float] = time.perf_counter) -> None:
        self.clock = clock
        self.count: dict[str, int] = {}
        self.seconds: dict[str, float] = {}

    def reset(self) -> None:
        self.count.clear()
        self.seconds.clear()

    def measured[A, R](self, kind: str, call: Callable[[A], R]) -> Callable[[A], R]:
        def measure(argument: A) -> R:
            start = self.clock()
            try:
                return call(argument)
            finally:
                self.count[kind] = self.count.get(kind, 0) + 1
                self.seconds[kind] = self.seconds.get(kind, 0.0) + self.clock() - start

        return measure

    def fields(self) -> dict[str, int]:
        found: dict[str, int] = {}
        for kind, count in self.count.items():
            found[f"{kind}Calls"] = count
            found[f"{kind}Ms"] = round(self.seconds[kind] * 1000)
        return found


CALLS = Calls()

OUTPUT_VERSION = "1.0"
# What the agent gets when the restorer cannot pass a call on, or the tokenizer a result: a
# category as JSON, like every other error it sees.
RESULT_WITHHELD = "result_withheld"
WITHHELD = json.dumps({"error": RESULT_WITHHELD})
REJECTED = json.dumps({"error": "tool_failed"})
FORBIDDEN = json.dumps({"error": "forbidden"})
LINKS_REMOVED = "links_removed"
# InvokeGuardrailChecks (ADR 0010): the checks whose text units prove a text was assessed, the
# prompt attack categories, the score from which a text is an attack, and the characters of one
# billed text unit (Amazon Bedrock pricing).
CHECKS = ("sensitiveInformation", "promptAttack")
ATTACK_CATEGORIES = ("JAILBREAK", "PROMPT_INJECTION", "PROMPT_LEAKAGE")
ATTACK_THRESHOLD = 0.6
TEXT_UNIT = 1000
# The characters of a question. Each started TEXT_UNIT is billed by both checks, and each value
# found is a KMS call and a vault write, so the caller would otherwise set the cost of a call.
MAX_QUESTION = 2000
# The scripted model answers without a model call. A request may ask for it only in an
# environment deployed with it (SCRIPTED_MODEL of the environment, off by default).
MODEL_MODE, SCRIPTED_MODE = "model", "scripted"
ERROR_REPLACED = "error_replaced"
INTERCEPTOR_FAILED = "interceptor-failed"
REQUEST_FAILED = {"error": "request failed"}
# The MCP methods beside tools/call that the gateways send through the functions, as observed
# on an account (docs/evidence/mcp-protocol-probe.json), and notifications. They carry no tool
# argument and no tool result; a method outside the list is refused, since nothing here
# transforms what it carries.
PASSED_METHODS = {"initialize", "server/discover", "tools/list"}
NOTIFICATION = "notifications/"
METHOD_NOT_FOUND, INTERNAL_ERROR = -32601, -32603


def _mode_refusal(modes: set[str]) -> str:
    return f"mode must be one of {sorted(modes)}"


# What the tokenizer answers a question with instead of sending it on. The entry gateway hands
# such an answer to the restorer too, which lets these through and no other body of an answer
# that is not a 200.
QUESTION_REFUSALS = {
    (403, "forbidden"),
    (400, "body must be JSON"),
    (400, "field prompt (string) required"),
    (400, _mode_refusal({MODEL_MODE})),
    (400, _mode_refusal({MODEL_MODE, SCRIPTED_MODE})),
    (413, "question too long"),
    (400, "question refused"),
    (503, "tokenization unavailable"),
    (500, REQUEST_FAILED["error"]),
}


TOKENIZE, RESTORE = "tokenize", "restore"


def served_by(event: dict[str, Any]) -> str:
    """The function a gateway calls with this event. The entry gateway calls the tokenizer with
    a question and the restorer with the answer; the tools gateway calls the restorer with a
    tool call and the tokenizer with its result. So the tokenizer never reads a value from the
    vault and the restorer never computes a MAC."""
    if "http" in event:
        return TOKENIZE if event["http"].get("gatewayResponse") is None else RESTORE
    if "mcp" in event:
        # The request phase carries "gatewayResponse": null, not an absent key.
        return RESTORE if event["mcp"].get("gatewayResponse") is None else TOKENIZE
    # Not an interceptor event of a gateway: fail by name, which the alarm reports.
    raise ValueError("an event with neither 'http' nor 'mcp'")


def without_mac(message: bytes) -> bytes:
    """The MAC of the restorer, whose role may not use the HMAC key."""
    raise RuntimeError("the restorer computes no MAC")


def make_handler(
    tokenizer: Tokenizer, required_group: str, serves: str, scripted_model: bool = False
) -> Callable[[dict[str, Any], Any], dict[str, Any]]:
    modes = {MODEL_MODE, SCRIPTED_MODE} if scripted_model else {MODEL_MODE}

    def handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
        request_id = getattr(context, "aws_request_id", None)
        CALLS.reset()
        try:
            return handle(event, request_id)
        except Exception as exc:
            kind = next((k for k in ("http", "mcp") if k in event), None)
            if kind is None:
                # Not an event of a gateway: no answer has a form its sender reads.
                raise
            # The function answers with a refusal of its own; what the gateway does with a
            # function that fails is not relied on. Counted by the alarm of this outcome.
            _log(request_id, INTERCEPTOR_FAILED, 0, error=type(exc).__name__)
            return _failed(kind, event[kind])

    def handle(event: dict[str, Any], request_id: str | None) -> dict[str, Any]:
        if "mcp" in event and not _is_tool_call(event["mcp"]):
            method = event["mcp"]["gatewayRequest"]["body"].get("method")
            if not _passed(method):
                return _method_refused(request_id, event["mcp"]["gatewayRequest"]["body"])
            # Passed unchanged, with no key, vault or detector, by either function. The entry
            # gateway sends these too: it lists the Agent target's tools live through its
            # interceptors when a Policy is created (measured).
            return _tool_event(tokenizer, event["mcp"], request_id, required_group)
        if served_by(event) != serves:
            # A gateway configured with the wrong function: refused as a failure of the
            # function, which its alarm reports.
            raise ValueError(f"an event for the {served_by(event)} function")
        if "http" in event:
            return _agent_event(tokenizer, event["http"], request_id, required_group, modes)
        return _tool_event(tokenizer, event["mcp"], request_id, required_group)

    return handler


def _claims(request: dict[str, Any]) -> dict[str, Any]:
    """The claims of the bearer token in the request's headers; none for a request without a
    readable token. The gateway's authorizer checked the signature before this function ran."""
    found = request.get("headers")
    found = found if isinstance(found, dict) else {}
    value = next((v for k, v in found.items() if k.lower() == "authorization"), "")
    scheme, _, token = value.partition(" ") if isinstance(value, str) else ("", "", "")
    parts = token.split(".")
    if scheme.lower() != "bearer" or len(parts) != 3:
        return {}
    try:
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except binascii.Error, ValueError:
        return {}
    return claims if isinstance(claims, dict) else {}


def caller_groups(request: dict[str, Any]) -> list[str]:
    """The cognito:groups claim of the caller's token; no groups without a readable token."""
    groups = _claims(request).get("cognito:groups")
    return [g for g in groups if isinstance(g, str)] if isinstance(groups, list) else []


# The sub claim of a Cognito user: a UUID the user pool assigns, with no name in it. Any other
# text is not written to the log.
_SUBJECT = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")


def caller_id(request: dict[str, Any]) -> str | None:
    """The subject of the caller's token, for the record of who had which tokens restored;
    None without a readable token or with a subject that is no UUID. Nothing is restored for
    a caller without one: the record of the restore would name nobody."""
    sub = _claims(request).get("sub")
    return sub if isinstance(sub, str) and _SUBJECT.fullmatch(sub) else None


def _agent_event(
    tokenizer: Tokenizer,
    http: dict[str, Any],
    request_id: str | None,
    required_group: str,
    modes: set[str],
) -> dict[str, Any]:
    response = http.get("gatewayResponse")
    if response is None:
        if required_group not in caller_groups(http["gatewayRequest"]):
            return _agent_reply(request_id, 403, {"error": "forbidden"}, "CallerNotInGroup")
        return _agent_request(tokenizer, http["gatewayRequest"].get("body"), request_id, modes)
    return _agent_response(tokenizer, response, request_id, http["gatewayRequest"], required_group)


def _agent_request(
    tokenizer: Tokenizer, body: str | None, request_id: str | None, modes: set[str]
) -> dict[str, Any]:
    try:
        request = json.loads(base64.b64decode(body or "", validate=True))
    except binascii.Error, ValueError:
        return _agent_reply(request_id, 400, {"error": "body must be JSON"})
    if not isinstance(request, dict) or not isinstance(request.get("prompt"), str):
        return _agent_reply(request_id, 400, {"error": "field prompt (string) required"})
    mode = request.setdefault("mode", MODEL_MODE)
    # A list or an object is not hashable: tested against the set, it would fail the tokenizer.
    if not isinstance(mode, str) or mode not in modes:
        return _agent_reply(request_id, 400, {"error": _mode_refusal(modes)})
    if len(request["prompt"]) > MAX_QUESTION:
        return _agent_reply(request_id, 413, {"error": "question too long"}, "QuestionTooLong")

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


def _agent_response(
    tokenizer: Tokenizer,
    response: dict[str, Any],
    request_id: str | None,
    request: dict[str, Any],
    required_group: str,
) -> dict[str, Any]:
    status, answer = response.get("statusCode"), _decoded(response.get("body"))
    if status != 200:
        return _other_response(request_id, status, response.get("body"), answer)
    if not isinstance(answer, dict) or not isinstance(answer.get("answer"), str):
        # Not the agent's answer: nothing in it is known to be free of tokens or of text the
        # model wrote, so it does not reach the caller.
        return _agent_reply(request_id, 502, {"error": "answer unavailable"}, "AnswerShape")
    # The same conditions as for a tool call: the answer is where values are restored for the
    # caller, so it does not rely on the request having been refused earlier.
    if required_group not in caller_groups(request):
        return _agent_reply(request_id, 403, {"error": "forbidden"}, "CallerNotInGroup")
    caller = caller_id(request)
    if caller is None:
        return _agent_reply(request_id, 403, {"error": "forbidden"}, "CallerUnknown")
    try:
        shown, removed = without_links(answer["answer"])
        restored, tokens = tokenizer.vault.restored(shown)
        # A restored value, from a tool result, can complete the syntax of a link.
        answer["answer"], completed = without_links(restored)
        removed += completed
    except Exception as exc:
        return _agent_reply(request_id, 502, {"error": "answer unavailable"}, type(exc).__name__)
    # The agent has no task that needs a link: one in an answer is a model that followed an
    # instruction, and the outcome raises an alarm.
    _log(request_id, "agent-response", len(tokens), outcome=LINKS_REMOVED if removed else None,
         caller=caller, tokens=tokens)  # fmt: skip
    return _output(
        "http",
        "transformedGatewayResponse",
        {"statusCode": 200, "contentType": "application/json", "body": _encode(answer)},
    )


def _decoded(body: Any) -> Any:
    """The JSON document of a response body; None for a body that is absent or is none."""
    try:
        return json.loads(base64.b64decode(body, validate=True))
    except binascii.Error, ValueError, TypeError:
        return None


def _other_response(
    request_id: str | None, status: Any, body: Any, document: Any
) -> dict[str, Any]:
    """An answer that is not a 200: the tokenizer's refusal of the question passes as it is,
    and any other body is replaced, since nothing restores or removes what it holds. The status
    is kept."""
    message = document.get("error") if isinstance(document, dict) and len(document) == 1 else None
    refusal = isinstance(message, str) and isinstance(status, int)
    if body is None or (refusal and (status, message) in QUESTION_REFUSALS):
        return {"interceptorOutputVersion": OUTPUT_VERSION, "http": {}}
    _log(request_id, "agent-response", 0, outcome=ERROR_REPLACED, status=status)
    return _output(
        "http",
        "transformedGatewayResponse",
        {
            "statusCode": status,
            "contentType": "application/json",
            "body": _encode(REQUEST_FAILED),
        },
    )


def _agent_reply(
    request_id: str | None, status: int, body: dict[str, Any], error: str | None = None,
    reasons: list[str] | None = None,
) -> dict[str, Any]:  # fmt: skip
    """Answers the caller at once; from the request interceptor this skips Policy and the
    target."""
    _log(request_id, "agent-reply", 0, error=error, status=status, reasons=reasons)
    return _output(
        "http",
        "transformedGatewayResponse",
        {"statusCode": status, "contentType": "application/json", "body": _encode(body)},
    )


def _passed(method: Any) -> bool:
    if not isinstance(method, str):
        return False
    return method in PASSED_METHODS or method.startswith(NOTIFICATION)


def _rpc_error(rpc_id: Any, code: int, message: str) -> dict[str, Any]:
    body = {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": code, "message": message}}
    return _output("mcp", "transformedGatewayResponse", {"statusCode": 200, "body": body})


def _method_refused(request_id: str | None, body: dict[str, Any]) -> dict[str, Any]:
    # The method is the sender's text: it is not written to the log.
    _log(request_id, "mcp-refused", 0, error="MethodNotAllowed")
    return _rpc_error(body.get("id"), METHOD_NOT_FOUND, "Method not found")


def _failed(kind: str, part: Any) -> dict[str, Any]:
    """The answer for an event the function failed on: built from nothing of the event but
    the id of an MCP request."""
    if kind == "http":
        return _output(
            "http",
            "transformedGatewayResponse",
            {"statusCode": 500, "contentType": "application/json", "body": _encode(REQUEST_FAILED)},
        )
    request = part.get("gatewayRequest") if isinstance(part, dict) else None
    body = request.get("body") if isinstance(request, dict) else None
    rpc_id = body.get("id") if isinstance(body, dict) else None
    rpc_id = rpc_id if isinstance(rpc_id, str | int) and not isinstance(rpc_id, bool) else None
    return _rpc_error(rpc_id, INTERNAL_ERROR, "Internal error")


def _encode(document: dict[str, Any]) -> str:
    return base64.b64encode(json.dumps(document, ensure_ascii=False).encode()).decode()


def _is_tool_call(mcp: dict[str, Any]) -> bool:
    return bool(mcp["gatewayRequest"]["body"].get("method") == "tools/call")


def _tool_event(
    tokenizer: Tokenizer, mcp: dict[str, Any], request_id: str | None, required_group: str
) -> dict[str, Any]:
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
            name = body.get("params", {}).get("name")
            # The caller, the tool, the records of the result and the tokens issued in it: who
            # received which record, and which tokens stand for its values (runbook, Find who
            # received a record).
            caller, tool = caller_id(mcp["gatewayRequest"]), logged_tool(name)
            try:
                new_body, count, records = tokenizer.tokenize_tool_result(
                    response["body"], argument_fields(name)
                )
            except Exception as exc:
                new_body = _tool_error(body.get("id"), WITHHELD)
                # The outcome is a fixed category: the metric filter of infra/stacks/alerts.py
                # counts it by equality.
                _log(request_id, "tool-response", 0, error=type(exc).__name__,
                     outcome=RESULT_WITHHELD, reasons=getattr(exc, "reasons", None),
                     tool=tool, caller=caller)  # fmt: skip
            else:
                _log(request_id, "tool-response", count, tool=tool, caller=caller,
                     records=records, tokens=_TOKEN.findall(json.dumps(new_body)))  # fmt: skip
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
    caller = caller_id(mcp["gatewayRequest"])
    if caller is None:
        _log(request_id, "tool-request", 0, error="CallerUnknown")
        return _output(
            "mcp",
            "transformedGatewayResponse",
            {"statusCode": 200, "body": _tool_error(body.get("id"), FORBIDDEN)},
        )
    params = body.get("params")
    params = params if isinstance(params, dict) else {}
    tool = logged_tool(params.get("name"))
    try:
        arguments, tokens = tokenizer.detokenize_arguments(
            params.get("arguments", {}), argument_fields(params.get("name"))
        )
    except ArgumentsRefused as refused:
        # The agent learns which fields the tool takes and where a token is not accepted,
        # and can correct the call; nothing was restored.
        _log(request_id, "tool-request", 0, error=type(refused).__name__, tool=tool)
        return _output(
            "mcp",
            "transformedGatewayResponse",
            {"statusCode": 200, "body": _tool_error(body.get("id"), json.dumps(refused.reason))},
        )
    except Exception as exc:
        # A transformedGatewayResponse from the request interceptor answers the call
        # at once; the tool is not invoked with tokens in place of values.
        _log(request_id, "tool-request", 0, error=type(exc).__name__, tool=tool)
        return _output(
            "mcp",
            "transformedGatewayResponse",
            {"statusCode": 200, "body": _tool_error(body.get("id"), REJECTED)},
        )
    _log(request_id, "tool-request", len(tokens), tool=tool, caller=caller, tokens=tokens)
    new_body = {**body, "params": {**params, "arguments": arguments}}
    return _output("mcp", "transformedGatewayRequest", {"body": new_body})


def logged_tool(tool: Any) -> str:
    """The tool's name for the log: a tool this package defines, otherwise "unknown". The name
    comes from the model, so any other text is not written."""
    from lambdas.tools import DELIMITER, TOOL_SCHEMAS

    known = {f"{t}{DELIMITER}{s['name']}" for t, specs in TOOL_SCHEMAS.items() for s in specs}
    return tool if tool in known else "unknown"


def argument_fields(tool: Any) -> set[str]:
    """The names in the input schema of a gateway tool (<target>___<tool>): the only names an
    error about its arguments may carry. An empty set for a tool this package does not
    define."""
    from lambdas.tools import DELIMITER, TOOL_SCHEMAS

    target, _, name = tool.partition(DELIMITER) if isinstance(tool, str) else ("", "", "")
    for spec in TOOL_SCHEMAS.get(target, []):
        if spec["name"] == name:
            return _schema_fields(spec["inputSchema"])
    return set()


def _schema_fields(schema: dict[str, Any]) -> set[str]:
    found = set()
    for name, nested in schema.get("properties", {}).items():
        found |= {name} | _schema_fields(nested)
    return found | (_schema_fields(schema["items"]) if "items" in schema else set())


def _output(kind: str, key: str, value: dict[str, Any]) -> dict[str, Any]:
    return {"interceptorOutputVersion": OUTPUT_VERSION, kind: {key: value}}


def _tool_error(rpc_id: Any, message: str) -> dict[str, Any]:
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
    tool: str | None = None,
    caller: str | None = None,
    tokens: list[str] | None = None,
    records: dict[str, list[str]] | None = None,
) -> None:
    """One record per event that is transformed, refused or failed; a passed method writes none,
    except the response to a notification. The record of a tool result names the caller, the records
    of the result and the tokens issued in it; the record of a restore names the caller and the
    tokens restored (runbook, Find who received a record). A token is no value; the values stay in
    the vault."""
    record: dict[str, Any] = {
        "requestId": request_id,
        "direction": direction,
        "replacements": count,
    }
    if caller is not None:
        record["caller"] = caller
    if records:
        record["records"] = records
    if tokens:
        record["tokens"] = sorted(set(tokens))
    if tool is not None:
        record["tool"] = tool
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
    record.update(CALLS.fields())
    logger.info(json.dumps(record))


def checks_request(text: str, types: list[str]) -> dict[str, Any]:
    """InvokeGuardrailChecks arguments: the text as the one content block of one user message,
    the personal data types and every prompt attack category."""
    return {
        "messages": [{"role": "user", "content": [{"text": text}]}],
        "checks": {
            "sensitiveInformation": {"entities": [{"type": t} for t in types]},
            "promptAttack": {"categories": [{"category": c} for c in ATTACK_CATEGORIES]},
        },
    }


def checked_findings(result: dict[str, Any], types: list[str], text: str) -> list[Finding]:
    """The personal data findings of an InvokeGuardrailChecks answer for text (ADR 0010). A score
    of ATTACK_THRESHOLD or more in any category raises PromptAttack: the API only detects, so the
    decision is the caller's."""
    findings, scores = assessed(result, types, text)
    if any(score >= ATTACK_THRESHOLD for score in scores.values()):
        raise PromptAttack("the detector found a prompt attack")
    return findings


def assessed(
    result: dict[str, Any], types: list[str], text: str
) -> tuple[list[Finding], dict[str, float]]:
    """The findings and the score of each prompt attack category of an InvokeGuardrailChecks
    answer for text, without a decision.

    The answer must prove the text was assessed: both checks billed at least one text unit per
    started TEXT_UNIT characters, a score for every prompt attack category, and a list of
    findings that was not cut short. Without that proof, and for a finding of another type or
    another content block, the call stops (ValueError)."""
    units = -(-len(text) // TEXT_UNIT)
    usage = result.get("usage", {})
    if any(usage.get(check, {}).get("textUnits", 0) < units for check in CHECKS):
        raise ValueError("the checks did not evaluate the text")
    results = result["results"]
    scores = {r["category"]: r["severityScore"] for r in results["promptAttack"]["results"]}
    if not set(ATTACK_CATEGORIES) <= set(scores):
        raise ValueError("the prompt attack check did not score every category")
    found = results["sensitiveInformation"]
    if found.get("truncated") is not False:
        raise ValueError("the personal data findings are not complete")
    findings = []
    for e in found["results"]:
        if e["type"] not in types or (e["messageIndex"], e["contentIndex"]) != (0, 0):
            raise ValueError("a finding outside the text or of a type not asked for")
        findings.append(Finding(e["type"], e["beginOffset"], e["endOffset"], e["confidenceScore"]))
    return findings, {c: scores[c] for c in ATTACK_CATEGORIES}


def guardrail_checks(client: Any, types: list[str]) -> Callable[[str], list[Finding]]:
    """The tokenizer's detector: InvokeGuardrailChecks on one text."""

    def find(text: str) -> list[Finding]:
        result = client.invoke_guardrail_checks(**checks_request(text, types))
        return checked_findings(result, types, text)

    return find


def _no_detector(text: str) -> Any:
    raise RuntimeError("the restorer calls no detector")


_handlers: dict[str, Callable[[dict[str, Any], Any], dict[str, Any]]] = {}


def _build(serves: str) -> Callable[[dict[str, Any], Any], dict[str, Any]]:
    import boto3

    from piitoken.identifiers import Identifiers
    from piitoken.vault import DynamoStore, Vault, kms_mac

    store = DynamoStore(boto3.resource("dynamodb"), os.environ["VAULT_TABLE"])
    identifiers = Identifiers.load()
    if serves == RESTORE:
        tokenizer = Tokenizer(identifiers, Vault(without_mac, store), _no_detector)
    else:
        vault = Vault(
            CALLS.measured("kms", kms_mac(boto3.client("kms"), os.environ["KEY_ARN"])),
            store,
            retention=int(os.environ["VAULT_RETENTION_SECONDS"]),
            reissue_window=int(os.environ["REISSUE_WINDOW_SECONDS"]),
        )
        detector = CALLS.measured(
            "detector",
            guardrail_checks(boto3.client("bedrock-runtime"), identifiers.guardrail_types),
        )
        tokenizer = Tokenizer(identifiers, vault, detector)
    scripted_model = os.environ.get("SCRIPTED_MODEL") == "1"
    return make_handler(tokenizer, os.environ["REQUIRED_GROUP"], serves, scripted_model)


def _serve(serves: str, event: dict[str, Any], context: Any) -> dict[str, Any]:
    if serves not in _handlers:
        _handlers[serves] = _build(serves)
    return _handlers[serves](event, context)


def tokenizer_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    return _serve(TOKENIZE, event, context)


def restorer_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    return _serve(RESTORE, event, context)
