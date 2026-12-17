"""What a gateway on the tools function answers on MCP 2026-07-28, without interceptors, run by make
probe-mcp-protocol.

The tokenizer passes on only the parts of a tools/call answer it knows (piitoken/tokenizer.py,
RESULT); this records the parts a gateway on the project's MCP version sends, unchanged by any
interceptor. Creates a role and a gateway with IAM inbound authorization, both named
pii-token-<env>-mcp-probe, and one Lambda target on the environment's tools function; sends
server/discover, tools/list, two tools/call and an initialize of an earlier version; deletes
all three, also when a step fails (scripts/probe_support.py). The tools function
returns the sample data of lambdas/tools_data.json. Evidence:
docs/evidence/mcp-protocol-probe.json (the answers as received; the basis of docs/adr/0009)
and a summary on standard output.
"""

from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.request
from typing import Any

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest

from infra.config import MCP_PROTOCOL_VERSION
from infra.naming import PREFIX, PROJECT, ROLE_PATH
from lambdas.tools import TOOL_SCHEMAS
from scripts.probe_support import ROOT, Cleanup, start, write_evidence

PROBE = "mcp-protocol-probe"
TARGET = "Claims"
TOOL = "Claims___get_claim"
EARLIER_VERSION = "2025-03-26"


def meta() -> dict[str, Any]:
    return {
        "io.modelcontextprotocol/protocolVersion": MCP_PROTOCOL_VERSION,
        "io.modelcontextprotocol/clientInfo": {"name": "pii-token-mcp-probe", "version": "0"},
        "io.modelcontextprotocol/clientCapabilities": {},
    }


def requests() -> list[tuple[dict[str, Any], dict[str, Any]]]:
    """The JSON-RPC bodies and the MCP headers of each request (AgentCore guide, Call a tool)."""
    version = {"MCP-Protocol-Version": MCP_PROTOCOL_VERSION}
    call = {**version, "Mcp-Method": "tools/call", "Mcp-Name": TOOL}
    return [
        ({"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {"_meta": meta()}},
         {**version, "Mcp-Method": "server/discover"}),
        ({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {"_meta": meta()}},
         {**version, "Mcp-Method": "tools/list"}),
        ({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
            "name": TOOL, "arguments": {"claimId": "CLM-1001"}, "_meta": meta()}}, call),
        ({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
            "name": TOOL, "arguments": {"claimId": "CLM-0000"}, "_meta": meta()}}, call),
        ({"jsonrpc": "2.0", "id": 5, "method": "initialize", "params": {
            "protocolVersion": EARLIER_VERSION, "capabilities": {},
            "clientInfo": {"name": "pii-token-mcp-probe", "version": "0"}}},
         {"MCP-Protocol-Version": EARLIER_VERSION}),
    ]  # fmt: skip


def summary(calls: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Per request: the HTTP status, the names of the parts of its result, its resultType and
    protocolVersion, and the error."""
    rows = []
    for call in calls:
        try:
            answer = json.loads(call["responseBody"])
        except ValueError:
            answer = {}
        result = answer.get("result") if isinstance(answer, dict) else None
        rows.append({
            "method": call["request"]["method"],
            "status": call["status"],
            "resultParts": sorted(result) if isinstance(result, dict) else None,
            "resultType": result.get("resultType") if isinstance(result, dict) else None,
            "protocolVersion": result.get("protocolVersion") if isinstance(result, dict) else None,
            "error": answer.get("error") if isinstance(answer, dict) else None,
        })  # fmt: skip
    return rows


def signed_post(
    session: Any, region: str, url: str, body: dict[str, Any], headers: dict[str, Any]
) -> dict[str, Any]:
    headers = {"Content-Type": "application/json",
               "Accept": "application/json, text/event-stream", **headers}  # fmt: skip
    data = json.dumps(body).encode()
    request = AWSRequest(method="POST", url=url, data=data, headers=headers)
    credentials = session.get_credentials().get_frozen_credentials()
    SigV4Auth(credentials, "bedrock-agentcore", region).add_auth(request)
    if not url.startswith("https://"):
        raise ValueError("the gateway URL must be https")
    http = urllib.request.Request(url, data, dict(request.headers.items()), method="POST")  # noqa: S310
    try:
        with urllib.request.urlopen(http, timeout=60) as response:  # noqa: S310 - https above
            status, text = response.status, response.read().decode()
    except urllib.error.HTTPError as error:
        with error:
            status, text = error.code, error.read().decode()
    return {"request": body, "requestHeaders": headers, "status": status, "responseBody": text}


def wait(read: Any, done: tuple[str, ...]) -> str:
    for _ in range(60):
        status = read()["status"]
        if status in done:
            return str(status)
        time.sleep(5)
    raise SystemExit("timed out waiting for the probe gateway")


def delete_target(control: Any, gateway_id: str, target_id: str) -> None:
    control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id)
    for _ in range(60):
        try:
            control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id)
        except control.exceptions.ResourceNotFoundException:
            return
        time.sleep(5)
    raise TimeoutError(f"target {target_id} still exists")


def delete_gateway(control: Any, gateway_id: str) -> None:
    for _ in range(30):
        try:
            control.delete_gateway(gatewayIdentifier=gateway_id)
            return
        except control.exceptions.ConflictException:
            time.sleep(5)
    raise TimeoutError(f"gateway {gateway_id} could not be deleted (conflict)")


def main() -> int:
    env, session, account = start()
    region = session.region_name
    iam, control = session.client("iam"), session.client("bedrock-agentcore-control")
    tools = session.client("lambda").get_function(FunctionName=f"{PREFIX}-{env}-tools")
    tools_arn = tools["Configuration"]["FunctionArn"]
    name = f"{PREFIX}-{env}-mcp-probe"
    tags = {"project": PROJECT, "env": env}
    record: dict[str, Any] = {"version": MCP_PROTOCOL_VERSION, "calls": []}
    with Cleanup() as cleanup:
        role = iam.create_role(
            RoleName=name,
            Path=ROLE_PATH,
            AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": account}}}]}),
            Tags=[{"Key": k, "Value": v} for k, v in tags.items()],
        )["Role"]  # fmt: skip
        cleanup.add(f"role {name}", lambda: iam.delete_role(RoleName=name))
        invoke = {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": tools_arn}
        iam.put_role_policy(
            RoleName=name,
            PolicyName="invoke-tools",
            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [invoke]}),
        )
        cleanup.add(
            f"policy invoke-tools of {name}",
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="invoke-tools"),
        )
        time.sleep(15)  # a new role is not assumable at once
        gateway = control.create_gateway(
            name=name,
            roleArn=role["Arn"],
            protocolType="MCP",
            protocolConfiguration={"mcp": {"supportedVersions": [MCP_PROTOCOL_VERSION]}},
            authorizerType="AWS_IAM",
            tags=tags,
        )
        gateway_id, url = gateway["gatewayId"], gateway["gatewayUrl"]
        cleanup.add(f"gateway {gateway_id}", lambda: delete_gateway(control, gateway_id))

        def read_gateway() -> dict[str, Any]:
            found: dict[str, Any] = control.get_gateway(gatewayIdentifier=gateway_id)
            return found

        record["gateway"] = wait(read_gateway, ("READY", "FAILED"))
        record["protocolConfiguration"] = read_gateway().get("protocolConfiguration")
        target = control.create_gateway_target(
            gatewayIdentifier=gateway_id,
            name=TARGET,
            targetConfiguration={"mcp": {"lambda": {
                "lambdaArn": tools_arn, "toolSchema": {"inlinePayload": TOOL_SCHEMAS[TARGET]}}}},
            credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
        )  # fmt: skip
        target_id = target["targetId"]
        cleanup.add(f"target {target_id}", lambda: delete_target(control, gateway_id, target_id))
        record["target"] = wait(
            lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
            ("READY", "FAILED", "SYNCHRONIZE_UNSUCCESSFUL"),
        )
        for body, headers in requests():
            record["calls"].append(signed_post(session, region, url, body, headers))
    record["summary"] = summary(record["calls"])
    path = write_evidence(PROBE, record, account, region)
    print(json.dumps(record["summary"], indent=2))
    print(f"evidence: {path.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
