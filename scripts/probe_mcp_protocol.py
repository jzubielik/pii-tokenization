"""What the tools gateway answers on MCP 2026-07-28, without interceptors, run by make
probe-mcp-protocol.

The tokenizer passes on only the parts of a tools/call answer it knows (piitoken/tokenizer.py,
RESULT); this records the parts a gateway on the project's MCP version sends, unchanged by any
interceptor. Creates a role, a gateway with IAM inbound authorization and one Lambda target on
the environment's tools function, named pii-token-<env>-mcp-probe; sends server/discover,
tools/list, two tools/call and an initialize of an earlier version; deletes all three, also when
a step fails. The tools function returns the sample data of lambdas/tools.py. Results:
results/mcp-protocol-probe.json (the answers as received) and a summary on standard output.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import boto3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest

from infra.config import MCP_PROTOCOL_VERSION
from infra.naming import PREFIX, PROJECT, validate_env
from lambdas.tools import TOOL_SCHEMAS

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results/mcp-protocol-probe.json"
TARGET = "Claims"
TOOL = "Claims___get_claim"
EARLIER_VERSION = "2025-03-26"


def meta() -> dict:
    return {
        "io.modelcontextprotocol/protocolVersion": MCP_PROTOCOL_VERSION,
        "io.modelcontextprotocol/clientInfo": {"name": "pii-token-mcp-probe", "version": "0"},
        "io.modelcontextprotocol/clientCapabilities": {},
    }


def requests() -> list[tuple[dict, dict]]:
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


def summary(calls: list[dict]) -> list[dict]:
    """Per request: the HTTP status and the names of the parts of its result, no values."""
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


def signed_post(session, region: str, url: str, body: dict, headers: dict) -> dict:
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
        status, text = error.code, error.read().decode()
    return {"request": body, "requestHeaders": headers, "status": status, "responseBody": text}


def wait(read, done: tuple[str, ...]) -> str:
    for _ in range(60):
        status = read()["status"]
        if status in done:
            return status
        time.sleep(5)
    raise SystemExit("timed out waiting for the probe gateway")


def main() -> int:
    env = validate_env(os.environ["ENV"])
    session = boto3.Session()
    region = session.region_name
    account = session.client("sts").get_caller_identity()["Account"]
    if account != os.environ["ACCOUNT"]:
        raise SystemExit(f"profile is not in ACCOUNT_{env}; nothing done")
    iam, control = session.client("iam"), session.client("bedrock-agentcore-control")
    tools = session.client("lambda").get_function(FunctionName=f"{PREFIX}-{env}-tools")
    tools_arn = tools["Configuration"]["FunctionArn"]
    name = f"{PREFIX}-{env}-mcp-probe"
    tags = {"project": PROJECT, "env": env}
    record: dict = {"version": MCP_PROTOCOL_VERSION, "calls": []}
    role = gateway_id = target_id = None
    try:
        iam.create_role(
            RoleName=name,
            AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": account}}}]}),
            Tags=[{"Key": k, "Value": v} for k, v in tags.items()],
        )  # fmt: skip
        role = name
        invoke = {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": tools_arn}
        iam.put_role_policy(
            RoleName=name,
            PolicyName="invoke-tools",
            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [invoke]}),
        )
        time.sleep(15)  # a new role is not assumable at once
        gateway = control.create_gateway(
            name=name,
            roleArn=f"arn:{session.get_partition_for_region(region)}:iam::{account}:role/{name}",
            protocolType="MCP",
            protocolConfiguration={"mcp": {"supportedVersions": [MCP_PROTOCOL_VERSION]}},
            authorizerType="AWS_IAM",
            tags=tags,
        )
        gateway_id, url = gateway["gatewayId"], gateway["gatewayUrl"]
        read_gateway = lambda: control.get_gateway(gatewayIdentifier=gateway_id)  # noqa: E731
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
        record["target"] = wait(
            lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
            ("READY", "FAILED", "SYNCHRONIZE_UNSUCCESSFUL"),
        )
        for body, headers in requests():
            record["calls"].append(signed_post(session, region, url, body, headers))
    finally:
        if target_id:
            control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id)
            for _ in range(60):
                try:
                    control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id)
                except control.exceptions.ResourceNotFoundException:
                    break
                time.sleep(5)
        if gateway_id:
            for _ in range(30):
                try:
                    control.delete_gateway(gatewayIdentifier=gateway_id)
                    break
                except control.exceptions.ConflictException:
                    time.sleep(5)
        if role:
            iam.delete_role_policy(RoleName=role, PolicyName="invoke-tools")
            iam.delete_role(RoleName=role)
        deleted = {"role": role, "gateway": gateway_id, "target": target_id}
        print("deleted: " + ", ".join(f"{k} {v or '-'}" for k, v in deleted.items()))
    record["summary"] = summary(record["calls"])
    RESULTS.parent.mkdir(exist_ok=True)
    RESULTS.write_text(json.dumps(record, indent=2) + "\n")
    print(json.dumps(record["summary"], indent=2))
    print(f"answers: {RESULTS.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
