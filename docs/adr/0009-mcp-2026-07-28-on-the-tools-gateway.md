# ADR 0009: The tools gateway accepts MCP 2026-07-28 only

**Status:** accepted, 2026-12-11.

## Context

- **Supported versions.** AgentCore Gateway supports the MCP versions 2026-07-28, 2025-11-25,
  2025-06-18 and 2025-03-26, and accepts only those listed in
  `protocolConfiguration.mcp.supportedVersions` (AgentCore guide, "Use an AgentCore gateway" and
  "Call a tool in a AgentCore gateway").
- **Version 2026-07-28 is stateless.** No `initialize` handshake; each request carries its version
  in the `MCP-Protocol-Version` header and in `params._meta`; the client may first send
  `server/discover`.
- **Configuration before this decision.** Both gateways have no protocol type: a gateway with a
  Runtime target must have none, and both are built alike. The tools gateway therefore accepts only
  the handshake versions; the CloudFormation schema of `AWS::BedrockAgentCore::Gateway` gives
  `2025-03-26` as the default of `SupportedVersions`.
- **Client.** The MCP client of the agent (`mcp` 2.3.0, required by `strands-agents` 1.70.0)
  negotiates with `server/discover` at 2026-07-28 first and falls back to `initialize` on any error
  (`mcp/client/_probe.py`).
- **Measured on the account, 2026-12-11.** Every connection of the agent to the tools gateway
  started with `POST /mcp` answered with HTTP 400 (JSON-RPC `-32600`; span `MCP send
  server/discover` with status ERROR), followed by `initialize`. The refused request did not reach
  the interceptors.

## Decision

1. **Tools gateway.** `ProtocolType` `MCP` and `SupportedVersions` `["2026-07-28"]`
   (`MCP_PROTOCOL_VERSION` in [`infra/config.py`](../../infra/config.py); `GatewayStack._gateway` in
   [`infra/stacks/gateway.py`](../../infra/stacks/gateway.py)). The entry gateway has no protocol type.
2. **Scripts.** [`scripts/mcp_call.py`](../../scripts/mcp_call.py), used by `make mcp` and by the read and policy checks, sends
   one `tools/call` with the version headers and `_meta` shown in the AgentCore guide for
   2026-07-28, without `initialize`.
3. **Result parts.** The list of the parts of a `tools/call` result in the tokenizer (`RESULT` in
   [`piitoken/tokenizer.py`](../../piitoken/tokenizer.py)) includes `resultType`, accepted when absent or `complete`; any other
   value withholds the result. Every other unknown part, `_meta` included, withholds the result.

### Responses of the gateway (measured)

`make probe-mcp-protocol` creates a gateway with `SupportedVersions` `["2026-07-28"]`, IAM inbound
authorization, no interceptors and one Lambda target on the tools function of the environment;
sends five requests; and deletes the gateway, its target and its role
([`scripts/probe_mcp_protocol.py`](../../scripts/probe_mcp_protocol.py); evidence in [`docs/evidence/mcp-protocol-probe.json`](../evidence/mcp-protocol-probe.json);
[README, Other checks](../../README.md#other-checks)). Measured 2026-12-11 in us-east-2:

| Request | HTTP | Parts of `result` |
| --- | --- | --- |
| `server/discover` | 200 | `supportedVersions` (`["2026-07-28"]`), `capabilities`, `serverInfo`, `ttlMs`, `cacheScope`, `resultType` (`complete`) |
| `tools/list` | 200 | `tools`, `resultType`, `ttlMs`, `cacheScope` |
| `tools/call`, existing claim | 200 | `isError`, `content`, `resultType` (`complete`); no `_meta` |
| `tools/call`, unknown claim | 200 | The same three; the error of the tool is in `content` |
| `initialize`, version 2025-03-26 | 200 | `protocolVersion` `2026-07-28`, `capabilities`, `serverInfo` |

Responses are `application/json`, not server-sent events. `input_required` and `task` results are
returned by MCP server targets only (AgentCore guide, "Use elicitation with your AgentCore gateway"
and "Using tasks with your AgentCore gateway"); the targets of this project are Lambda functions.

## Consequences

- **No refused request per connection.** The discovery request is answered; the client adopts
  2026-07-28 and sends no `initialize` and no `notifications/initialized`.
- **Handshake clients are not supported.** The gateway does not refuse `initialize` with an HTTP
  error; it answers with version 2026-07-28, which such a client does not accept.
- **Tool arguments remain in the body.** On 2026-07-28 a client copies an argument annotated with
  `x-mcp-header` into an HTTP header; the request interceptor restores tokens in the body only. No
  tool schema carries the annotation ([`tests/test_tools.py`](../../tests/test_tools.py)).
- **Replacement of an existing tools gateway.** The CloudFormation schema does not mark
  `ProtocolType` as create-only, but the service refuses the change: `UPDATE_FAILED` "Protocol type
  cannot be updated for an existing gateway" (measured 2026-12-11; the stack rolled back). An
  environment deployed before this decision is removed and deployed again ([runbook, Troubleshoot](../runbook.md#troubleshoot)).
- **Repeated measurements of the tool path.** Tool calls, the decisions of the policy engine on them
  and the logs of the tools gateway, measured on the handshake protocol, are measured again on
  2026-07-28 ([runbook, Users and a first question](../runbook.md#users-and-a-first-question) and [runbook, Check the environment](../runbook.md#check-the-environment)).

## Alternatives considered

| Alternative | Reason for rejection |
| --- | --- |
| Handshake protocol on the client (`mcp` below 2, permitted by `strands-agents`) | The gateway and the client remain on a superseded revision of the protocol, although both support the current one. |
| Refused discovery request accepted and documented | An HTTP 400 on every connection is an error in the gateway log and in the spans of the agent, not a property of the design. |
| 2026-07-28 beside the handshake versions on the tools gateway | The only client of the tools gateway is the agent of this project, and the scripts use the same version; an additional open version is a second protocol on which the interceptors must be measured. |
