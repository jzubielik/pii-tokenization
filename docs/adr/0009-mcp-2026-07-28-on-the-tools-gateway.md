# ADR 0009: The tools gateway accepts MCP 2026-07-28 only

**Status:** accepted, 2026-12-11

## Context

AgentCore Gateway supports the MCP versions 2026-07-28, 2025-11-25, 2025-06-18 and 2025-03-26
and accepts only those in `protocolConfiguration.mcp.supportedVersions` (AgentCore guide, "Use an
AgentCore gateway" and "Call a tool in a AgentCore gateway"). Version 2026-07-28 is stateless: no
`initialize` handshake, each request carries its version in the `MCP-Protocol-Version` header and
in `params._meta`, and the client may first probe `server/discover`.

Both gateways were created without a protocol type, because a gateway with a Runtime target must
have none and both were built the same way. The tools gateway therefore spoke only the
handshake-era versions; the CloudFormation schema of `AWS::BedrockAgentCore::Gateway` gives
`2025-03-26` as the default of `SupportedVersions`.

The agent's MCP client (`mcp` 2.3.0, required by `strands-agents` 1.69.0) negotiates with
`server/discover` at 2026-07-28 first and falls back to `initialize` on any error
(`mcp/client/_probe.py`). Measured on the account, 2026-12-11: every connection of the agent to
the tools gateway started with `POST /mcp` answered HTTP 400 (JSON-RPC `-32600`, span
`MCP send server/discover` with status ERROR), then `initialize`. The refused probe did not reach
the interceptors.

## Decision

The tools gateway has `ProtocolType` `MCP` and `SupportedVersions` `["2026-07-28"]`
(`MCP_PROTOCOL_VERSION` in `infra/config.py`, `GatewayStack._gateway` in
`infra/stacks/gateway.py`). The entry gateway keeps no protocol type. `scripts/mcp_call.py`, which
`make mcp` and the read and policy checks use, sends one `tools/call` with the version headers and
`_meta` the AgentCore guide shows for 2026-07-28, without `initialize`.

The tokenizer's list of the parts of a tools/call result (`RESULT` in `piitoken/tokenizer.py`)
gains `resultType`, accepted with the value `complete` only; any other value withholds the result.
Every other unknown part, `_meta` included, still withholds it.

### What the gateway answers (measured)

`make probe-mcp-protocol` creates a gateway with `SupportedVersions` `["2026-07-28"]`, IAM inbound
authorization, no interceptors and one Lambda target on the environment's tools function, sends
five requests and deletes the gateway, its target and its role (`scripts/probe_mcp_protocol.py`,
evidence in `docs/evidence/mcp-protocol-probe.json`, runbook section 8.4). Measured 2026-12-11
in us-east-2:

| Request | HTTP | Parts of `result` |
| --- | --- | --- |
| `server/discover` | 200 | `supportedVersions` (`["2026-07-28"]`), `capabilities`, `serverInfo`, `ttlMs`, `cacheScope`, `resultType` (`complete`) |
| `tools/list` | 200 | `tools`, `resultType`, `ttlMs`, `cacheScope` |
| `tools/call`, existing claim | 200 | `isError`, `content`, `resultType` (`complete`); no `_meta` |
| `tools/call`, unknown claim | 200 | the same three; the tool's error is in `content` |
| `initialize`, version 2025-03-26 | 200 | `protocolVersion` `2026-07-28`, `capabilities`, `serverInfo` |

Answers are `application/json`, not server-sent events. `input_required` and `task` results come
from MCP server targets only (AgentCore guide, "Use elicitation with your AgentCore gateway" and
"Using tasks with your AgentCore gateway"); this project's targets are Lambda functions.

## Consequences

- **No refused request on a connection.** The probe is answered, the client adopts 2026-07-28 and
  sends no `initialize` and no `notifications/initialized`.
- **A handshake-era client cannot use the tools gateway.** The gateway does not refuse
  `initialize` with an HTTP error; it answers with version 2026-07-28, which such a client does
  not accept.
- **Tool arguments stay in the body.** On 2026-07-28 a client copies an argument annotated with
  `x-mcp-header` into an HTTP header, and the request interceptor restores tokens in the body
  only. No tool schema carries the annotation (`tests/test_tools.py`).
- **An existing tools gateway is replaced, not updated.** The CloudFormation schema does not mark
  `ProtocolType` as create-only, but the service refuses the change: `UPDATE_FAILED` "Protocol
  type cannot be updated for an existing gateway" (measured 2026-12-11; the stack rolled back). An
  environment deployed before this decision is torn down and deployed again (runbook, section 17).
- **Measurements of the tool path are repeated.** Tool calls, the policy engine's decisions on
  them and the tools gateway's logs were measured on the handshake-era protocol before this
  decision, and are measured again after it (runbook, sections 7 and 8).

## Alternatives considered

- **Keep the handshake-era protocol on the client** (`mcp` below 2, which `strands-agents` allows).
  Rejected: it keeps the gateway and the client on a superseded revision of the protocol while
  both support the current one.
- **Accept the refused probe and document it.** Rejected: an HTTP 400 on every connection is an
  error in the gateway's log and the agent's spans, not a property of the design.
- **Support 2026-07-28 next to the handshake versions on the tools gateway.** Rejected: the only
  client of the tools gateway is this project's agent, and the scripts are moved to the same
  version; an older version left open is a second protocol the interceptors would have to be
  measured on.
