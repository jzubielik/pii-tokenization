# ADR 0002: Two interceptor functions, one per direction, behind two gateways

**Status:** accepted, 2026-12-10

## Context

The interceptor works in two directions:

- **Toward the agent** it replaces values with tokens: in the user's question and in tool
  results. This needs the HMAC key (`kms:GenerateMac`), a read of the vault's index entries,
  a write of new entries and the guardrail.
- **Away from the agent** it replaces tokens with values: in tool arguments and in the answer
  to the user. This needs a read of the vault's token entries and nothing else.

With one function, one role holds both sets of permissions. That role can compute the MAC of
any value it guesses, find whether the vault holds it and under which token, and read the value
of any token. A defect in the function, or code running with its role, reaches both the
dictionary of issued values and their plain form.

On one gateway, both directions pass through each interception point. The `REQUEST` point
receives the user's question, to be tokenized, and the agent's tool calls, to be restored; the
`RESPONSE` point receives tool results, to be tokenized, and the agent's answer, to be restored.
Interceptors are configured on the gateway, not on a target (`AWS::BedrockAgentCore::Gateway`
`InterceptorConfigurations`; `AWS::BedrockAgentCore::GatewayTarget` has no such property), so the
function a point calls must be able to do both, directly or by invoking a function that can.

## Decision

The interceptor runs as two functions of `lambdas/interceptor.py`, each with its own role, and
the environment has two gateways:

| Gateway | Accepts | `REQUEST` | `RESPONSE` | Targets |
|---|---|---|---|---|
| Entry (`pii-token-<env>-gateway-entry`) | the user's token: login client, audience `…/agent` | tokenizer | restorer | the Agent target (the Runtime) |
| Tools (`pii-token-<env>-gateway-tools`) | the exchanged token: exchange client, audience `…/internal` | restorer | tokenizer | the tool targets |

`served_by` in `lambdas/interceptor.py` derives the function from the event, and a function
refuses an event meant for the other one. The MCP methods `tools/list`, `initialize` and
`server/discover`, observed on an account (`docs/evidence/mcp-protocol-probe.json`), and
notifications carry no tool arguments or results; either function passes them unchanged without
the key, the vault or the guardrail. Any other method beside `tools/call` is answered with the
JSON-RPC error "Method not found", since no code transforms what it carries. The entry gateway sends such events as well: when a Policy
is created for the Agent target, the service lists that target's tools live through the
gateway, and the listing passes through both interception points (measured on 2026-12-11; a
refusal there makes the Policy, and with it the Agent stack, fail). Both configurations receive the request
headers. The group check (`CallerNotInGroup`) is made on a request, and again on the answer of
the Agent target before its tokens are restored: the restore does not rely on the refusal of
the request. The restorer restores nothing for a caller whose token has no `sub` claim in the
form of a UUID (`CallerUnknown`), because the record of a restore names that caller.

The roles divide the vault by its keys (ADR 0001: index entries `mac:<MAC>`, token entries
`<KIND>_<random>`), with the `dynamodb:LeadingKeys` condition, `ForAllValues` and a `Null` check
so that a request without keys is refused (DynamoDB Developer Guide, "Specifying conditions"):

| Permission | Tokenizer | Restorer |
|---|---|---|
| `kms:GenerateMac` on the HMAC key | yes (key policy, `TokenizerMac`) | no |
| `dynamodb:GetItem` | index entries only (`mac:*`) | no |
| `dynamodb:BatchGetItem` | no | token entries only (not `mac:*`) |
| `dynamodb:PutItem` | yes, without a key condition | no |
| `bedrock:InvokeGuardrailChecks` (ADR 0010; `bedrock:ApplyGuardrail` before it) | yes | no |
| Vault key, through DynamoDB | yes | yes |

Each gateway has its own role: the entry gateway's role invokes the two interceptor functions
and the Runtime, the tools gateway's role the two interceptor functions and the tool function.
One policy engine serves both gateways. The tool rules name the tools gateway, the Agent rule
names the entry gateway. The Runtime accepts requests relayed by the entry gateway only
(`AllowedWorkloadConfiguration`), and its `GATEWAY_URL` is the tools gateway.

## Consequences

- **No role holds both directions.** The restorer computes no MAC, so it cannot find the token
  of a value; it holds no `Scan` and reads token entries only, so it reads the value of a token
  it has been given. The tokenizer reads index entries only, which hold a token and no value, so
  it cannot read a value from the vault.
- **The tokenizer's write is not narrowed by key.** One `TransactWriteItems` call writes a token
  entry and its index entry, and DynamoDB authorizes each item as a `PutItem`, so `PutItem` is
  granted on both kinds of key. The code writes with `attribute_not_exists` on each entry, but
  the role itself could overwrite a token entry (docs/threat-model.md, section 10).
- **The tokenizer can test a guessed value.** With `GenerateMac` and a read of the index, it can
  find whether a value is in the vault and under which token, without reading the value.
- **Narrower authorizers.** The entry gateway refuses the exchanged token and the tools gateway
  refuses the login token (`make test-env`, the access matrix). Previously one gateway accepted both
  clients and both audiences, and only the Cedar rules told the two sides apart.
- **More resources.** Two gateways, two gateway roles, two application log groups and deliveries,
  one more function with its alias, deployment group and error alarm. The number of calls is
  unchanged: the agent called the gateway for every tool call before.
- **Alarms by function.** Each outcome alarm has its metric filter on the log group of the
  function that logs the outcome: `tokenization-unavailable` and `result-withheld` on the
  tokenizer, `arguments-refused` and `answer-unavailable` on the restorer.
- **A function answers when it fails.** An exception on an event of a gateway is answered with
  a refusal (HTTP 500 `request failed`, or the JSON-RPC error "Internal error") and logged as
  `interceptor-failed`; the alarms `tokenizer-failed` and `restorer-failed` count it and roll
  back a deployment beside the error alarms. The refusal does not depend on what the gateway
  does with a function that fails, which is not measured.
- **Measured on an account:** one policy engine serves both gateways, each gateway refuses the
  token of the other side, and a question is answered with the values the restorer read from
  the entries the tokenizer wrote, each function under its own role (`acceptance/test_access.py`
  and `acceptance/test_invocation.py`, record in `docs/evidence/environment-tests.json`).

## Alternatives considered

### One function with one role

The previous design. It was rejected for the reason given in the context: one role holds the
dictionary of values and their plain form.

### One gateway with a dispatching function

A function on each interception point that invokes the tokenizer or the restorer by the
direction of the event. The dispatcher's role must invoke both functions, so code running with
that role reaches both directions again, one call further away. It also adds a Lambda invocation
to every request.

### One function that assumes a role per direction

The function would call `sts:AssumeRole` for the role of the event's direction. Its own role must
be permitted to assume both roles, so it holds both directions through them, and every call pays
an STS request.
