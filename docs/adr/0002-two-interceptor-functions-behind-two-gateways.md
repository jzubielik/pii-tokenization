# ADR 0002: Two interceptor functions, one per direction, behind two gateways

**Status:** accepted, 2026-12-10. Amended by [ADR 0010](0010-guardrail-checks-with-offsets-as-the-tokenizers-detector.md), 2026-12-11: the tokenizer holds
`bedrock:InvokeGuardrailChecks` in place of `bedrock:ApplyGuardrail`.

## Context

The interceptor operates in two directions:

| Direction | Transformation | Required access |
| --- | --- | --- |
| Toward the agent | Values to tokens, in the question of the user and in tool results | HMAC key (`kms:GenerateMac`); read of the index entries of the vault; write of new entries; the detector |
| Away from the agent | Tokens to values, in tool arguments and in the answer to the user | Read of the token entries of the vault |

Constraints:

- **One function, one role.** The role holds both sets of permissions. It can compute the MAC of
  any guessed value, determine whether the vault holds it and under which token, and read the
  value of any token. A defect in the function, or code running with its role, reaches both the
  dictionary of issued values and their plain form.
- **One gateway.** Both directions pass through each interception point. The `REQUEST` point
  receives the question of the user (to be tokenized) and the tool calls of the agent (to be
  restored); the `RESPONSE` point receives tool results (to be tokenized) and the answer of the
  agent (to be restored).
- **Interceptors are configured per gateway, not per target** (`AWS::BedrockAgentCore::Gateway`
  `InterceptorConfigurations`; `AWS::BedrockAgentCore::GatewayTarget` has no such property). The
  function called by a point must perform both directions, directly or by invoking a function
  that does.

## Decision

1. **Two functions, two gateways.** The interceptor runs as two functions of
   [`lambdas/interceptor.py`](../../lambdas/interceptor.py), each with its own role. Each environment has two gateways:

   | Gateway | Accepts | `REQUEST` | `RESPONSE` | Targets |
   | --- | --- | --- | --- | --- |
   | Entry (`pii-token-<env>-gateway-entry`) | Token of the user: login client, audience `…/agent` | Tokenizer | Restorer | The Agent target (the Runtime) |
   | Tools (`pii-token-<env>-gateway-tools`) | Exchanged token: exchange client, audience `…/internal` | Restorer | Tokenizer | The tool targets |

2. **Routing of events.** `served_by` in [`lambdas/interceptor.py`](../../lambdas/interceptor.py) derives the function from the
   event; a function refuses an event meant for the other.
3. **MCP methods without arguments or results.** `tools/list`, `initialize` and
   `server/discover`, observed on an account ([`docs/evidence/mcp-protocol-probe.json`](../evidence/mcp-protocol-probe.json)), and
   notifications are passed unchanged by either function, without the key, the vault or the
   detector. Any other method except `tools/call` is answered with the JSON-RPC error "Method not
   found"; no code transforms its content. The entry gateway also sends such events: when a Policy
   is created for the Agent target, the service lists the tools of that target through the
   gateway, and the listing passes through both interception points (measured on 2026-12-11; a
   refusal there fails the Policy and the Agent stack).
4. **Caller checks.** Both configurations receive the request headers.
   - The group check (`CallerNotInGroup`) is performed on a request, and again on the answer of
     the Agent target before its tokens are restored; the restore does not depend on the refusal
     of the request.
   - The restorer restores nothing for a caller whose token has no `sub` claim in the form of a
     UUID (`CallerUnknown`): the record of a restore names the caller.
5. **Division of the vault.** The roles divide the vault by key ([ADR 0001](0001-random-tokens-with-a-mac-index.md): index entries
   `mac:<MAC>`, token entries `<KIND>_<random>`), with the condition `dynamodb:LeadingKeys`,
   `ForAllValues` and a `Null` check that refuses a request without keys (DynamoDB Developer
   Guide, "Specifying conditions"):

   | Permission | Tokenizer | Restorer |
   | --- | --- | --- |
   | `kms:GenerateMac` on the HMAC key | Yes (key policy, `TokenizerMac`) | No |
   | `dynamodb:GetItem` | Index entries only (`mac:*`) | No |
   | `dynamodb:BatchGetItem` | No | Token entries only (not `mac:*`) |
   | `dynamodb:PutItem` | Yes, without a key condition; only with `dynamodb:ReturnValues` `NONE` | No |
   | `bedrock:InvokeGuardrailChecks` ([ADR 0010](0010-guardrail-checks-with-offsets-as-the-tokenizers-detector.md); `bedrock:ApplyGuardrail` before [ADR 0010](0010-guardrail-checks-with-offsets-as-the-tokenizers-detector.md)) | Yes | No |
   | Vault key, through DynamoDB | Yes | Yes |

6. **Gateway roles and policy.** The role of the entry gateway invokes the two interceptor
   functions and the Runtime; the role of the tools gateway invokes the two interceptor functions
   and the tool function. One policy engine serves both gateways: the tool rules name the tools
   gateway, the Agent rule names the entry gateway. The Runtime accepts requests relayed by the
   entry gateway only (`AllowedWorkloadConfiguration`); its `GATEWAY_URL` is the tools gateway.

## Consequences

- **No role holds both directions.** The restorer computes no MAC and cannot find the token of a
  value; without `Scan`, and with access to token entries only, it reads the value of a token it
  receives. The tokenizer reads index entries only, which hold a token and no value; it cannot read
  a value from the vault.
- **The write of the tokenizer is not narrowed by key.** One `TransactWriteItems` call writes a
  token entry and its index entry; DynamoDB authorizes each item as a `PutItem`, so `PutItem` is
  granted on both kinds of key. The code writes with `attribute_not_exists` on each entry; the role
  can overwrite a token entry ([threat model, section 10](../threat-model.md#10-limitations-of-the-deployment)). A put that returns an item, the replaced one or
  the one a failed condition found, is refused by the condition `dynamodb:ReturnValues` `NONE`
  (DynamoDB Developer Guide, "Using IAM with DynamoDB transactions", example 4); a put with a
  condition on `value` still tells the role whether a guessed value is the one under a token.
- **The tokenizer can test a guessed value.** With `GenerateMac` and a read of the index, it
  determines whether a value is in the vault and under which token, without reading the value.
- **Narrower authorizers.** The entry gateway refuses the exchanged token; the tools gateway
  refuses the login token (`make test-env`, the access matrix). With one gateway, both clients and
  both audiences were accepted, and only the Cedar rules separated the two sides.
- **Additional resources.** Two gateways, two gateway roles, two application log groups and
  deliveries, one additional function with its alias, deployment group and error alarm. The number
  of calls is unchanged: every tool call of the agent passes through a gateway in either design.
- **Alarms per function.** Each outcome alarm has its metric filter on the log group of the
  function that logs the outcome: `tokenization-unavailable` and `result-withheld` on the
  tokenizer; `arguments-refused` and `answer-unavailable` on the restorer.
- **Response on failure.** An exception on a gateway event is answered with a refusal (HTTP 500
  `request failed`, or the JSON-RPC error "Internal error") and logged as `interceptor-failed`;
  the alarms `tokenizer-failed` and `restorer-failed` count it and roll back a deployment, in
  addition to the error alarms. The refusal does not depend on the handling of a failed function
  by the gateway, which is not measured.
- **Measured on an account:** one policy engine serves both gateways; each gateway refuses the
  token of the other side; a question is answered with the values the restorer read from the
  entries the tokenizer wrote, each function under its own role ([`acceptance/test_access.py`](../../acceptance/test_access.py),
  [`acceptance/test_invocation.py`](../../acceptance/test_invocation.py); record in [`docs/evidence/environment-tests.json`](../evidence/environment-tests.json)).

## Alternatives considered

### One function with one role

Rejected: one role holds the dictionary of values and their plain form (Context).

### One gateway with a dispatching function

A function on each interception point invokes the tokenizer or the restorer by the direction of
the event. Rejected: the role of the dispatcher must invoke both functions, so code running with
that role reaches both directions, one call further away; every request incurs an additional
Lambda invocation.

### One function that assumes a role per direction

The function calls `sts:AssumeRole` for the role of the direction of the event. Rejected: its own
role must be permitted to assume both roles and therefore holds both directions; every call incurs
an STS request.
