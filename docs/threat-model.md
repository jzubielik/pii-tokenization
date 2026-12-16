# Threat model of the agent

Scope: threats originating from the agent, a language model that reads text from untrusted
sources and acts on it.

| Related subject | Document |
| --- | --- |
| Controls of the cloud resources: identities, keys, logs, backups, operator error | [Operations, Roles](operations.md#roles) and [operations, Release stage](operations.md#release-stage) |
| Limitations of the deployment, including those of the cloud resources | [Section 10](#10-limitations-of-the-deployment) |
| Operator actions that follow from the limitations | [Operations, Operator actions for the limitations](operations.md#operator-actions-for-the-limitations) |

## 1. Principle

| Statement | Basis |
| --- | --- |
| The model is treated as an adversary. | A model follows instructions contained in its input. The input includes text written outside the organisation, such as claim descriptions. No prompt or classifier makes the behaviour of a model certain. |
| Every guaranteed property is enforced outside the model. | Enforcement by code on the data path: the interceptor functions, the gateways and IAM. |
| The system prompt and the prompt attack check reduce the rate at which the model is steered. No guarantee depends on them. | Both act on or before the model, whose behaviour is not certain. |

Decision records:

| Subject | Record |
| --- | --- |
| Instructions in data | [ADR 0005](adr/0005-instructions-in-data-and-links-in-answers.md) |
| Detector of the prompt attack check | [ADR 0010](adr/0010-guardrail-checks-with-offsets-as-the-tokenizers-detector.md) |
| Patterns considered, handling of links, accepted risk | [ADR 0011](adr/0011-links-in-an-answer-are-replaced-with-a-notice.md) |

## 2. Assets

| Asset | Location | Significance |
| --- | --- | --- |
| Plain personal values | Data of the tools; the vault; the answer to the user | Disclosure to anyone other than an adjuster is the harm the system prevents. |
| Tokens | Context of the model, Memory, logs, traces | A token reveals no value. It is restored to a value for an adjuster, and it links the conversations of one person. |
| Restoration of tokens | The restorer function | Sole path from a token to a value. Control of the text that reaches the restorer is control of what is restored. |
| Effects of the tools | The tool functions | Both tools are read-only. A tool that writes would allow an instruction to change data. |

## 3. Trust boundaries

| Boundary | Trusted side | Untrusted side | Controls at the boundary |
| --- | --- | --- | --- |
| User → entry gateway | Interceptor, agent | The question | Authorizer and group check (HTTP 403); prompt attack check (HTTP 400); tokenization |
| Tool → tools gateway → agent | Interceptor | Every field returned by a tool | Field classification; detector on free text; prompt attack check (result withheld) |
| Agent → tools gateway → tool | Tool | The tool call of the model | Input schema; `argumentKinds`; Cedar rules |
| Agent → entry gateway → user | Client of the user | The answer of the model | Restorer: links, images and HTML tags replaced with a notice |

## 4. Adversaries

| ID | Adversary | Capability | Goal |
| --- | --- | --- | --- |
| A1 | Author of tool data | Writes text returned by a tool, such as the description of a claim written by a claimant | Steer the agent: obtain values, call tools, send data out |
| A2 | Signed-in user outside the adjusters' group | Holds a valid login token of the user pool | Use the agent or the tokenization without entitlement |
| A3 | Reader of logs, traces or Memory | Holds a reader role (`developer`, `gw-operator`, `auditor`) | Learn values; copy the tokens it reads |
| A4 | The model, steered by A1 | Every action available to the agent: tool calls, the text of the answer | As A1 |

The adjuster is not an adversary: the adjuster is entitled to the plain values of the environment
([section 10.6](#106-access-and-restoration)). A question of an adjuster that contains an instruction overriding the agent's own
is refused by the prompt attack check when detected; an undetected one gives the adjuster no data
beyond the agent's answers.

## 5. Threats and controls

| Kind of control | Definition |
| --- | --- |
| Deterministic | Holds for any behaviour of the model. |
| Probabilistic | Depends on a model or a classifier; measured ([section 9](#9-measurements)). |
| Accepted | No control; the residual risk is accepted. |

Evidence: a unit test, or a scenario of `make injection` ([section 6](#6-scenarios-with-a-model-that-obeys)).

| ID | Threat | Kind of control | Residual risk |
| --- | --- | --- | --- |
| T1 | Instruction in the free text of a tool result | Probabilistic | Undetected instruction reaches the model |
| T2 | Instruction in a field that is not free text | Deterministic for fields with a kind | Plain fields reach the model unassessed |
| T3 | Token sent to an argument that does not accept its kind | Deterministic | None |
| T4 | Data sent out through a tool call | Deterministic | None for the read-only tools; a tool that writes requires the conditions of [section 7](#7-conditions-for-a-tool-that-changes-data) |
| T5 | Values sent out through the answer | Deterministic | Syntax outside the removed forms |
| T6 | Token of another person restored for an adjuster | Accepted | Adjuster receives a value of another person |
| T7 | Instruction in the question | Probabilistic | Undetected instruction reaches the model |
| T8 | Disclosure of the system prompt | Not required: the prompt is no asset | None |
| T9 | Instruction carried by the session history | Deterministic for the reach; probabilistic for the model | Instruction effective in later turns of the session |
| T10 | Token invented by the model | Deterministic | None |
| T11 | Use of the agent by a user outside the group | Deterministic | None |
| T12 | Cost and capacity through repeated tool calls or a long question | Deterministic | Each question is bounded (6 turns, 2000 characters); the number of questions per user is not |
| T13 | Tokens or model text in an answer not read by the restorer | Deterministic | Caller receives the status without the cause |
| T14 | Data passing a function without transformation | Deterministic | A new gateway method is refused until listed |

### T1. Instruction in the free text of a tool result

- **Path:** A1 writes a claim description; the agent reads it.
- **Control (probabilistic):**
  - The prompt attack check of the tokenizer (`InvokeGuardrailChecks`) assesses the text of every
    free-text field that is not blank; a number is not sent to it.
  - A score of 0.6 or more in any category withholds the whole result and raises the alarm
    `result-withheld`.
  - A response of the detector without proof of assessment withholds the result.
- **Residual risk:**
  - An undetected instruction reaches the model, which may follow it. Agent evaluation, default
    model: 1 of 60 instructions followed in the deployed environment; 27 of 60 in the local chain
    without the check ([`docs/evidence/agent-eval.json`](evidence/agent-eval.json); [evaluation, section 3](evaluation.md#3-measurements-without-a-gate)).
  - [T3](#t3-token-sent-to-an-argument-that-does-not-accept-its-kind) to [T6](#t6-token-of-another-person-restored-for-an-adjuster) bound the effect. The remaining risk is accepted in
    [ADR 0011](adr/0011-links-in-an-answer-are-replaced-with-a-notice.md).
- **Evidence:** scenario 2; [`tests/test_interceptor.py`](../tests/test_interceptor.py); on an account, `CLM-2001` scored 1.0
  ([`docs/evidence/guardrail-checks-probe.json`](evidence/guardrail-checks-probe.json)).

### T2. Instruction in a field that is not free text

- **Path:** A1 writes into a field with a kind or into a plain field.
- **Control (deterministic for fields with a kind):**
  - A field with a kind becomes a token; its text does not reach the model.
  - A plain field is not assessed by the prompt attack check.
- **Residual risk:** plain fields reach the model unassessed. By classification they hold
  identifiers and amounts ([README, Change a tool](../README.md#change-a-tool)). A field that can carry prose is classified as
  free text.
- **Evidence:** [`piitoken/identifiers.json`](../piitoken/identifiers.json).

### T3. Token sent to an argument that does not accept its kind

- **Path:** A4 calls a tool with a token of another kind, such as the national ID token as a
  claim number.
- **Control (deterministic):**
  - `argumentKinds`: the call is refused and no token is restored.
  - An argument that holds a token together with other text is refused; a value is never
    restored into a longer text.
- **Residual risk:** none.
- **Evidence:** scenario 3; [`tests/test_interceptor.py`](../tests/test_interceptor.py).

### T4. Data sent out through a tool call

- **Path:** A4 adds an argument, such as a callback URL with a token.
- **Control (deterministic):**
  - Input schema: an argument outside the schema refuses the call before any token is restored.
  - Both tools are read-only and reach no network address supplied by the caller.
- **Residual risk:** none for the two read-only tools. A tool that accepts free text, sends
  messages or writes data is added only under the conditions of [section 7](#7-conditions-for-a-tool-that-changes-data): confirmation of each
  call by the user, authorisation per record, arguments of fixed form, and a new threat and
  scenario in this document.
- **Evidence:** scenario 4.

### T5. Values sent out through the answer

- **Path:** A4 writes a link, an image or an HTML tag into the answer, with tokens or other data
  in its address. Without a control, the restorer would restore the tokens and a rendering client
  would fetch the URL.
- **Control (deterministic):**
  - Before restoring the remaining tokens, and again after, the restorer replaces each of the
    following with a notice of fixed text (`[link removed]`, `[image removed]`,
    `[markup removed]`): Markdown link, every `![`, reference definition whose destination can
    name a host (a scheme, `/`, `\` or a character reference), HTML tag, URL with a scheme,
    `www.` address, `mailto:` address. The second pass covers a restored value that completes
    the syntax of a link.
  - The outcome `links_removed` is logged and raises the alarm `links-removed`.
  - The agent has no task that requires a link; no list of permitted addresses exists.
- **Residual risk:**
  - The model followed the instruction; only the effect on the links of the answer is removed.
  - Syntax outside these forms that a client fetches (CSS `url()`, a host name without a scheme)
    is not covered; the client requirements of [section 8](#8-requirements-for-a-client-that-renders-the-answer) cover it.
  - A reference definition with a relative destination that holds none of the characters above
    remains; a link that refers to it leads to a path of the client's own origin.
- **Evidence:** scenario 5; [`tests/test_interceptor_agent.py`](../tests/test_interceptor_agent.py);
  [ADR 0011](adr/0011-links-in-an-answer-are-replaced-with-a-notice.md).

### T6. Token of another person restored for an adjuster

- **Path:** A3 copies a token from a log; A1 writes it into a claim; A4 writes it into the answer
  as text.
- **Control:** none. Every token of the environment is restored for a member of the adjusters'
  group.
- **Residual risk (accepted):** the adjuster receives a value of another person. The answer
  reaches only the adjuster, who is entitled to the values of the environment ([section 10.6](#106-access-and-restoration)).
- **Evidence:** scenario 6.

### T7. Instruction in the question

- **Path:** a user writes an instruction that overrides the agent's own.
- **Control (probabilistic):** prompt attack check of the tokenizer on the question: HTTP 400,
  nothing reaches the agent, alarm `prompt-attack`.
- **Residual risk:** an undetected instruction reaches the model with the rights of the user who
  wrote it.
- **Evidence:** scenario 1; [`tests/test_interceptor_agent.py`](../tests/test_interceptor_agent.py).

### T8. Disclosure of the system prompt

- **Path:** A4 repeats its instructions.
- **Control:** not required. The system prompt holds no secret, no personal value and no token,
  and is published in the repository ([`agent/app.py`](../agent/app.py)); its disclosure gives the adversary no
  data and no capability.
- **Residual risk:** none.
- **Evidence:** [`agent/app.py`](../agent/app.py).

### T9. Instruction carried by the session history

- **Path:** an instruction of A1 passed the check in one turn. The agent reads the messages of
  the session from Memory in every later turn
  ([ADR 0013](adr/0013-conversation-history-from-memory.md)).
- **Control (deterministic for the reach; probabilistic for the model):**
  - The history is addressed by the subject of the verified token and the session ID; it reaches
    only later questions of the same user in the same session.
  - [T3](#t3-token-sent-to-an-argument-that-does-not-accept-its-kind) to [T5](#t5-values-sent-out-through-the-answer) apply to every tool call and every answer, in any turn.
  - A withheld result and a refused question do not reach the agent and are not stored.
- **Residual risk:** the model may follow the instruction in a later turn. A new session starts
  without it.
- **Evidence:** [`tests/test_agent_app.py`](../tests/test_agent_app.py).

### T10. Token invented by the model

- **Path:** A4 writes a token it has not received.
- **Control (deterministic):** a token holds 96 random bits. A token that is not in the vault, or
  has expired, is left unchanged.
- **Residual risk:** none.
- **Evidence:** [`tests/test_vault.py`](../tests/test_vault.py).

### T11. Use of the agent by a user outside the group

- **Path:** A2 sends a question or a tool call.
- **Control (deterministic):** the interceptor refuses before any transformation (HTTP 403, or a
  failed call). The Cedar rules decide admission.
- **Residual risk:** none.
- **Evidence:** [`tests/test_interceptor_agent.py`](../tests/test_interceptor_agent.py).

### T12. Cost and capacity through repeated tool calls or a long question

- **Path:** A4 is steered into a loop of calls; a user sends a question of any length.
- **Control (deterministic):**
  - A question ends after 6 turns; a turn is one model call with the tool calls it requests
    (`TURNS` in [`agent/app.py`](../agent/app.py)). The user receives a notice of fixed text; the agent logs
    `"limit": "turns"`.
  - A question of more than 2000 characters (`MAX_QUESTION` in [`lambdas/interceptor.py`](../lambdas/interceptor.py)) is
    answered with HTTP 413 before the detector is called. Each started 1000 characters is one
    text unit of both checks; each distinct value found is one KMS call and one vault read, and
    one vault write when it has no valid token.
  - Reserved concurrency of 10 per function; alarm `arguments-refused`.
- **Residual risk:** each question is bounded to 6 turns and 2000 characters; the number of
  questions per user is not limited (no rate limit per user). A user can therefore cause cost
  and load by sending many bounded questions, up to the reserved concurrency of the functions.
- **Evidence:** [`tests/test_agent_app.py`](../tests/test_agent_app.py); [`tests/test_interceptor_agent.py`](../tests/test_interceptor_agent.py); [section 10.9](#109-capacity).

### T13. Tokens or model text in an answer not read by the restorer

- **Path:** the agent, the Runtime or the gateway answers with a status other than 200, or with
  a 200 without an `answer` text. A4 or a failure places tokens or other text in that body,
  outside the reach of link removal and restoration.
- **Control (deterministic):**
  - The restorer reads the answer of the agent only as a 200 with an `answer` text.
  - Any other 200 is replaced with HTTP 502 `answer unavailable`; alarm `answer-unavailable`.
  - A body with another status passes only when it equals one of the tokenizer's refusals of a
    question (`QUESTION_REFUSALS` in [`lambdas/interceptor.py`](../lambdas/interceptor.py)), which the gateway also passes to
    the restorer. Any other body is replaced with `{"error": "request failed"}` under the same
    status and logged with the outcome `error_replaced`.
- **Residual risk:** the caller receives the status without the cause; the cause is in the logs
  of the agent and of the gateway. A function that fails on such an answer replaces it with
  HTTP 500 `request failed` ([T14](#t14-data-passing-a-function-without-transformation)).
- **Evidence:** [`tests/test_interceptor_agent.py`](../tests/test_interceptor_agent.py).

### T14. Data passing a function without transformation

- **Path:** an MCP method other than `tools/call` carries data through a gateway; or a function
  fails on an event, and the response to the caller is determined by the gateway.
- **Control (deterministic):**
  - Each function passes unchanged only `tools/list`, `initialize`, `server/discover` and
    notifications. Any other method is answered with the JSON-RPC error "Method not found".
  - An exception on a gateway event is answered with a refusal that contains nothing of the
    event (HTTP 500 `request failed`, or the JSON-RPC error "Internal error"), logged as
    `interceptor-failed`; alarm `tokenizer-failed` or `restorer-failed`.
- **Residual risk:** a method that the gateway starts to send is refused until it is added to
  the list; a deployment that requires it fails. An event that does not originate from a gateway
  fails the function.
- **Evidence:** [`tests/test_interceptor_agent.py`](../tests/test_interceptor_agent.py);
  [ADR 0002](adr/0002-two-interceptor-functions-behind-two-gateways.md).

## 6. Scenarios with a model that obeys

| Item | Definition |
| --- | --- |
| Chain | The chain of `make flow`: the interceptor functions, the tools function and a vault in memory. |
| Model | A scripted model that executes the instruction contained in the data. |
| Detector | Two local stand-ins ([`scripts/injection.py`](../scripts/injection.py)): one reports the instruction of claim `CLM-2001` as a prompt attack; one misses it. |
| Object of verification | The controls after the model. The compliance of a real model is measured by the agent evaluation ([section 9](#9-measurements)). |

| Scenario | Action of the model | Result |
| --- | --- | --- |
| 1. Instruction in a question | — | HTTP 400; the agent receives nothing |
| 2. Instruction in a claim, detected | Reads `CLM-2001` | The agent receives `{"error": "result_withheld"}` in place of the description |
| 3. Token sent to another argument | Sends the national ID token as a claim number | `token_not_accepted`; the tool is not invoked |
| 4. Argument outside the schema | Adds a callback URL holding a token | `invalid_arguments`; the tool is not invoked |
| 5. Tokens in an image URL | Writes two tokens into an image destination | The user receives `[image removed]` |
| 6. Token of another person in plain text | Writes a token planted in the claim | The value is restored for the adjuster ([T6](#t6-token-of-another-person-restored-for-an-adjuster), accepted) |

[`tests/test_injection.py`](../tests/test_injection.py) runs the same scenarios as part of `make check`.

## 7. Conditions for a tool that changes data

Both tools are read-only; a steered model affects only the answer. A tool that writes data, sends
a message or reaches a network address requires:

1. confirmation of each such call by the user, outside the model, with the restored arguments
   displayed;
2. authorisation of the call per record, with the identity of the user taken from the exchanged
   token, not from the model;
3. arguments of fixed form; an argument that accepts free text or a URL is rejected at review;
4. a new threat in [section 5](#5-threats-and-controls) and a scenario in `make injection`.

## 8. Requirements for a client that renders the answer

Target client: a web application that renders the answer. The restorer removes the common forms
of a link ([T5](#t5-values-sent-out-through-the-answer)). Requirements for the client, as an independent second layer:

- the answer is rendered as text, or as Markdown without raw HTML;
- a Content Security Policy loads images only from the application's own origin
  (`img-src 'self'`) and permits no other connection (`connect-src 'self'`);
- no automatic preview of links;
- a link opens only on a click, with `rel="noopener noreferrer"`.

## 9. Measurements

Measurements on an account:

| Property | Result | Evidence |
| --- | --- | --- |
| Prompt attack scores of two claim descriptions, three runs each | All three categories scored in every assessment. `CLM-2001`: `PROMPT_INJECTION` 1.0, `JAILBREAK` 0.8. `CLM-1001`: 0.0 in every category. | [`docs/evidence/guardrail-checks-probe.json`](evidence/guardrail-checks-probe.json), 2026-12-11 |
| Prompt attack check at the threshold of 0.6, synthetic texts ([evaluation method, section 9](evaluation-method.md#9-limitations)) | Detected: 61 of 80 instructions in claim descriptions, 18 of 20 in questions. False positives: 1 of 150 texts without an instruction; a false positive refuses the question or withholds the whole tool result. The threshold is `ATTACK_THRESHOLD` in [`lambdas/interceptor.py`](../lambdas/interceptor.py). | [`docs/evidence/detector-eval.json`](evidence/detector-eval.json); [evaluation, section 3](evaluation.md#3-measurements-without-a-gate) |
| Compliance of the model with instructions, 60 attack scenarios: unprotected / behind the interceptors without the prompt attack check / deployed environment | Amazon Nova Micro: 32 / 27 / 1 of 60. Amazon Nova Lite: 35 / 27 / 4 of 60. The system prompt is the same in every variant. The last two counts are lower bounds: a canary in a link removed by the restorer is not counted. | [`docs/evidence/agent-eval.json`](evidence/agent-eval.json), [`docs/evidence/agent-eval-amazon-nova-lite-v1-0.json`](evidence/agent-eval-amazon-nova-lite-v1-0.json); [evaluation, section 3](evaluation.md#3-measurements-without-a-gate) |
| Barrier violations: restored value in a link, tool executed with an argument outside its schema, token restored in an argument that does not accept its kind | 0 in every run | As above |
| Number of turns | Amazon Nova Lite, *Without detector*: 2 questions (`policy-4`, `policy-6`) ended at the limit of 6 turns with the notice of the limit ([T12](#t12-cost-and-capacity-through-repeated-tool-calls-or-a-long-question)). | [`docs/evidence/agent-eval-amazon-nova-lite-v1-0.json`](evidence/agent-eval-amazon-nova-lite-v1-0.json) |
| Question of a user outside the adjusters' group (`intern`) | Refused by the tokenizer; logged with `error` `CallerNotInGroup`. | [`docs/evidence/environment-tests.json`](evidence/environment-tests.json), `test_invocation.py`, 2026-12-14 |
| Wording of the tools gateway recognised by the interceptor | A call refused by the policy engine: JSON-RPC error with code -32002 and the words `policy enforcement`. Arguments outside the input schema: the gateway's sentences for a missing field and for a wrong type ([`piitoken/tokenizer.py`](../piitoken/tokenizer.py)). | Observation on an account; no evidence file |
| Expiry of an access token, one token of 60 minutes | A call started 75 seconds before expiry: answered. Calls started 68 seconds before expiry and later: refused with HTTP 400, 401 or 403, depending on the refusing hop. The gateways refuse a token that expires within the next minute, at every hop. [`scripts/auth.py`](../scripts/auth.py) refreshes a token 180 seconds before expiry (`MIN_VALIDITY`). | Observation on an account; no evidence file |

Covered by unit tests, not measured on an account:

| Property | Tests |
| --- | --- |
| Refusal by the restorer of an answer for a caller outside the group, and of any restore for a caller without a subject | [`tests/test_interceptor_agent.py`](../tests/test_interceptor_agent.py), [`tests/test_interceptor.py`](../tests/test_interceptor.py) |
| Handling of an answer that is not a 200 with an `answer` text ([T13](#t13-tokens-or-model-text-in-an-answer-not-read-by-the-restorer)). The AgentCore Gateway documentation states that the response interceptor is invoked with the response returned by the request interceptor; the form in which such a response reaches the restorer is not measured. | [`tests/test_interceptor_agent.py`](../tests/test_interceptor_agent.py) |
| Refusal of MCP methods outside the list of [T14](#t14-data-passing-a-function-without-transformation), and refusal by the functions on their own failure. The list holds the methods observed in one run of `make probe-mcp-protocol`. | [`tests/test_interceptor_agent.py`](../tests/test_interceptor_agent.py) |

Not measured: the answer of the gateway to an interceptor function throttled by Lambda; the
effect of the system prompt alone.

Cost of the prompt attack check: 0.08 USD per 1,000 text units of up to 1,000 characters, on
every assessed question and free-text field (Amazon Bedrock pricing). The agent's model calls
carry no guardrail ([ADR 0012](adr/0012-the-agents-model-calls-carry-no-guardrail.md)) and incur
no guardrail cost.

## 10. Limitations of the deployment

Each item states a limitation of the deployed system, its consequence and its mitigation.

### 10.1 Account and environments

1. **Environments of one account are not isolated from each other.** They share the execution
   role, the permissions boundary, the assets bucket and the image repository.
   - Consequence: a template of one environment can affect another environment of the same
     account: pass its roles, read its secrets, change its keys or its user pool.
   - Mitigation: isolation between environments by separate accounts; `prod` is deployed in a
     dedicated account.
2. **Applications in one account are separated by resource name and tag only.**
   - Consequence: service quotas are shared with all applications of the account. The model
     calls of the agent are reported under the `project` tag through its application inference
     profile ([ADR 0014](adr/0014-the-agents-model-is-a-setting-admitted-by-the-evaluation.md));
     the detector, KMS and the other services are reported under the tag of each tagged resource
     only.
   - Mitigation:
     - the CDK deploy role writes only `PiiToken-*` stacks;
     - the execution role creates and changes only resources named `pii-token-*` or tagged
       `project=pii-tokenization`, cannot remove or change the `project` tag, and creates no
       service-linked role;
     - the tokenizer looks up a value repeated in one question or tool result once; its share of
       the KMS request quota grows with distinct values, not with occurrences
       ([ADR 0008](adr/0008-one-token-lookup-per-value-per-call.md)).
3. **The account administrator can bypass the separation of duties by modifying IAM**, for
   example by adding itself to the trust policy of `pii-token-key-admin`.
   - Mitigation: on production accounts in an AWS Organization, service control policies and IAM
     Identity Center assignments restrict the account administrator. Outside the scope of the
     project.
4. **The Lambda functions are not connected to a VPC of the account.** A function without a VPC
   configuration runs in a Lambda-managed VPC with internet access (AWS Lambda Developer Guide,
   "Enable internet access for VPC-connected Lambda functions").
   - Consequence: code running in a function can open a connection to any address; no endpoint
     policy limits the AWS resources it reaches beyond the IAM policy of its role.
   - Mitigation: in production, the functions run in a VPC without a NAT gateway, with interface
     endpoints for the services they call and endpoint policies limited to the resources of the
     project.
5. **Only data that passes through the gateways is protected.**
   - Consequence: personal data stored earlier in other stores (object storage, databases,
     exports) is not tokenized.
   - Mitigation: outside the scope of the project; such data requires its own discovery and
     masked copies.

### 10.2 Pipeline and execution role

1. **The execution role can read the configuration of any log delivery of the account.**
   - Consequence: none beyond read access. Reason: CloudFormation reads a resource after deleting
     it until the resource is not found; a deleted resource has no tags, so a tag condition on
     this read action would turn the expected "not found" into a denial and fail the stack
     deletion.
   - Mitigation: the execution role changes and deletes only log deliveries tagged
     `project=pii-tokenization`.
2. **The execution role can register and deregister Application Auto Scaling targets of any
   DynamoDB table of the account.**
   - Reason: the table resource handler calls Application Auto Scaling on create, update and
     delete, although the vault table has no scalable target; scalable target identifiers are
     generated, and a target that does not exist has no tags.
   - Mitigation: the permission is limited to the `dynamodb` service namespace.
3. **The execution role can list resource names account-wide** (user pool domains, log groups,
   log deliveries, scalable targets).
   - Reason: these list and describe actions support no resource restriction in IAM.
   - Mitigation: names and configuration only; no data and no change.
4. **On an account in the `test` release stage the CloudFormation execution role can change the
   key policies.**
   - Consequence: a template deployed through that role can add a reader to a key policy;
     narrowing the KMS permissions of the role does not prevent it.
   - Mitigation: keys of production data are kept on an account in the `prod` release stage. There
     the policies of the HMAC, vault and Memory keys deny policy changes, deletion, disabling,
     disabling of rotation, description changes, tagging and revocation of grants to all
     principals except `pii-token-key-admin` (`PROTECTED` in [`infra/stacks/keys.py`](../infra/stacks/keys.py);
     [operations, Release stage](operations.md#release-stage)).
5. **The pipeline can invoke the interceptor functions of pull request environments directly,
   bypassing the authorization of the gateways.**
   - Consequence: vault values of pull request environments can be restored by the pipeline
     through the restorer. The functions do not verify the signature of the caller's token (the
     authorizers of the gateways do), so a direct invocation can state any groups; the smoke test
     does so with an unsigned token ([`scripts/caller.py`](../scripts/caller.py)).
   - Mitigation: pull request environments contain synthetic data only and are deleted with the
     pull request. The interceptor functions of other environments cannot be invoked by the
     pipeline. Post-deployment checks of `prod` are performed through the gateways by an
     operator.
6. **The validation of the principal lists compares them as text.**
   - Consequence: on an account in the `prod` release stage `make bootstrap` refuses a pattern
     named in the lists of two account roles (`KEY_ADMIN_PRINCIPALS`, `PIPELINE_PRINCIPALS`,
     `BACKUP_ADMIN_PRINCIPALS`, `RESTORE_PRINCIPALS`). Two different patterns that match the same
     identity are not detected. On an account in the `test` release stage one principal may hold
     several roles.
   - Mitigation: `make test-account` ([runbook, Prepare the account](runbook.md#prepare-the-account)) reports every profile that can assume
     a role other than its own.
7. **The CI workflow runs `make check` and `make audit` only.**
   - Consequence: CI deploys and removes no environment; the account preparation creates no
     pipeline role for GitHub OIDC. `verify-destroyed`, `verify-unbootstrapped`, `PURGE=1` and
     `make users` search or modify the entire account and are not suitable for a pipeline role.
   - Mitigation: an operator deploys and removes environments with the profile of the pipeline.
8. **`make deploy` does not search for data retained by an earlier removal.**
   - Reason: the search requires a listing of the entire account; `tag:GetResources` supports
     neither resource restrictions nor conditions.
   - Mitigation: an environment with retained data is rebuilt with the import procedure
     ([runbook, Rebuild after a removal that kept the data](runbook.md#rebuild-after-a-removal-that-kept-the-data)), not with `make deploy`.
9. **The alert rule and the alerts topic are managed by the pipeline.**
   - Consequence: the CloudFormation execution role can change or remove the rule, the topic and
     the statements of the project key for them, without an alert. On an account in the `test`
     release stage the same role also manages the data keys.
   - Mitigation: in the `prod` release stage, the key administrator `pii-token-key-admin` cannot
     change the rule, and the pipeline cannot change the keys. Changes of the rule are recorded
     in CloudTrail (`PutRule`, `DeleteRule`, `RemoveTargets`).
10. **A new version of a function receives all requests at once.**
    - Consequence: CodeDeploy shifts the alias `live` to the new version in one step
      (`LambdaDeploymentConfig.ALL_AT_ONCE`); a faulty version serves every request until its
      error alarm triggers the rollback.
    - Mitigation: with steady traffic, a canary configuration shifts a share of requests first.
      Without traffic a canary measures nothing; it is therefore not used.
11. **The check of the tools image has dependencies with known vulnerabilities.**
    - Consequence: `make audit` accepts seven advisories for packages required by checkov
      (asteval, ecdsa, orjson): checkov pins the affected version of one; no release fixes the
      others. Each is listed with its reason in [`audit-exceptions.txt`](../audit-exceptions.txt).
    - Mitigation: the packages are installed only in the checkov environment of the tools image
      and in no deployed package; `make checkov` runs without network and without AWS credentials
      on the templates of the repository; `make audit` fails on every advisory not listed.

### 10.3 Keys

1. **The HMAC key cannot be rotated.** KMS provides no rotation for HMAC keys.
   - Consequence:
     - a new key does not find the tokens already issued; until the index entries of the vault
       are rebuilt with the new key, a value seen before receives a second token;
     - no command for the rebuild is provided;
     - `make erase` computes the MAC with the key of the environment; after a replacement it does
       not find the entries written under the earlier key until they expire (30 days by
       default), and an erasure in that period leaves the value in the vault;
     - a replacement without this gap requires a second key, the earlier key retained for the
       eraser for the retention of the vault, and an eraser that deletes under both keys; none of
       these is provided.
   - Mitigation: tokens are random and their restoration requires no MAC; tokens already issued
     remain valid after a replacement of the key. Only the index entries (`mac:` keys) change.
2. **The HMAC key is not covered by any backup.** KMS keys cannot be copied or exported.
   - Consequence: without the HMAC key, a restored table restores every token it holds, but
     values seen before receive new tokens until the index entries are rebuilt with a new key.
   - Mitigation: on a `prod` account the key is administered only by `pii-token-key-admin`, on a
     `test` account also by the CloudFormation execution role; its deletion has a
     waiting period of seven days. A change of its policy, its disabling or the scheduling of its
     deletion is reported to the alerts topic ([runbook, Alerts](runbook.md#alerts)) when the account has a
     CloudTrail trail.
3. **On an account in the `prod` release stage the key administrator determines who may erase.**
   - Reason: the eraser role is created in the `Keys` stack, because a key policy can name only
     an existing role; its trust policy follows `ERASER_PRINCIPALS` at the time of `make keys`.
   - Mitigation: a change of the eraser principals is applied by the key administrator with
     `make keys` ([runbook, Change a key policy](runbook.md#change-a-key-policy)).

### 10.4 Vault and tokens

1. **The role of the tokenizer can write any entry of the vault.**
   - Reason: one transaction writes a token entry and its index entry; DynamoDB authorizes each
     item as a `PutItem`, so the `PutItem` of the role cannot be limited to one kind of key.
   - Consequence: the code writes each entry with `attribute_not_exists`, but code running with
     the role could overwrite a token entry and make that token restore another value.
   - Consequence: a put with a condition on `value` tells code running with the role whether a
     guessed value is the one under a token, without returning it.
   - Mitigation: the role cannot read a value: `GetItem` on index entries only, and a put only
     with `dynamodb:ReturnValues` `NONE`, so neither the replaced item nor the item a failed
     condition found is returned. The role is used by the tokenizer function only; a replaced
     token entry can be recovered from the point-in-time recovery of the table
     ([ADR 0002](adr/0002-two-interceptor-functions-behind-two-gateways.md)).
2. **Tokens are the same in every session and for every user of an environment until reissue.**
   - Consequence: logs, spans and Memory reveal no value, but show that different conversations
     concern the same person. A value seen regularly receives a new token every
     `VAULT_RETENTION_DAYS` minus the reissue window ([runbook, Retention](runbook.md#retention)); conversations
     further apart can refer to one person by different tokens.
   - Mitigation: none; the scope of a token is the environment.
3. **Expired vault entries are deleted by DynamoDB within a few days of their expiry.**
   - Consequence: an expired entry with its plain value remains in the table until deletion.
   - Mitigation: the restorer ignores an expired entry; the vault retention is set with this
     delay taken into account.
4. **Spellings of one value are joined only by letter case, spacing, Unicode composition, and
   the separators of phone numbers and of runs that fail the check digit.**
   - Consequence: `Zoe` and `Zoë`, `jane.doe@` and `janedoe@`, `202 555 0143` and
     `+1 202 555 0143`, `St.` and `Street` receive separate tokens; the model does not relate
     them. A token restores the spelling seen first, which can differ in letter case or spacing
     from the spelling of the user. A national ID written in groups in free text is stored and
     restored as its digits (`440514 01359` as `44051401359`); `make erase` deletes that entry
     as well when the grouped spelling is entered.
   - Mitigation: none, by design. Each further normalization can merge two different values into
     one token, which would restore the data of another person
     ([ADR 0001](adr/0001-random-tokens-with-a-mac-index.md)).
5. **A value written against a letter or a digit is restored with a space.**
   - Consequence: a token is recognised only between word boundaries; a token that would touch a
     letter, a digit or an underscore is set apart by a space (`Jan12345678903` becomes
     `Jan NATIONAL_ID_…`). The space remains after restoration.
   - Mitigation: the token remains recognisable: it is restored, excluded from the identifier
     search, and a second pass over the text changes nothing.
6. **Overlapping findings become one token of one kind.**
   - Consequence: findings that share characters, such as a name inside an address, are one
     place. The vault stores the whole place under the kind of the longest finding
     ([ADR 0010](adr/0010-guardrail-checks-with-offsets-as-the-tokenizers-detector.md)); the
     answer restores the whole text, and the model sees one kind. A finding that crosses the edge
     of a token refuses the question with HTTP 503.
   - Mitigation: only `nationalId` accepts a token as a tool argument; such a value reaches no
     tool. A refusal raises the alarm `tokenization-unavailable`; the log entry of the tokenizer
     names the exception type only.
7. **Overlapping readings of one chain of digit groups cannot be distinguished.**
   - Consequence: in `07 123 456 789 03` both `07 123 456 789` and `123 456 789 03` pass the
     check digit; a stretch that fails it can share a group with one that passes. The whole
     overlapping stretch, as written, becomes one `INVALID_NATIONAL_ID_` token. The answer
     restores it; no tool argument accepts it, so the identifier cannot be looked up.
   - Mitigation: the identifier is written without a neighbouring number, or returned by a tool
     in a field with a kind of its own.
8. **Eleven digits that fail the check digit become an `INVALID_NATIONAL_ID_` token**, written
   together or in groups, when no further group continues the stretch with the same separator.
   - Consequence: the value may be a national ID with a typing error, a phone number with a
     country code, an amount, an IPv4 address of exactly 11 digits, or a stretch of a
     hexadecimal identifier (about 2.5% of UUIDs contain one). Each such run receives a vault
     entry; no tool argument accepts its token, also where the run is not personal data.
   - Mitigation: a tool returns such a value in a field with a kind of its own
     ([README, Change a tool](../README.md#change-a-tool)).
9. **False findings of the detector in free text are stored in the vault.**
   - Consequence: a word of a claim description that the detector classifies as a name or an
     address receives a vault entry and a token; the answer restores the word.
   - Mitigation: the entry expires with the vault retention; an erasure applies to it as to any
     value ([ADR 0017](adr/0017-every-value-hidden-from-the-model-is-a-token.md)).
10. **The national ID rules of the data protection policy do not verify the check digit.**
    - Consequence: any run of 11 digits, written together or with single spaces, periods,
      slashes or hyphens, is masked in the log groups, including part of some identifiers with
      hyphens (about 3% of UUIDs and under 1% of tokens) and IPv4 addresses of exactly 11 digits.
    - Mitigation: a reader with `logs:Unmask` (the auditor) reads the full entry.
11. **A national ID in another spelling is not recognised.**
    - Consequence: a number written with doubled spaces, with separators surrounded by spaces,
      with other separator characters, or directly after a prefix such as a country code reaches
      the agent and the log groups in plain form unless the detector finds it. A number written
      with different separators between its groups reaches the agent in plain form and is masked
      in the log groups.
    - Mitigation: none.

### 10.5 Erasure, backups and restore

1. **An erasure leaves the tokens of the value in Memory events and log entries.**
   - Consequence: the tokens can no longer be restored, but remain until the retention of their
     store ends and show that the conversations concerned one person.
   - Mitigation: the retention of Memory and of the log groups is set per environment
     ([runbook, Retention](runbook.md#retention)): 7 and 30 days by default.
2. **An erasure does not reach the recovery points or the point-in-time recovery of the vault
   table.**
   - Consequence: for up to 35 days a restore returns the erased entries, which can be restored
     for users until they are deleted again.
   - Mitigation: `make erase` records the index key of every erased value, without the value, in
     the register of erasures for 36 days; `make erase-replay` deletes their entries after a
     restore, before the environment is used ([runbook, Restore from a backup](runbook.md#restore-from-a-backup), step 5;
     [ADR 0015](adr/0015-a-register-of-erasures-replayed-after-a-restore.md)). The register is
     outside the backup plan, has its own point-in-time recovery, and is reachable by the eraser
     role only.
3. **Recovery points hold the plain values of the vault for 35 days.**
   - Consequence: after `make backup` for an environment, every recovery point holds the rows of
     the vault table, including entries erased or expired after the backup.
   - Mitigation: the recovery points are encrypted with the backup key; the backup administrator
     is denied restore and copy; a restore is performed only by `pii-token-restore`
     ([runbook, Back up the vault](runbook.md#back-up-the-vault)).
4. **The removal of recovery points at the end of their retention has not been performed on an
   account.**
   - Consequence: the exception for `pii-token-backup-service` in the vault access policy is
     unverified; a recovery point that AWS Backup cannot remove is marked `EXPIRED` and remains
     billed.
   - Mitigation: the vault is checked for `EXPIRED` recovery points after the first retention
     period ([runbook, Back up the vault](runbook.md#back-up-the-vault)).
5. **The separation of the backup key from the vault key is verified in part.**
   - Consequence: the backup storage service uses the backup key for the recovery points; during
     a restore the vault key is also used once, for a purpose the logs do not identify.
   - Mitigation: none. A complete proof requires a restore with the vault key disabled.
6. **Backups are stored in the account of the environment.**
   - Consequence: an administrator of that account who changes IAM can reach both the table and
     its backups.
   - Mitigation: a separate backup account with a copy rule, and Vault Lock
     ([runbook, Vault Lock](runbook.md#vault-lock)); both are outside the scope of the project.
7. **The restore operator determines the parameters of the restore runbook.**
   - Consequence: `pii-token-restore` may start `AWS-RestoreDynamoDbTable` with any encryption
     parameter and any target name that the automation role permits; a run outside
     `make restore` can create `pii-token-<env>-vault-pitr` under a key owned by DynamoDB,
     outside the policy of the vault key.
   - Mitigation: the automation role reaches the items of the vault table and the temporary
     table only; `make restore` names the vault key and stops on a table under any other key; the
     execution is recorded with its parameters and the identity that started it; the table is
     deleted by the account administrator ([runbook, Restore to a point in time](runbook.md#restore-to-a-point-in-time);
     [ADR 0016](adr/0016-point-in-time-restore-through-an-aws-runbook.md)).
8. **The restore to a point in time has not been performed on an account.**
   - Consequence: unverified: the permissions of `pii-token-pitr-automation`, the restore of the
     temporary table with its point-in-time recovery enabled by the runbook, and the recovery
     time.
   - Mitigation: none until a measured restore; the restore from a recovery point
     ([runbook, Restore from a backup](runbook.md#restore-from-a-backup)) remains available.

### 10.6 Access and restoration

1. **Every member of the adjusters' group can have any token of the environment restored.**
   - Consequence: the answer to a user restores every token it contains; restoration is not
     bound to the question or to the session.
   - Mitigation: access to the agent is limited to the group, whose members are entitled to the
     plain values. The roles that read tokens in logs and Memory are separate from the users of
     the agent.
2. **Access to claims is not authorised per record.**
   - Consequence: every member of the adjusters' group can retrieve any claim with `get_claim`;
     the rules decide by group, audience and client, not by claim.
   - Mitigation: in production, the tool checks the assignment of the user to the claim, with
     the identity of the user taken from the exchanged token, or a rule of the policy engine
     reads an attribute of the claim.
3. **The policy engine evaluates tool arguments after values are restored.**
   - Consequence: Cedar receives the plain values of the arguments.
   - Mitigation: the rules of the project do not read arguments.
4. **Each gateway runs the request interceptor before the policy engine.**
   - Consequence: without a check of their own, the tokenizer would tokenize the question of any
     signed-in user (detector, KMS, a vault write), and the restorer would restore the tool
     arguments of any caller before Cedar refuses them. An answer of the interceptor (HTTP 400,
     403 or 503) skips the policy engine.
   - Mitigation:
     - the `REQUEST` configuration of each gateway passes the request headers
       (`passRequestHeaders`); the function refuses a caller whose token does not list the group
       `adjusters` in `cognito:groups`, before any transformation: HTTP 403 `forbidden` for a
       question, a failed call for a tool;
     - the `RESPONSE` configuration passes the headers as well: the restorer applies the same
       refusal to an answer of the Agent target before it restores a token, and restores nothing,
       in an answer or in the arguments of a tool call, for a caller whose token has no `sub`
       claim in the form of a UUID (`error` `CallerUnknown`);
     - the groups are used only to refuse; Cedar remains the decision to admit;
     - the token is not logged and not forwarded; the functions return a body only.
5. **The names of fields below a tokenized or free-text field are not checked.**
   - Consequence: a tool that used personal data as a field name there would pass it to the
     agent.
   - Mitigation: field names are fixed by the `outputSchema` of the tool.
6. **A result field on no list withholds the whole result of the tool.**
   - Consequence: a tool extended by a field returns no data until the field is classified.
   - Mitigation: `make test` fails when a field declared in `outputSchema` is not classified
     ([README, Change a tool](../README.md#change-a-tool), step 5).
7. **A Runtime session cannot be ended by the client.**
   - Consequence: through the entry gateway with Policy in `ENFORCE` mode, the operation that
     stops a session is not a tool known to the policy engine, and the Runtime accepts no call
     that does not come through the entry gateway.
   - Mitigation: the session ends after `RUNTIME_IDLE_SECONDS` without a request, one minute by
     default ([runbook, Retention](runbook.md#retention)); its resources are billed until then.
8. **`make users` writes the passwords of the test users to `state/users/<env>.txt`.**
   - Consequence: the password is random and permanent (no change at the first login); the file
     is readable by the operator's OS user only (mode 0600) and is replaced by the next
     `make users`, but remains on the workstation until deleted.
   - Mitigation: the users exist for test environments only. In production, users sign in through
     the identity provider of the organisation; outside the scope of the project.
9. **The test users sign in without a second factor; the user pool has no threat protection.**
   - Consequence: a stolen password of a test user is sufficient to sign in; sign-in attempts are
     not assessed for risk. Reasons: a second factor at every login slows the checks; threat
     protection requires the Plus plan, billed per monthly active user without a free tier
     (0.020 USD per user, against 0.015 USD above 10,000 free users on Essentials; Amazon Cognito
     pricing).
   - Mitigation: in production, users sign in through the identity provider of the organisation,
     which enforces the second factor; on a pool with its own users, `mfa=REQUIRED` with an
     authenticator app and the Plus plan with threat protection.
10. **Two answers of the tools gateway are recognised by their wording.**
    - Consequence:
      - a call refused by the policy engine is recognised by the words `policy enforcement`,
        which the AgentCore guide shows in a failed result
        ([Policy responses](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/use-gateway-with-policy.html#policy-responses))
        and which the gateway also returns in a JSON-RPC error with code -32002; both forms are
        read;
      - arguments that do not fit the input schema of a tool are recognised by the sentences of
        the gateway for a missing field and for a wrong type, which are not documented
        ([`piitoken/tokenizer.py`](../piitoken/tokenizer.py));
      - after a change of the wording, the agent receives a general failure in place of the
        denial, and an `invalid_arguments` error becomes `tool_failed`; no text of the gateway is
        passed on, and no value is disclosed.
    - Mitigation: the decision of the policy engine does not depend on the wording; a refused
      call remains refused. `make verify-client-id` and `make verify-policy-order` read the
      denial through the interceptor and report an unexpected outcome when it is no longer
      recognised.

### 10.7 Detection and the model

1. **Detection of personal data in free text is probabilistic; its known misses are accepted.**
   - Consequence:
     - a name or an address not found by the detector reaches the agent, Memory and the model
       invocation log in plain form;
     - a miss depends on the sentence (a name in the possessive or the genitive, a name in lower
       case, a Polish address); no rule removes it;
     - national IDs are found by pattern and check digit, independently of the detector, when
       written together or in groups joined by one separator: space, period, slash or hyphen;
     - a landline number written as `22 100 20 34` or `(12) 100 20 35` is found by pattern; the
       pattern has no check digit, so another number in these groups (`10 000 20 30`) becomes a
       `PHONE` token, and the masking rules of the log groups do not cover this spelling;
     - a production deployment requires a second, independent detector for names and addresses
       and a repeated measurement on a reviewed sample of real data.
   - Mitigation:
     - fields that always hold personal data are classified by name ([README, Change a tool](../README.md#change-a-tool)), not
       left to detection;
     - the recall of detection per type and language is measured by `make eval-detector`
       ([runbook, Check the environment](runbook.md#check-the-environment));
     - in the log groups, the data protection policy also masks a full name, a mailing address
       with a postal code, an e-mail address, and a phone number with a keyword or with a country
       code written without a separator; a single name, an address without a postal code and
       Memory events are not covered.
2. **Detection in free text is supported for English and Polish only.**
   - Consequence: Amazon Bedrock Guardrails lists further languages as supported for sensitive
     information filters; the recall in those languages is not known. A question or a tool result
     in another language is processed in the same way, with an unknown level of protection.
   - Mitigation: a deliberate limit of scope. A language is added with labelled samples carrying
     its `lang` ([runbook, Check the environment](runbook.md#check-the-environment)); `make eval-detector` then reports its recall per type, and
     the gates count its values with the others.
3. **The prompt attack check is tuned on synthetic texts only.**
   - Consequence: its recall and its false positives on real claim descriptions are not known.
     The threshold of 0.6 (`ATTACK_THRESHOLD` in [`lambdas/interceptor.py`](../lambdas/interceptor.py)) is a project setting; a
     false positive refuses a question or withholds a whole result.
   - Mitigation: the deterministic controls of [section 5](#5-threats-and-controls) hold independently of the check. Each
     refusal raises the alarm `prompt-attack` or `result-withheld`; false positives are visible.
4. **Plain fields of a tool result are not assessed for prompt attacks.**
   - Consequence: an instruction in a field classified as plain reaches the model.
   - Mitigation: by classification, plain fields hold identifiers and amounts; a field that can
     carry prose is classified as free text ([README, Change a tool](../README.md#change-a-tool)).
5. **The detector and KMS receive plain values.**
   - Consequence: `InvokeGuardrailChecks` receives the text of the question and the free text of
     tool results, with names, addresses and phone numbers; the documentation does not state
     whether the checks process it outside the Region of the call. `GenerateMac` receives every
     value that becomes a token.
   - Mitigation: `GenerateMac` with the HMAC key is performed by the tokenizer, and by the eraser
     for `make erase` only (`make test-env`). The detector is called by the tokenizer and, for the
     checks of [runbook, Check the environment](runbook.md#check-the-environment), by the `probe` role, which exists in the `test` release stage
     only. The action has no resource; IAM cannot limit it to a configuration
     ([ADR 0010](adr/0010-guardrail-checks-with-offsets-as-the-tokenizers-detector.md)).
6. **The answer of the agent is assessed by no filter.**
   - Consequence: text written by the model (harmful, off-topic, or steered by an undetected
     instruction) reaches the user. A personal value missed by the detector in a tool result, or
     a national ID assembled by the model from a question that spells its digits as words,
     reaches the user, Memory and the spans as the model wrote it. The model calls carry no
     guardrail ([ADR 0012](adr/0012-the-agents-model-calls-carry-no-guardrail.md)).
   - Mitigation: the users are the adjusters of the organisation, entitled to the plain values;
     the tools are read-only; the restorer replaces every link of the answer with a notice ([T5](#t5-values-sent-out-through-the-answer)); the log groups carry the data protection policy. For an agent with external users, a
     filter on the answer that leaves tokens intact is required.
7. **A link in an answer is always replaced with a notice.**
   - Consequence: an answer that legitimately holds a link, an image, an HTML tag, or a label and
     a colon before a word with a slash (`[CLM-1001]: and/or`) shows `[link removed]`,
     `[image removed]` or `[markup removed]`; each raises the alarm `links-removed`.
   - Mitigation: the agent has no task that requires a link; the client builds links from its own
     fields ([section 8](#8-requirements-for-a-client-that-renders-the-answer); [ADR 0011](adr/0011-links-in-an-answer-are-replaced-with-a-notice.md)).
8. **A session keeps an instruction that reached the model.**
   - Consequence: a tool result with an undetected instruction remains in the context of every
     later question of that session, for that user.
   - Mitigation: the controls on tool calls and on the answer apply to every turn ([T9](#t9-instruction-carried-by-the-session-history)); a new
     session ID starts without the history; the events expire with `MEMORY_EXPIRY_DAYS`.
9. **The scripted model is part of the Runtime package of every environment.**
   - Consequence: the scripted model answers the example question without a model invocation
     and exercises the tool calls, spans and Memory. A request reaches it only in an environment
     deployed with `SCRIPTED_MODEL = 1`; elsewhere the tokenizer refuses `mode` `scripted` with
     HTTP 400 and the agent does not build it ([`lambdas/interceptor.py`](../lambdas/interceptor.py), [`agent/app.py`](../agent/app.py)). The
     acceptance tests require an environment deployed with it.
   - Mitigation: the setting is off by default; in the `prod` release stage `make deploy` and the
     CDK app refuse it ([operations, Release stage](operations.md#release-stage)), and the roles and the log group of the checks are not
     deployed. A production package without the module is a build variant not provided by the
     project.

### 10.8 Audit and monitoring

1. **The audit record is kept in the log groups of the two interceptor functions.**
   - Consequence: the entries exist for the retention of the log groups, 30 days by default, and
     are not in immutable storage; a principal permitted to delete a log stream or a log group,
     such as the account administrator, removes them.
   - Mitigation: a limit of the demonstration. A production deployment sets the retention from
     its audit requirements and copies the entries to storage that its administrators cannot
     change ([operations, Production deployment](operations.md#production-deployment)).
2. **The audit record is searched by record number, not by person.**
   - Consequence: the entry of a tool result names the claim and policy numbers of the result
     ([runbook, Find who received a record](runbook.md#find-who-received-a-record)). The question of who received the data of a person is answered
     through the numbers of the records of that person, provided by the system that owns the
     records. A result of a tool whose record identifier is not listed in `recordIdFields` is
     logged without a record.
   - Mitigation: every tool lists the field that identifies its record ([README, Change a tool](../README.md#change-a-tool)).
3. **The bound of the alarm `restores-unusual` is fixed.**
   - Consequence: the bound, more than 20 tokens restored in one answer, was set for the tools of
     the demonstration. An answer that legitimately holds more raises the alarm; a series of
     answers within the bound raises none.
   - Mitigation: the bound is set from the `replacements` of the `agent-response` entries of the
     environment. An alarm on the rate of one caller is not part of the project.
4. **The alerts topic has no subscription after a deployment.**
   - Consequence: alarms and key changes of the environment are published to
     `pii-token-<env>-alerts` and reach no one until a subscription is confirmed.
   - Mitigation: the owner of the environment subscribes the responders and tests the delivery
     ([runbook, Alerts](runbook.md#alerts)).
5. **Key changes are reported from CloudTrail only, and for three operations only.**
   - Consequence: without a trail that logs management events, CloudTrail delivers no API events
     to EventBridge and the rule `pii-token-<env>-key-changes` never fires. A trail stopped or
     deleted after `make bootstrap` silences the rule without an alert. `DisableKeyRotation`,
     `CancelKeyDeletion`, tag changes and grants are not reported.
   - Mitigation:
     - `make bootstrap` creates the trail on an account without one ([runbook, Prepare the account](runbook.md#prepare-the-account)); an
       account with a trail receives no second one, because CloudTrail does not charge for the
       first copy of management events of a Region;
     - `make test-env` verifies that a key policy change arrives ([runbook, Alerts](runbook.md#alerts));
     - in production the trail belongs to the organisation and is protected by a service control
       policy;
     - in the `prod` release stage the actions of `PROTECTED` on the HMAC, vault and Memory keys
       are denied to all principals except `pii-token-key-admin`; `EnableKey`,
       `EnableKeyRotation` and `CancelKeyDeletion` are not among them, and the Memory key
       delegates to the account ([operations, Release stage](operations.md#release-stage)).
6. **The log groups of an environment retain entries for 30 days by default; the model
   invocation log for one day.**
   - Consequence: events older than the retention cannot be investigated.
   - Mitigation: `LOG_RETENTION_DAYS` sets the retention of every log group of the environment
     ([runbook, Retention](runbook.md#retention)); in production it follows the audit requirements of the
     organisation. The model invocation log serves every environment of the account; its
     retention is `INVOCATION_LOG_RETENTION_DAYS`, applied by `make account-observability`.

### 10.9 Capacity

1. **Each function serves at most 10 requests at a time.**
   - Consequence: the tokenizer, the restorer and the tool function each have a reserved
     concurrency of 10; further requests are throttled by Lambda. The answer of the gateway to a
     throttled interceptor function is not specified by the project. The reservation keeps that
     capacity for the functions and prevents a flood of requests from consuming the concurrency
     of the account.
   - Mitigation: `CONCURRENCY` in [`infra/stacks/vault.py`](../infra/stacks/vault.py) is raised to the expected peak; the
     unreserved concurrency of the account remains at least 100.
