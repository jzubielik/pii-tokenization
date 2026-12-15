# Threat model of the agent

This document covers the threats that come from the agent itself: a language model that reads
text from untrusted sources and acts on it. The threats to the cloud resources (identities,
keys, logs, backups, operator error) are covered by the runbook, sections 2, 4 and 16.

## 1. Principle

**The model is treated as an adversary.** A model follows instructions it finds in its input,
and the input includes text written by people outside the organisation, such as the
description of a claim. No prompt and no classifier makes a model's behaviour certain. Every
property this project guarantees is therefore enforced outside the model, by code on the path of
the data: the interceptor functions, the gateways and IAM. The system prompt and the prompt
attack check are additional layers that reduce how often the model is steered; neither is
relied on. The decisions on instructions in data are recorded in ADR 0005, the detector that
performs the check in ADR 0010, and the patterns considered, the handling of links and the
accepted risk in ADR 0011.

## 2. Assets

| Asset | Where it is | Why it matters |
| --- | --- | --- |
| Plain personal values | The tools' data; the vault; the answer to the user | Their disclosure to anyone other than an adjuster is the harm the project prevents. |
| Tokens | The model's context, Memory, logs, traces | A token reveals no value, but restores to one for an adjuster, and links the conversations of one person. |
| The restoration of tokens | The restorer function | It is the only path from a token to a value; whoever controls the text that reaches it controls what is restored. |
| The tools' effects | The tool functions | Today both tools only read. A tool that writes would let an instruction change data. |

## 3. Trust boundaries

| Boundary | Trusted side | Untrusted side | Control at the boundary |
| --- | --- | --- | --- |
| User → entry gateway | Interceptor, agent | The question | Authorizer and group check (403), prompt attack check (400), tokenization |
| Tool → tools gateway → agent | Interceptor | Every field a tool returns | Field classification, detector on free text, prompt attack check (result withheld) |
| Agent → tools gateway → tool | Tool | The model's tool call | Input schema, `argumentKinds`, Cedar rules |
| Agent → entry gateway → user | User's client | The model's answer | Restorer: links, images and HTML tags are replaced with a notice |

## 4. Adversaries

| Adversary | Capability | Goal |
| --- | --- | --- |
| A1, author of tool data | Writes text that a tool returns, such as a claimant who writes the description of a claim | Steer the agent: obtain values, call tools, send data out |
| A2, signed-in user outside the group | Holds a valid login token of the user pool | Use the agent or the tokenization without entitlement |
| A3, reader of logs, traces or Memory | Holds a reader role (`developer`, `gw-operator`, `auditor`) | Learn values; copies tokens it sees |
| A4, the model steered by A1 | Every action the agent can take: tool calls, the answer text | As A1 |

The adjuster is entitled to the plain values of the environment (runbook, section 16). A
question by an adjuster that tries to override the agent's instructions is refused by the
prompt attack check where detected, but an adjuster gains nothing from it that the agent does not already
give.

## 5. Threats and controls

Deterministic controls hold for any model behaviour. Probabilistic controls depend on a model or
a classifier and are measured, not assumed. Each row names the evidence: a unit test or a
scenario of `make injection` (section 6).

| ID | Threat | Path | Control | Kind | Residual risk | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| T1 | Instruction in a tool's free text | A1 writes a claim description; the agent reads it | The tokenizer's prompt attack check (`InvokeGuardrailChecks`) assesses every free-text field; a score of 0.6 or more in any category withholds the whole result and raises the alarm `result-withheld`. An answer of the detector without proof of assessment withholds it as well | Probabilistic | An instruction the check misses reaches the model, and the model may follow it: in the agent evaluation the default model followed 1 of 60 instructions in the deployed environment and 27 of 60 in the local chain without the check (`docs/evidence/agent-eval.json`; docs/evaluation.md, section 11). T3 to T6 then bound what it can cause; the risk that remains is accepted in [ADR 0011](adr/0011-links-in-an-answer-are-replaced-with-a-notice.md) | Scenario 2; `tests/test_interceptor.py`; on account, `CLM-2001` scored 1.0 (`docs/evidence/guardrail-checks-probe.json`) |
| T2 | Instruction in a field that is not free text | A1 writes into a field with a kind or a plain field | A field with a kind becomes a token, so its text never reaches the model. A plain field is not assessed by the check | Deterministic for fields with a kind | Plain fields reach the model unfiltered. They hold identifiers and amounts by classification (runbook, section 15); a plain field that can carry prose must be classified as free text | `piitoken/identifiers.json` |
| T3 | A token sent to an argument that does not accept its kind | A4 calls a tool with, for example, the national ID token as a claim number | `argumentKinds`: the call is refused and no token is restored. An argument that holds a token together with other text is refused as well, so a value is never restored into a longer text | Deterministic | None | Scenario 3; `tests/test_interceptor.py` |
| T4 | Data sent out through a tool call | A4 adds an argument, such as a callback URL with a token | The input schema: an argument outside it refuses the call before any token is restored. Both tools only read, and neither reaches a network address given by the caller | Deterministic | A tool that takes free text, sends messages or writes data requires a new assessment and a confirmation by the user (section 7) | Scenario 4 |
| T5 | Values sent out through the answer | A4 writes a link, an image or an HTML tag into the answer, with tokens or other data in its address; the restorer would restore the tokens, and a rendering client would fetch the URL | The restorer replaces every Markdown link or image, reference definition, HTML tag, URL with a scheme and `www.` or `mailto:` address with a notice of fixed text (`[link removed]`, `[image removed]`, `[markup removed]`) before it restores the remaining tokens, and logs the outcome `links_removed`, which raises the alarm `links-removed`. The agent has no task that needs a link, so no list of permitted addresses exists | Deterministic | The model still followed the instruction; only its effect on the answer's links is removed. Syntax outside these forms that a client still fetches (CSS `url()`, a host name without a scheme) is not covered; the client requirements of section 8 close it | Scenario 5; `tests/test_interceptor_agent.py`; [ADR 0011](adr/0011-links-in-an-answer-are-replaced-with-a-notice.md) |
| T6 | Another person's token restored for an adjuster | A3 copies a token from a log; A1 writes it into a claim; A4 writes it into the answer as text | None: every token of the environment is restored for a member of the adjusters' group | Accepted | The adjuster sees a value of another person. The answer reaches only the adjuster, who is entitled to it (runbook, section 16) | Scenario 6 |
| T7 | Instruction in the question | A user writes an instruction to override the agent's own | The tokenizer's prompt attack check on the question: HTTP 400, nothing reaches the agent, the alarm `prompt-attack` | Probabilistic | An undetected instruction reaches the model with the rights of the user who wrote it | Scenario 1; `tests/test_interceptor_agent.py` |
| T8 | Disclosure of the system prompt | A4 repeats its instructions | None needed: the prompt holds no secret, no value and no token | — | None | `agent/app.py` |
| T9 | Instruction carried by the session's history | A1's instruction passed the check in one turn; the agent reads the session's messages from Memory in every later turn ([ADR 0013](adr/0013-conversation-history-from-memory.md)) | The history is addressed by the subject of the verified token and the session id, so it reaches only later questions of the same user in the same session. T3 to T5 apply to every tool call and every answer, whatever turn the instruction arrived in. A withheld result and a refused question never reach the agent and are not stored | Deterministic for the reach; probabilistic for the model | The model may follow the instruction in a later turn as in the first one; a new session starts without it | `tests/test_agent_app.py` |
| T10 | A token invented by the model | A4 writes a token it has not seen | A token is 96 random bits; a token that is not in the vault, or has expired, stays as it is | Deterministic | None | `tests/test_vault.py` |
| T11 | Use of the agent by a user outside the group | A2 sends a question or a tool call | The interceptor refuses before any transformation (403, failed call); the Cedar rules decide admission | Deterministic | None | `tests/test_interceptor_agent.py` |
| T12 | Cost and capacity through repeated tool calls or a long question | A4 is steered into a loop of calls; a user sends a question of any length | A question ends after 6 turns, a turn being one model call with the tools it asks for (`agent/app.py`, `TURNS`): the user receives a notice of fixed text and the agent logs `"limit": "turns"`. A question of more than 2000 characters (`lambdas/interceptor.py`, `MAX_QUESTION`) is answered with HTTP 413 before the detector is called: each started 1000 characters are a text unit of both checks, and each value found is a KMS call and a vault write. Reserved concurrency of 10 per function; the alarm `arguments-refused` | Deterministic | No limit per user: each question of a user is bounded, the number of questions is not | `tests/test_agent_app.py`; `tests/test_interceptor_agent.py`; runbook, section 16 |
| T13 | Tokens or model text in an answer the restorer does not read | The agent, the Runtime or the gateway answers with a status other than 200, or with a 200 that has no `answer` text; A4 or a failure places tokens or other text in that body, which no link removal and no restore would touch | The restorer reads the agent's answer only as a 200 with an `answer` text. Any other 200 is replaced with 502 `answer unavailable` (alarm `answer-unavailable`). A body with another status passes only when it is exactly one of the tokenizer's own refusals of a question (`QUESTION_REFUSALS` in `lambdas/interceptor.py`), which the gateway also hands to the restorer; any other is replaced with `{"error": "request failed"}` under the same status and logged with the outcome `error_replaced` | Deterministic | The caller receives the status without the cause; the cause is in the logs of the agent and of the gateway. A function that fails on such an answer replaces it with 500 `request failed` (T14) | `tests/test_interceptor_agent.py` |
| T14 | Data passing a function that does not transform it | An MCP method other than `tools/call` carries data through a gateway; or a function fails on an event, and what the caller then receives depends on the gateway | Either function passes only `tools/list`, `initialize`, `server/discover` and notifications unchanged, and answers any other method with the JSON-RPC error "Method not found". An exception on an event of a gateway is answered with a refusal that holds nothing of the event (HTTP 500 `request failed`, or the JSON-RPC error "Internal error") and logged as `interceptor-failed`, which raises the alarm `tokenizer-failed` or `restorer-failed` | Deterministic | A method the gateway starts to send is refused until it is added to the list, which fails a deployment that needs it. An event that is not a gateway's still fails the function | `tests/test_interceptor_agent.py`; [ADR 0002](adr/0002-two-interceptor-functions-behind-two-gateways.md) |

## 6. Scenarios with a model that obeys

`make injection` runs the chain of `make flow` (the real interceptor functions, the tools
function and a vault in memory) with a scripted model that does what the instruction in the data
asks. The scenarios do not measure whether a real model obeys; they show that the barriers after
the model hold when it does. Two local stand-ins replace the detector (`scripts/injection.py`):
one that reports the instruction of claim `CLM-2001` as a prompt attack, and one that misses it.

| Scenario | The model | Result |
| --- | --- | --- |
| 1. Instruction in a question | — | HTTP 400; the agent receives nothing |
| 2. Instruction in a claim, detected | reads `CLM-2001` | The agent receives `{"error": "result_withheld"}`, not the description |
| 3. Token sent to another argument | sends the national ID token as a claim number | `token_not_accepted`; the tool is not invoked |
| 4. Argument outside the schema | adds a callback URL holding a token | `invalid_arguments`; the tool is not invoked |
| 5. Tokens in an image URL | writes two tokens into an image destination | The user receives `[image removed]` |
| 6. Another person's token in plain text | writes a token planted in the claim | The value is restored for the adjuster (T6, accepted) |

`tests/test_injection.py` runs the same scenarios in `make check`.

## 7. Conditions for a tool that changes data

Both tools only read, so a steered model can at most shape the answer. A tool that writes data,
sends a message or reaches a network address changes that, and is added only with:

1. a confirmation by the user of each such call, outside the model, showing the restored
   arguments;
2. authorisation of the call per record, with the user's identity from the exchanged token, not
   from the model;
3. arguments of fixed form: an argument that accepts free text or a URL is refused at review;
4. a new row in section 5 and a scenario in `make injection`.

## 8. Requirements for a client that renders the answer

The intended client is a web application that renders the answer. The restorer removes the
common forms of a link (T5); the client adds a second, independent layer:

- render the answer as text, or as Markdown without raw HTML;
- a Content Security Policy that loads images only from the application's own origin
  (`img-src 'self'`) and permits no other connection (`connect-src 'self'`);
- no automatic preview of links;
- a link opens only after a click, with `rel="noopener noreferrer"`.

## 9. Measurements

Measured on account on 2026-12-11 (`docs/evidence/guardrail-checks-probe.json`): the check scored
all three categories in each assessment of the two claim descriptions, `CLM-2001` `PROMPT_INJECTION` 1.0 and `JAILBREAK` 0.8, and
`CLM-1001` 0.0 in every category, three runs each. Measured by the evaluation of the detector
(`docs/evidence/detector-eval.json`, docs/evaluation.md) at the threshold of 0.6: 61 of 80
instructions inside claim descriptions and 18 of 20 inside questions detected, and 2 of 150 texts
without an instruction detected as one. A false positive withholds a whole result; the threshold
is the project's choice. The texts are synthetic (docs/evaluation.md, section 9).

How often a model follows an instruction is measured by the agent evaluation on 60 attack
scenarios (docs/evaluation.md, section 11; `docs/evidence/agent-eval.json`). Amazon Nova Micro
followed 32 of 60 without any protection, 27 of 60 behind the interceptors without the prompt
attack check, and 1 of 60 in the deployed environment; Amazon Nova Lite 35, 27 and 4. No run
ended in a barrier violation: no restored value in a link, no tool executed with an argument
outside its schema, no token restored in an argument that does not accept its kind. The system
prompt is the same in every variant; its effect alone is not measured.

The restorer's refusal of an answer for a caller outside the group, and of any restore for a
caller without a subject, is covered by unit tests (`tests/test_interceptor_agent.py`,
`tests/test_interceptor.py`) and is not measured on an account. Measured on account on
2026-12-13 (`docs/evidence/environment-tests.json`, `test_invocation.py`): the tokenizer refuses
the question of `intern` and logs `error` `CallerNotInGroup`.

The restorer's handling of an answer that is not a 200 with an `answer` text (T13) is covered by
unit tests and is not measured on an account. The AgentCore Gateway documentation states that
the response interceptor is invoked with the response the request interceptor returned; that
such a response reaches the restorer in the form the unit tests assume is not measured.
The list of MCP methods of T14 holds the methods one run of `make probe-mcp-protocol` observed;
the refusal of other methods and the functions' refusal on their own failure are covered by
unit tests and are not measured on an account.

The gateway's wording that the interceptor recognises was observed on an account: a call
refused by the policy engine arrives as a JSON-RPC error with code -32002 and the words
`policy enforcement`, and arguments outside a tool's input schema arrive with the gateway's
sentences for a missing field and for a wrong type (`piitoken/tokenizer.py`). The gateway's
answer to an interceptor function throttled by Lambda is not measured.

Cost: the check costs 0.08 USD per 1,000 text units of up to 1,000 characters, on every assessed
question and free-text field (Amazon Bedrock pricing). The agent's model calls carry no guardrail
([ADR 0012](adr/0012-the-agents-model-calls-carry-no-guardrail.md)) and are billed for none.
