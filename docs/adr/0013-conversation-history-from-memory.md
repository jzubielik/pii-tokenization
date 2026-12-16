# ADR 0013: The agent answers with the history of the session, read from Memory

**Status:** accepted, 2026-12-12.

## Context

Prior state:

- the agent wrote each question and answer to AgentCore Memory as an event;
- the agent built a new Strands agent for every request, with the question as its only message;
- a second question in the same session ("and when was that claim filed?") reached the model
  without the first; a conversation over several turns was not possible, and Memory served as a
  record only.

Properties of Memory relevant to a history:

- one store per environment, encrypted with the Memory key;
- a retention shorter than the lifetime of a token ([ADR 0004](0004-vault-retention-and-erasure.md));
- events addressed by actor and session.

## Decision

1. **The agent uses the session manager provided by `bedrock-agentcore` for Strands agents**,
   `AgentCoreMemorySessionManager` ([`agent/memory.py`](../../agent/memory.py)), passed to the agent as
   `session_manager`.
   - On creation of the agent, the session manager loads the messages of the session.
   - It writes every new message as one event: the question, each tool call, each tool result,
     the answer.
   - The agent's own writing of events is removed.
2. **The history is addressed by the memory ID, the actor ID and the session ID.**
   - Actor ID: the subject of the token verified by the authorizer of the Runtime.
   - Session ID: the value sent by the client in
     `X-Amzn-Bedrock-AgentCore-Runtime-Session-Id`.
   - A session ID used by another user opens that user's own history under the same ID, never the
     history of the first user.
3. **A request without a session ID is an error**, raised before the tools are opened. No shared
   default ID exists.
4. **No memory strategy is configured.** The history consists of the events of the session
   (short-term memory); nothing is extracted into records that outlive a session or span
   sessions.
5. **The Runtime role may call `CreateEvent` and `ListEvents` on its Memory**, the two calls of
   the session manager for a conversation, and `kms:Decrypt` on the Memory key through AgentCore.
6. **Log lines of libraries are written without their values** ([`agent/logs.py`](../../agent/logs.py)). The session
   manager logs the text of a failed call, which can quote a stored message; the log handler of
   the agent keeps the wording of a library's line and the types of its errors only. The handler
   that `bedrock-agentcore` adds to its own logger, which would write each line with its values,
   is removed when the application is created. The `mcp` library formats its values into the
   wording; at INFO and above these are the MCP session ID, tool names, event names, status
   codes and the text of a failed session termination, none of them a tool argument or result.

## Consequences

- A question is answered with the earlier messages of the session in the context of the model.
  `make run ... SESSION=<id>` continues the conversation of an earlier run.
- **The model receives tokens only, in the history as in the question.**
  - Every message is tokenized before it reaches the agent: the question by the tokenizer at the
    entry gateway, each tool result by the tokenizer at the tools gateway.
  - The answer is stored as written by the model, before the restorer; a restored value never
    enters Memory.
  - The same value has the same token in every turn until reissue ([ADR 0001](0001-random-tokens-with-a-mac-index.md), [ADR 0004](0004-vault-retention-and-erasure.md)); the model
    can relate a new question to an earlier tool result.
- **Memory holds tool calls, tool results and the reasoning text of the model**, in addition to
  the question and the answer. All of it is content the model received. A value missed by the
  detector in a tool result is stored as the model received it
  ([threat model, section 10](../threat-model.md#10-limitations-of-the-deployment)). The developer role, the only reader besides the Runtime, reads these messages.
- **An instruction that reached the model remains in the session.** A tool result with an
  undetected instruction is part of the context of every later question of that session, for
  that user only. The controls that bound the effect of an instruction apply to every answer and
  tool call, in any turn ([threat model, T3](../threat-model.md#t3-token-sent-to-an-argument-that-does-not-accept-its-kind) to [T5](../threat-model.md#t5-values-sent-out-through-the-answer) and [T9](../threat-model.md#t9-instruction-carried-by-the-session-history)). A withheld result and a refused
  question do not reach the agent and do not enter the history.
- A token reissued during a session ([ADR 0004](0004-vault-retention-and-erasure.md)) differs from the token of the same value in
  earlier messages. Both restore to the value; the model treats them as two references.
- The model is billed for the history on every call of a later turn. Strands keeps the 40 most
  recent messages in the context (`SlidingWindowConversationManager`, the default); older
  messages remain in Memory until their retention ends.
- A failure to read the session or to write a message fails the invocation; the cause is logged
  by type only. Exceptions in the library (`session_manager.py` of `bedrock-agentcore` 1.30.0, pinned in
  [`agent/requirements.txt`](../../agent/requirements.txt)): a failed read of the agent record (`read_agent`) or a failed listing of
  the messages (`list_messages`) is logged, and the agent answers without the history.
- The evaluation is unchanged: `make eval-agent` asks every sample in a session of its own.
- Measured on an account: a second question is stored in the Memory session of the first, and
  the model answers a further question from the earlier messages, with the two actions of the
  Runtime role above ([`acceptance/test_conversation.py`](../../acceptance/test_conversation.py); record in
  [`docs/evidence/environment-tests.json`](../evidence/environment-tests.json)).

## Alternatives considered

### History kept by the client and sent with each question

The earlier turns would pass the tokenizer again on every turn and be billed by the detector each
time, and a client could send turns that never took place. The history in Memory is written by
the agent only.

### Reading of the events in the agent's own code

The agent could list the events it wrote and pass them to Strands as `messages`. This repeats
the function of the session manager, without the tool calls and tool results that the model
requires to answer a follow-up question from data already retrieved.

### Long-term memory strategies

Strategies extract summaries, facts or preferences into records retrieved by semantic search in
later sessions. Extraction is a further model reading the conversation under a service role, and
its records have their own retention and erasure. The task of the agent, questions about claims
within one conversation, does not require them.

### Removal of earlier tool calls and results from the context

The session manager can drop the tool blocks of restored messages
(`filter_restored_tool_context`). It would remove an undetected instruction from later turns, and
with it the data a follow-up question refers to; the model would call the tools again and
receive the same result.
