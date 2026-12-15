# ADR 0013: The agent answers with the history of the session, read from Memory

**Status:** accepted, 2026-12-12.

## Context

The agent wrote each question and answer to AgentCore Memory as an event and built a new Strands
agent for every request, with the question as its only message. A second question in the same
session ("and when was that claim filed?") reached the model without the first one, so a
conversation over several turns was not possible, and Memory served as a record only.

Memory already had what a history needs: one store per environment, encrypted with the Memory
key, with a retention shorter than the life of a token (ADR 0004), and events addressed by
actor and session.

## Decision

1. **The agent uses the session manager that `bedrock-agentcore` ships for Strands agents**,
   `AgentCoreMemorySessionManager` (`agent/memory.py`), passed to the agent as
   `session_manager`. When the agent is created the session manager loads the messages of the
   session; it writes every new message as one event: the question, each tool call, each tool
   result and the answer. The agent's own writing of events is removed.
2. **The history is addressed by the memory id, the actor id and the session id.** The actor id
   is the subject of the token that the Runtime's authorizer verified. The session id is the
   one the client sends in `X-Amzn-Bedrock-AgentCore-Runtime-Session-Id`. A session id used by
   another user opens that user's own history under the same id, never the first user's.
3. **A request without a session id is an error**, raised before the tools are opened. No
   shared default id exists.
4. **No memory strategy is configured.** The history is the events of the session (short-term
   memory); nothing is extracted into records that outlive a session or span sessions.
5. **The Runtime role may call `CreateEvent` and `ListEvents` on its Memory**, the two calls
   the session manager makes for a conversation, and `kms:Decrypt` on the Memory key through
   AgentCore as before.
6. **Library log lines are written without their values** (`agent/logs.py`). The session
   manager logs the text of a failed call, which can quote a stored message; the agent's log
   handler keeps the wording of a library's line and the types of its errors only.

## Consequences

- A question is answered with the earlier messages of the session in the model's context.
  `make run ... SESSION=<id>` continues the conversation of an earlier run.
- **The model sees tokens only, in the history as in the question.** Every message was
  tokenized before it reached the agent: the question by the tokenizer at the entry gateway,
  each tool result by the tokenizer at the tools gateway. The answer is stored as the model
  wrote it, before the restorer, so a restored value never enters Memory. The same value has
  the same token in every turn until the token is reissued (ADR 0001, ADR 0004), so the model
  can relate a new question to an earlier tool result.
- **Memory holds more than before**: tool calls, tool results and the model's reasoning text,
  where it held the question and the answer. All of it is what the model saw. A value the
  detector missed in a tool result is stored there as the model received it, as it was already
  stored when the model repeated it (docs/threat-model.md, section 10). The developer role, the only reader
  besides the Runtime, reads these messages.
- **An instruction that reached the model stays in the session.** A tool result with an
  instruction the prompt attack check did not detect is part of the context of every later
  question of that session, for that user only. The controls that bound the effect of an
  instruction are applied to every answer and tool call, whatever turn produced them
  (docs/threat-model.md, T3 to T5 and T9). A withheld result and a refused question never reach
  the agent, so neither enters the history.
- A token reissued during a session (ADR 0004) differs from the token of the same value in
  earlier messages. Both restore to the value; the model treats them as two references.
- The model is billed for the history on every call of a later turn. Strands keeps the 40 most
  recent messages in the context (`SlidingWindowConversationManager`, the default); older
  messages remain in Memory until their retention ends.
- A failure to read the session or to write a message fails the invocation, with the cause
  logged by type only. One exception is the library's: a failed listing of the session's
  messages is logged and the agent answers without them (`bedrock-agentcore` 1.27.0,
  `session_manager.py`, `list_messages`).
- The evaluation is unchanged: `make eval-agent` asks every sample in a session of its own.
- Measured on an account: a second question is stored in the Memory session of the first, and
  the model answers a further question from the earlier messages, with the two actions of the
  Runtime role above (`acceptance/test_conversation.py`, record in
  `docs/evidence/environment-tests.json`).

## Alternatives considered

### History kept by the client and sent with each question

The client would send the earlier turns in the request. They would pass the tokenizer again on
every turn and be billed by the detector each time, and a client could send turns that never
took place. The history in Memory is written by the agent only.

### Reading the events in the agent's own code

The agent could list the events it wrote and pass them to Strands as `messages`. It would
repeat what the session manager does, without the tool calls and tool results, which the model
needs to answer a follow-up question from data it already fetched.

### Long-term memory strategies

Strategies extract summaries, facts or preferences into records that are retrieved by semantic
search in later sessions. Extraction is a further model reading the conversation under a service
role, and its records have their own retention and erasure. The agent's task, questions about
claims within one conversation, does not need them.

### Hiding earlier tool calls and results from the model

The session manager can drop the tool blocks of restored messages
(`filter_restored_tool_context`). It would remove an undetected instruction from later
turns, and with it the data a follow-up question refers to; the model would call the tools
again, and the same result would return.
