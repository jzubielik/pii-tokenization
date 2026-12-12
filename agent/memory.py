"""Conversation history in AgentCore Memory, one history per user and session.

The session manager is the class bedrock-agentcore ships for Strands agents. It writes every
message of the agent (question, tool calls, tool results, answer) as an event under the memory
id, the actor id and the session id, and loads the events of those three when the agent starts.
The actor id is the subject of the verified token, so a session id reused by another user opens
another history. The messages hold what the model saw and wrote: tokens, never restored values.
"""

from bedrock_agentcore.memory.integrations.strands.config import AgentCoreMemoryConfig
from bedrock_agentcore.memory.integrations.strands.session_manager import (
    AgentCoreMemorySessionManager,
)


def session_manager(
    memory_id: str, actor_id: str, session_id: str, region: str
) -> AgentCoreMemorySessionManager:
    """A session manager for one conversation; creating it reads the session from AWS. Used as
    a context manager, so messages still buffered are written when the request ends. An empty
    id is an error, never a shared default."""
    for name, value in (
        ("memory_id", memory_id),
        ("actor_id", actor_id),
        ("session_id", session_id),
    ):
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{name} must be a non-empty string")
    return AgentCoreMemorySessionManager(
        AgentCoreMemoryConfig(memory_id=memory_id, actor_id=actor_id, session_id=session_id),
        region_name=region,
    )
