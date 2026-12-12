import json
import logging

import pytest

from agent.logs import LibraryLines, configure
from agent.memory import session_manager


@pytest.mark.parametrize(
    "ids",
    [("", "user-1", "session-1"), ("memory-1", "", "session-1"), ("memory-1", "user-1", " ")],
)
def test_an_empty_id_opens_no_session(ids):
    with pytest.raises(ValueError, match="non-empty"):
        session_manager(*ids, "eu-central-1")


def emitted(logger: str, level: int, message: str, *args, exc_info=None) -> str:
    lines: list[str] = []

    class Collect(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            lines.append(self.format(record))

    handler = Collect()
    configure(handler)
    record = logging.LogRecord(logger, level, __file__, 1, message, args, exc_info)
    if handler.filter(record):
        handler.emit(record)
    return lines[0]


def test_a_line_of_a_library_is_written_without_its_values():
    error = RuntimeError("payload NAME_4bf35eaa-013deb1e-9c0f6a21 Jane Doe")
    line = emitted(
        "bedrock_agentcore.memory.integrations.strands.session_manager",
        logging.ERROR,
        "Failed to create message in AgentCore Memory: %s",
        error,
        exc_info=(RuntimeError, error, None),
    )
    assert "Jane Doe" not in line and "NAME_" not in line
    assert json.loads(line) == {
        "event": "library_log",
        "logger": "bedrock_agentcore.memory.integrations.strands.session_manager",
        "level": "ERROR",
        "message": "Failed to create message in AgentCore Memory: %s",
        "errorTypes": ["RuntimeError", "RuntimeError"],
    }


def test_a_line_of_the_agent_is_written_as_it_is():
    own = json.dumps({"invocation": "failed", "error": "KeyError"})
    assert emitted("agent.app", logging.ERROR, own) == own
    assert isinstance(LibraryLines(), logging.Filter)
