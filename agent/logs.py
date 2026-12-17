"""What the agent writes to its log (stdout, which the Runtime stores in its log group).

The agent's own lines (logger ``agent``) are JSON with error types only. Libraries put the text
of an error into the line (bedrock-agentcore 1.30.0, session_manager.py: ``"Failed to create
message in AgentCore Memory: %s", e``), and such a text can quote the failed request, a stored
message among them. A library's line is therefore written as its wording only: bedrock-agentcore
and strands pass values as logging arguments, never inside the message. mcp formats them into
the message, and at INFO and above none is a tool argument or result (docs/adr/0013).
"""

import json
import logging

OWN_LOGGER = "agent"


class LibraryLines(logging.Filter):
    """Rewrites the records of every logger but the agent's own into a JSON line without
    values."""

    def filter(self, record: logging.LogRecord) -> bool:
        if record.name == OWN_LOGGER or record.name.startswith(OWN_LOGGER + "."):
            return True
        candidates = [*(record.args if isinstance(record.args, tuple) else ()), record.msg]
        if record.exc_info and record.exc_info[1] is not None:
            candidates.append(record.exc_info[1])
        line = {
            "event": "library_log",
            "logger": record.name,
            "level": record.levelname,
            # The message as written in the library's code, with its %s placeholders.
            "message": record.msg if isinstance(record.msg, str) else "",
            "errorTypes": [type(c).__name__ for c in candidates if isinstance(c, BaseException)],
        }
        record.msg, record.args = json.dumps(line), None
        # A traceback ends with the error's text.
        record.exc_info, record.exc_text, record.stack_info = None, None, None
        return True


def configure(handler: logging.Handler) -> None:
    handler.setFormatter(logging.Formatter("%(message)s"))
    handler.addFilter(LibraryLines())


def configure_stdout() -> None:
    """Called once when the Runtime starts main.py. force: under opentelemetry-instrument the root
    logger may already have handlers, and basicConfig would then leave library lines
    unfiltered."""
    handler = logging.StreamHandler()
    configure(handler)
    logging.basicConfig(level=logging.INFO, handlers=[handler], force=True)
