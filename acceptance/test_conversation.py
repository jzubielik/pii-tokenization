"""The conversation of a session in Memory (docs/adr/0013-conversation-history-from-memory.md):
a second question with the same session id continues the first one's history."""

from __future__ import annotations

from collections.abc import Callable

import pytest

from acceptance.conftest import Environment
from acceptance.support import Asked
from scripts.run import SCRIPTED_ANSWER, memory_texts

# Answerable only from the first question of the session, which names the claim.
FOLLOW_UP = "Which claim did my previous question name? Answer with its number."
CLAIM = "CLM-1001"


def test_second_question_in_session_adds_to_same_memory_session(
    ask: Callable[..., Asked], environment: Environment, outputs: dict
) -> None:
    first = ask()
    second = ask(session_id=first.session_id)
    assert (first.status, second.status) == (200, 200)
    assert second.answer == SCRIPTED_ANSWER
    texts = memory_texts(environment.session, outputs["Agent"]["MemoryId"], first.session_id)
    assert [role for role, _ in texts] == ["user", "assistant", "user", "assistant"]


@pytest.mark.paid
def test_follow_up_question_is_answered_from_session_history(
    ask: Callable[..., Asked], model_run: Asked
) -> None:
    assert model_run.status == 200
    follow_up = ask(prompt=FOLLOW_UP, mode="model", session_id=model_run.session_id)
    assert follow_up.status == 200
    assert CLAIM in follow_up.answer
