"""A question to the agent through the entry gateway: what the adjuster gets back, what the
tokenizer logs for a user outside the adjusters' group, and what the agent receives in place of
a national ID."""

from __future__ import annotations

import re
from collections.abc import Callable

import pytest

from acceptance.conftest import Environment
from acceptance.support import Asked
from piitoken.vault import TOKEN
from scripts.flow import QUESTION
from scripts.run import SCRIPTED_ANSWER, memory_texts

NATIONAL_ID = "12345678903"
SPACED = "123 456 789 03"
NATIONAL_ID_TOKEN = re.compile(r"\bNATIONAL_ID_[0-9a-f]{8}-[0-9a-f]{8}-[0-9a-f]{8}\b")


def test_adjuster_scripted_question_returns_plain_values(scripted_run: Asked) -> None:
    assert scripted_run.status == 200
    assert scripted_run.answer == SCRIPTED_ANSWER
    assert scripted_run.body.get("sessionId") == scripted_run.session_id


@pytest.mark.paid
def test_adjuster_model_question_is_answered_without_tokens(model_run: Asked) -> None:
    assert model_run.status == 200
    assert model_run.answer
    assert TOKEN.findall(model_run.answer) == []


def test_intern_refusal_is_logged_as_caller_not_in_group(
    ask: Callable[..., Asked], tokenizer_records: Callable[..., list[dict]]
) -> None:
    asked = ask(user="intern")
    assert asked.status == 403
    assert tokenizer_records(
        asked.start_ms, direction="agent-reply", status=403, error="CallerNotInGroup"
    )


def test_national_id_reaches_the_agent_as_one_token_in_both_spellings(
    ask: Callable[..., Asked], environment: Environment, outputs: dict
) -> None:
    asked = ask(prompt=f"{QUESTION} The same ID written in groups: {SPACED}.")
    assert asked.status == 200
    texts = memory_texts(environment.session, outputs["Agent"]["MemoryId"], asked.session_id)
    questions = [text for role, text in texts if role == "user"]
    assert questions, "Memory holds no question of the session"
    stored = questions[-1]
    assert NATIONAL_ID not in stored
    assert SPACED not in stored
    tokens = NATIONAL_ID_TOKEN.findall(stored)
    assert len(tokens) == 2
    assert tokens[0] == tokens[1]
