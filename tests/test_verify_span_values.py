from types import SimpleNamespace

from piitoken.identifiers import Identifiers
from scripts import verify_span_values
from scripts.run import SESSION_HEADER
from scripts.verify_span_values import ATTEMPTS, DIGIT_WORDS, NUMBER, QUESTION, measure, verdict


def test_question_carries_nothing_the_tokenizer_would_replace_and_spells_the_number():
    identifiers = Identifiers.load()

    def replaced(text):
        return identifiers.replace(text, lambda kind, value: f"{kind}_TOKEN")

    assert replaced(QUESTION) == QUESTION
    # The question of 2026-12-11 that the tokenizer replaced: digits in groups.
    assert replaced("number: 123 456 789 01") == "number: INVALID_NATIONAL_ID_TOKEN"
    assert not any(c.isdigit() for c in QUESTION)
    spelled = QUESTION.split(": ", 1)[1].split(".", 1)[0].split(", ")
    assert "".join(str(DIGIT_WORDS.index(w)) for w in spelled) == NUMBER


def test_verdicts():
    assert verdict(auditor=2, developer=0) == "masked"
    assert verdict(auditor=2, developer=1) == "not masked"
    assert verdict(auditor=0, developer=0) == "inconclusive"


class Clock:
    def __init__(self):
        self.now = 0.0

    def time(self) -> float:
        return self.now

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


def readers(monkeypatch, shown_to: dict[str, list[int]]):
    """Role sessions whose log group shows the number in as many events as the next entry of
    the role's list says, one entry per read."""

    def role_session(session, account, env, name):
        def paginate(**_):
            count = shown_to[name].pop(0) if shown_to[name] else 0
            return [{"events": [{"message": f"span {NUMBER}"}] * count}]

        logs = SimpleNamespace(get_paginator=lambda _: SimpleNamespace(paginate=paginate))
        return SimpleNamespace(client=lambda _: logs)

    monkeypatch.setattr(verify_span_values, "role_session", role_session)


def answered(asked: list[str]):
    def ask(question: str, headers: dict) -> dict:
        asked.append(headers[SESSION_HEADER])
        return {"status": 200, "body": {"answer": "One policy."}}

    return ask


def test_the_number_in_a_span_is_counted_for_both_readers(monkeypatch):
    readers(monkeypatch, {"auditor": [0, 2], "developer": [0]})
    asked: list[str] = []
    result = measure(None, "1", "dev", "/agent", answered(asked), Clock())
    assert result == {
        "attempts": 1,
        "status": 200,
        "answerHasNumber": False,
        "auditorEventsWithNumber": 2,
        "developerEventsWithNumber": 0,
        "verdict": "masked",
    }


def test_a_question_whose_number_reaches_no_span_is_asked_again_in_a_new_session(monkeypatch):
    readers(monkeypatch, {"auditor": [], "developer": []})
    asked: list[str] = []
    result = measure(None, "1", "dev", "/agent", answered(asked), Clock())
    assert (result["attempts"], result["verdict"]) == (ATTEMPTS, "inconclusive")
    assert len(set(asked)) == ATTEMPTS


def test_a_question_that_is_not_answered_ends_the_measurement(monkeypatch):
    readers(monkeypatch, {"auditor": [], "developer": []})
    result = measure(None, "1", "dev", "/agent", lambda q, h: {"status": 503, "body": {}}, Clock())
    assert result == {"attempts": 1, "status": 503}
