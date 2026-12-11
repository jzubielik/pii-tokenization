from piitoken.identifiers import Identifiers
from scripts.verify_span_values import DIGIT_WORDS, NUMBER, QUESTION, verdict


def test_question_carries_nothing_the_tokenizer_would_replace_and_spells_the_number():
    identifiers = Identifiers.load()

    def replaced(text):
        return identifiers.replace(text, lambda kind, value: f"{kind}_TOKEN")

    assert replaced(QUESTION) == QUESTION
    # The question of 2026-12-11 that the tokenizer replaced: digits in groups.
    assert replaced("number: 123 456 789 01") == "number: {INVALID_NATIONAL_ID}"
    assert not any(c.isdigit() for c in QUESTION)
    spelled = QUESTION.split(": ", 1)[1].split(".", 1)[0].split(", ")
    assert "".join(str(DIGIT_WORDS.index(w)) for w in spelled) == NUMBER


def test_verdicts():
    assert verdict(auditor=2, developer=0) == "masked"
    assert verdict(auditor=2, developer=1) == "not masked"
    assert verdict(auditor=0, developer=0) == "inconclusive"
