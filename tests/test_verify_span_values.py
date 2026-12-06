from piitoken.identifiers import Identifiers
from scripts.verify_span_values import NUMBER, QUESTION, verdict


def test_question_carries_no_run_the_interceptor_would_replace():
    patterns = Identifiers.load().patterns
    assert not [m for p in patterns for m in p.regex.finditer(QUESTION)]
    assert QUESTION.replace(" ", "").endswith(NUMBER)


def test_verdicts():
    assert verdict(auditor=2, developer=0) == "masked"
    assert verdict(auditor=2, developer=1) == "not masked"
    assert verdict(auditor=0, developer=0) == "inconclusive"
