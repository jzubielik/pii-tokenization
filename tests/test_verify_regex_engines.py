import json
import re

import pytest

from infra.config import cloudwatch_identifiers
from scripts.regex_ref import DATA
from scripts.verify_regex_engines import MARK, mask_check, split_probe

SAMPLES = json.loads((DATA / "regex_samples.json").read_text())


def cloudwatch_mask(text: str) -> str:
    """The text as CloudWatch Logs shows it: every match of a rule under asterisks. The rules
    use no construct that Python reads differently."""
    masked = list(text)
    for rule in cloudwatch_identifiers():
        pattern, pos = re.compile(rule["regex"]), 0
        # A match takes its boundary characters with it, so the next one is searched from the
        # last character of the match: the boundary two neighbouring numbers share.
        while found := pattern.search(text, pos):
            masked[found.start() : found.end()] = "*" * (found.end() - found.start())
            pos = max(found.end() - 1, found.start() + 1)
    return "".join(masked)


@pytest.mark.parametrize("sample", SAMPLES, ids=[s["id"] for s in SAMPLES])
def test_the_rules_mask_what_the_tokenizer_finds_and_no_other_digit(sample):
    check = mask_check(sample["text"], cloudwatch_mask(sample["text"]))
    assert check["visible"] == [] and check["otherDigits"] == ""


def test_an_identifier_written_with_separators_is_masked():
    assert cloudwatch_mask("ID 123 456 789 03 as written.") == "ID****************as written."
    assert cloudwatch_mask("ID 123-456-789-03 as written.") == "ID****************as written."
    assert cloudwatch_mask("ID 123.456.789.03 as written.") == "ID****************as written."
    assert cloudwatch_mask("ID 123/456/789/03 as written.") == "ID****************as written."
    assert cloudwatch_mask("123 456 789 03") == "**************"


def test_a_longer_run_and_a_doubled_separator_stay():
    for text in ("card 4111 1111 1111 1111 declined", "ID 123  456 789 03.", "2026-12-10 10:02:30"):
        assert cloudwatch_mask(text) == text


def test_mask_check_reports_a_visible_identifier_and_another_masked_digit():
    assert mask_check("ID 123 456 789 03.", "ID 123 456 789 03.")["visible"] == ["123 456 789 03"]
    assert mask_check("at 1796548976773", "at ***********73")["otherDigits"] == "17965489767"


def test_split_probe_with_plain_separator():
    message = f"{MARK} nonce acct 12-34 x"
    assert split_probe(message, "nonce", {"acct"}) == ("acct", "12-34 x")


def test_split_probe_with_masked_separator():
    message = f"{MARK} nonce valid************ ok"
    assert split_probe(message, "nonce", {"valid"}) == ("valid", "*********** ok")


def test_split_probe_prefers_longest_id():
    message = f"{MARK} nonce valid_long text"
    assert split_probe(message, "nonce", {"valid", "valid_long"}) == ("valid_long", "text")
