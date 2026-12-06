import json
import random

import pytest

from piitoken.identifiers import DEFAULT_CONFIG, Identifiers


@pytest.fixture
def ids():
    return Identifiers.load()


def test_valid_national_id_is_found(ids):
    [m] = ids.find("Claimant gave ID 12345678903.")
    assert (m.kind, m.value) == ("NATIONAL_ID", "12345678903")


@pytest.mark.parametrize(
    "text",
    [
        "12345678901",  # wrong check digit
        "12025550143",  # phone number, 11 digits
        "12345678903123456789031234",  # 26-digit account number
    ],
)
def test_rejected(ids, text):
    assert ids.find(text) == []


def test_about_ten_percent_of_random_numbers_pass(ids):
    rng = random.Random(0)
    n = 20_000
    hits = sum(bool(ids.find(f"{rng.randrange(10**11):011d}")) for _ in range(n))
    assert 0.09 < hits / n < 0.11


def test_replace_tokenizes_valid_ids_and_masks_the_rest(ids):
    """A run that fails the check digit (a typo, or a phone number) gets the {KIND} marker and
    no token: nothing to restore, and the model never sees it."""
    text = "ID 12345678903, phone 12025550143."
    assert (
        ids.replace(text, lambda kind, _: f"<{kind}>") == "ID <NATIONAL_ID>, phone {NATIONAL_ID}."
    )


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("IDs 12345678903,12345678901 match.", "IDs <NATIONAL_ID>,{NATIONAL_ID} match."),
        ('{"nationalId": "12345678901"}', '{"nationalId": "{NATIONAL_ID}"}'),
        ('{"event_timestamp":1796548976773}', '{"event_timestamp":1796548976773}'),
        ("Account 61109010140000071219812874", "Account 61109010140000071219812874"),
        ("Reference 123456789031 only.", "Reference 123456789031 only."),
    ],
)
def test_replace_touches_exactly_eleven_digit_runs(ids, text, expected):
    assert ids.replace(text, lambda kind, _: f"<{kind}>") == expected


def test_field_kinds(ids):
    assert ids.field_kind("claimantName") == "PERSON"
    assert ids.field_kind("claimantAddress") == "ADDRESS"
    assert ids.field_kind("deductible") is None


def test_new_identifier_needs_only_config():
    config = json.loads(DEFAULT_CONFIG.read_text())
    config["patterns"].append({"name": "MEMBER_NO", "regex": "M-[0-9]{6}"})
    ids = Identifiers(config)
    found = [(m.kind, m.value) for m in ids.find("M-123456 and 12345678903")]
    assert found == [("MEMBER_NO", "M-123456"), ("NATIONAL_ID", "12345678903")]
