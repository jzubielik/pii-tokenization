import json
import random

import pytest

from piitoken.identifiers import CHAIN, DEFAULT_CONFIG, MAX_DIGITS, Identifiers, _stretches
from piitoken.vault import TOKEN, MemoryStore, Vault, local_mac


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


def test_replace_tokenizes_a_run_that_fails_the_check_digit_under_a_kind_of_its_own(ids):
    """A run that fails the check digit (a typo, or a phone number) becomes a token of the kind
    INVALID_KIND: the model never sees it, no tool argument accepts it, and the answer restores
    it."""
    text = "ID 12345678903, phone 12025550143."
    expected = "ID <NATIONAL_ID>, phone <INVALID_NATIONAL_ID>."
    assert ids.replace(text, lambda kind, _: f"<{kind}>") == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("IDs 12345678903,12345678901 match.", "IDs <NATIONAL_ID>,<INVALID_NATIONAL_ID> match."),
        ('{"nationalId": "12345678901"}', '{"nationalId": "<INVALID_NATIONAL_ID>"}'),
        ('{"event_timestamp":1796548976773}', '{"event_timestamp":1796548976773}'),
        ("Account 61109010140000071219812874", "Account 61109010140000071219812874"),
        ("Reference 123456789031 only.", "Reference 123456789031 only."),
    ],
)
def test_replace_touches_exactly_eleven_digit_runs(ids, text, expected):
    assert ids.replace(text, lambda kind, _: f"<{kind}>") == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # Another number before or after the identifier, joined to it by a separator.
        ("policy 77 123 456 789 03", "policy 77 <ID>"),
        ("Is claim CLM-1001 123-456-789-03's?", "Is claim CLM-1001 <ID>'s?"),
        ("ID 123 456 789 03 5 times", "ID <ID> 5 times"),
        ("IDs 123 456 789 03 123-456-789-03", "IDs <ID> <ID>"),
    ],
)
def test_an_identifier_with_separators_next_to_another_number_is_found(ids, text, expected):
    assert ids.replace(text, lambda kind, _: "<ID>") == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("ref 123 456 789 01.", "ref <INVALID_NATIONAL_ID:123 456 789 01>."),
        ("ID 123-456-789-04", "ID <INVALID_NATIONAL_ID:123-456-789-04>"),
    ],
)
def test_eleven_digits_with_separators_that_fail_the_check_digit_get_a_token_as_written(
    ids, text, expected
):
    assert ids.replace(text, lambda kind, value: f"<{kind}:{value}>") == expected
    assert ids.replace(text, lambda kind, _: "<ID>", mask_invalid=False) == text


@pytest.mark.parametrize(
    "text",
    [
        "on 2026-12-10 100 claims",  # separators of two kinds join no identifier
        "10.12.2026 123",
        "paid 1 234 567.89 12",
        "ID 12345 678-903",
    ],
)
def test_groups_joined_by_different_separators_are_no_identifier(ids, text):
    assert ids.replace(text, lambda kind, _: "<ID>") == text


def test_a_valid_identifier_is_found_between_groups_joined_by_another_separator(ids):
    text = "claim CLM-1001 123-456-789-03 of 2026-12-10"
    assert ids.replace(text, lambda kind, _: "<ID>") == "claim CLM-1001 <ID> of 2026-12-10"


def test_two_readings_of_one_chain_leave_no_part_of_it_in_clear(ids):
    """07 123 456 789 and 123 456 789 03 both pass the check digit: neither is taken for the
    identifier, and the whole stretch, as written, becomes one token that is no identifier."""
    text = "policy 07 123 456 789 03 holds"
    replaced = ids.replace(text, lambda kind, value: f"<{kind}:{value}>")
    assert replaced == "policy <INVALID_NATIONAL_ID:07 123 456 789 03> holds"
    assert ids.find(text) == []


@pytest.mark.parametrize(
    "text",
    [
        "Did NATIONAL_ID_49ac4298-74777660-0b1c2d3e 123 times call?",
        "NAME_abcdef12-abcdef12-12345678 123",
        "NAME_abcdef12-abcdef12-12345678.123",
        "NAME_12345678-90123456-78901234 123 456 789 0",
    ],
)
def test_digits_after_a_token_do_not_change_the_token(ids, text):
    [token] = TOKEN.findall(text)
    assert token in ids.replace(text, lambda kind, _: "<ID>")


@pytest.mark.parametrize(
    ("text", "spaced"),
    [
        ("ID Jan12345678903 given", "ID Jan {} given"),
        ("ID 12345678903kg given", "ID {} kg given"),
        ("ID x12345678903y", "ID x {} y"),
        ("ID (12345678903).", "ID ({})."),
    ],
)
def test_a_token_next_to_a_letter_is_set_apart_and_found_again(ids, text, spaced):
    """A token needs a word boundary on both sides; without one it would neither be restored nor
    kept out of the identifier search."""
    vault = Vault(local_mac(b"k" * 32), MemoryStore())
    token = vault.tokenize("NATIONAL_ID", "12345678903")
    once = ids.replace(text, vault.tokenize)
    assert once == spaced.format(token)
    assert TOKEN.findall(once) == [token]
    assert ids.replace(once, vault.tokenize) == once


def test_an_identifier_after_a_token_is_still_found(ids):
    text = "NAME_abcdef12-abcdef12-12345678 123 456 789 03"
    assert ids.replace(text, lambda kind, _: "<ID>") == "NAME_abcdef12-abcdef12-12345678 <ID>"


def test_the_stretches_of_a_chain_grow_with_its_length_not_with_its_square():
    """Counted, not timed: without the limit on a stretch this would be 44850 stretches, and
    a chain of a few thousand groups would not fit in memory."""
    [chain] = CHAIN.finditer(" ".join(["1"] * 300))
    stretches = _stretches(chain)
    assert len(stretches) <= 300 * MAX_DIGITS
    assert max(len(digits) for _, _, digits, _ in stretches) == MAX_DIGITS


def test_a_failed_check_digit_is_a_kind_of_token_so_its_digits_are_kept_out_of_the_search(ids):
    assert "INVALID_NATIONAL_ID" in ids.kinds()
    token = "INVALID_NATIONAL_ID_12345678-90123456-78901234"
    assert ids.replace(f"see {token}", lambda kind, _: f"<{kind}>") == f"see {token}"


def test_the_reading_with_separators_applies_only_to_patterns_with_a_validator():
    config = json.loads(DEFAULT_CONFIG.read_text())
    config["patterns"].append({"name": "PIN", "regex": "[0-9]{4}"})
    ids = Identifiers(config)
    assert ids.replace("room 12 10", lambda kind, _: f"<{kind}>") == "room 12 10"
    assert ids.replace("ID 123 456 789 03", lambda kind, _: f"<{kind}>") == "ID <NATIONAL_ID>"


@pytest.mark.parametrize(
    "text",
    [
        "6.4356578507 0",  # 6.4356578507 fails the check digit, 4356578507 0 passes it
        "8 4736865228-5",
        "917445319045:((90459265 178/95/66250/3-253-054480-2-9",
    ],
)
def test_overlapping_readings_of_any_kind_leave_no_identifier_behind(ids, text):
    replaced = ids.replace(text, lambda kind, _: f"<{kind}>")
    assert ids.find(replaced) == []
    assert "<NATIONAL_ID>" not in replaced or ids.find(text) != []


def test_overlapping_readings_become_one_token_of_the_text_as_written(ids):
    replaced = ids.replace("6.4356578507 0", lambda kind, value: f"<{kind}:{value}>")
    assert replaced == "<INVALID_NATIONAL_ID:6.4356578507 0>"
    assert ids.find("6.4356578507 0") == []


def test_a_chain_in_which_every_stretch_is_valid_is_handled_in_linear_time(ids):
    import time

    text = " ".join(["0"] * 20_000)  # 00000000000 passes the check digit
    started = time.perf_counter()
    assert ids.replace(text, lambda kind, _: f"<{kind}>") == "<INVALID_NATIONAL_ID>"
    assert time.perf_counter() - started < 2


def test_only_a_token_of_a_configured_kind_is_kept_out_of_the_search(ids):
    text = "A_00000000-00000000-12345678 903"
    assert ids.replace(text, lambda kind, _: "<ID>") == "A_00000000-00000000-<ID>"
    kept = "NAME_00000000-00000000-12345678 903"
    assert ids.replace(kept, lambda kind, _: "<ID>") == kept


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("ID 123 456 789 03kg", "ID <ID>kg"),
        ("nr123 456 789 03", "nr<ID>"),
        ("abc123-456-789-03def", "abc<ID>def"),
        ("ID12345678903", "ID<ID>"),
    ],
)
def test_an_identifier_glued_to_a_word_is_found_in_either_spelling(ids, text, expected):
    assert ids.replace(text, lambda kind, _: "<ID>") == expected


def test_field_kinds(ids):
    assert ids.field_kind("claimantName") == "NAME"
    assert ids.field_kind("claimantAddress") == "ADDRESS"
    assert ids.field_kind("deductible") is None


def test_new_identifier_needs_only_config():
    config = json.loads(DEFAULT_CONFIG.read_text())
    config["patterns"].append({"name": "MEMBER_NO", "regex": "M-[0-9]{6}"})
    ids = Identifiers(config)
    found = [(m.kind, m.value) for m in ids.find("M-123456 and 12345678903")]
    assert found == [("MEMBER_NO", "M-123456"), ("NATIONAL_ID", "12345678903")]


@pytest.mark.parametrize(
    "text",
    [
        "ID 123 456 789 03.",
        "ID 123-456-789-03.",
        "ID 123.456.789.03.",
        "ID 123/456/789/03.",
        "ID 12345 678903.",
        "ID 1-2-3-4-5-6-7-8-9-0-3.",
    ],
)
def test_an_identifier_written_with_separators_is_the_same_identifier(ids, text):
    seen = []

    def substitute(kind, value):
        seen.append((kind, value))
        return "<ID>"

    assert ids.replace(text, substitute) == "ID <ID>."
    # The value without separators: the same token as the plain spelling, and the form a tool
    # receives when the token is restored.
    assert seen == [("NATIONAL_ID", "12345678903")]
    assert [(m.kind, m.value) for m in ids.find(text)] == seen


@pytest.mark.parametrize(
    "text",
    [
        "Call 555 0143 and 202 555.",
        "Account 6110 9010 1400 0007 1219 8128 74",
        "Range 123456 - 78903",  # separators with spaces around them join nothing
    ],
)
def test_separated_digits_that_are_no_valid_identifier_stay(ids, text):
    assert ids.replace(text, lambda kind, _: f"<{kind}>") == text


def test_identifiers_next_to_each_other_are_each_found(ids):
    text = "IDs 12345678903 12345678903 and 123 456 789 03"
    assert ids.replace(text, lambda kind, _: "<ID>") == "IDs <ID> <ID> and <ID>"


def test_the_guardrail_types_are_the_ones_the_guardrail_is_built_with(ids):
    from infra.config import guardrail_types

    assert ids.guardrail_types == guardrail_types() == ["PHONE", "EMAIL", "NAME", "ADDRESS"]


@pytest.mark.parametrize(
    ("text", "value"),
    [
        ("Wewnętrzny 22 100 20 34 do biura.", "22 100 20 34"),
        ("Tel. (12) 100 20 35 po południu.", "(12) 100 20 35"),
    ],
)
def test_landline_number_in_groups_is_a_phone(ids, text, value):
    [m] = ids.find(text)
    assert (m.kind, m.value) == ("PHONE", value)


@pytest.mark.parametrize(
    "text",
    [
        "Kwota 600 700 801 zł",  # three groups of three: an amount as much as a mobile number
        "Seria 22 100 20 34 56 i dalej",  # a longer chain of groups
        "Seria 7 22 100 20 34",
        "Numer 22 100 20 345",
        "Wartość 02 100 20 34",  # an area code does not start with 0
    ],
)
def test_other_groups_of_digits_are_no_phone(ids, text):
    assert [m for m in ids.find(text) if m.kind == "PHONE"] == []


def test_national_id_in_groups_of_a_landline_stays_one_identifier(ids):
    """12 345 67 89 03 begins like a landline number; the whole chain is the identifier."""
    text = "ID 12 345 67 89 03 given"
    assert ids.replace(text, lambda kind, _: f"<{kind}>") == "ID <NATIONAL_ID> given"
