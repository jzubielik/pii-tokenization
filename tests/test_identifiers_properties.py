"""Properties of the identifier search that hold for every input, checked on generated texts.

The examples are derived from the test's source (derandomize), so a run is repeatable and needs
no example database; the repository is read-only during the checks.
"""

import re

from hypothesis import given, settings
from hypothesis import strategies as st

from piitoken.identifiers import SEPARATORS, Identifiers
from piitoken.vault import TOKEN, MemoryStore, Vault, local_mac, set_apart

IDS = Identifiers.load()
[NATIONAL_ID] = [e for e in IDS.patterns if e.name == "NATIONAL_ID"]
WEIGHTS = [1, 3, 7, 9, 1, 3, 7, 9, 1, 3]
EXAMPLES = settings(max_examples=300, deadline=None, derandomize=True, database=None)

digits = st.text("0123456789", min_size=10, max_size=10)
# Text around a number that cannot extend it: no digit, no separator other than a space, and
# no underscore, so that no token is formed.
words = st.text("abcdefXYZ ąęłż,;:!?()\n", max_size=12)
any_text = st.text("0123456789 ./-abfXY_,\n", max_size=60)


def check_digit(first_ten: str) -> str:
    total = sum(int(d) * w for d, w in zip(first_ten, WEIGHTS, strict=True))
    return str((10 - total % 10) % 10)


valid_ids = digits.map(lambda ten: ten + check_digit(ten))
invalid_ids = st.tuples(digits, st.integers(1, 9)).map(
    lambda drawn: drawn[0] + str((int(check_digit(drawn[0])) + drawn[1]) % 10)
)


@st.composite
def grouped(draw: st.DrawFn, numbers: st.SearchStrategy[str] = valid_ids) -> tuple[str, str]:
    """A number and one spelling of it in groups joined by one separator."""
    number = draw(numbers)
    cuts = sorted(draw(st.sets(st.integers(1, len(number) - 1), min_size=1, max_size=5)))
    groups = [number[a:b] for a, b in zip([0, *cuts], [*cuts, len(number)], strict=True)]
    return number, draw(st.sampled_from(SEPARATORS)).join(groups)


def tokens() -> Vault:
    return Vault(local_mac(b"k" * 32), MemoryStore())


@EXAMPLES
@given(valid_ids, words, words)
def test_a_valid_id_is_found_whatever_text_surrounds_it(number, before, after):
    [found] = IDS.find(before + number + after)
    assert (found.kind, found.value) == ("NATIONAL_ID", number)
    assert (found.start, found.end) == (len(before), len(before) + len(number))


@EXAMPLES
@given(grouped(), words, words)
def test_a_valid_id_written_in_groups_is_one_value(written, before, after):
    number, spelling = written
    [found] = IDS.find(before + spelling + after)
    assert found.value == number
    assert (found.start, found.end) == (len(before), len(before) + len(spelling))


@EXAMPLES
@given(invalid_ids, words, words)
def test_eleven_digits_with_a_wrong_check_digit_are_no_id_and_are_restored_from_their_token(
    number, before, after
):
    text = before + number + after
    assert IDS.find(text) == []
    vault = tokens()
    replaced = IDS.replace(text, vault.tokenize)
    token = vault.tokenize("INVALID_NATIONAL_ID", number)
    assert replaced == before + set_apart(before[-1:], token, after[:1]) + after
    # A token is set apart from a letter by a space, which stays when it is restored.
    assert vault.detokenize(replaced) == before + set_apart(before[-1:], number, after[:1]) + after


@EXAMPLES
@given(st.one_of(grouped(), grouped(invalid_ids)), words, words)
def test_no_digit_of_an_eleven_digit_number_is_left_after_replacing(written, before, after):
    _, spelling = written
    replaced = IDS.replace(before + spelling + after, tokens().tokenize)
    assert not re.search("[0-9]", TOKEN.sub("", replaced))


@EXAMPLES
@given(any_text)
def test_every_match_holds_the_value_written_at_its_place(text):
    for found in IDS.find(text):
        written = text[found.start : found.end]
        if found.kind == "NATIONAL_ID":
            assert re.sub(f"[{re.escape(SEPARATORS)}]", "", written) == found.value
            assert NATIONAL_ID.validate(found.value)
        else:
            assert written == found.value


@EXAMPLES
@given(any_text)
def test_the_replaced_places_are_in_order_and_do_not_overlap(text):
    places = IDS.replaced(text)
    assert all(start < end for start, end, _ in places)
    assert all(a[1] <= b[0] for a, b in zip(places, places[1:], strict=False))


@EXAMPLES
@given(any_text)
def test_replacing_twice_changes_nothing_more(text):
    vault = tokens()
    once = IDS.replace(text, vault.tokenize)
    assert IDS.replace(once, vault.tokenize) == once
