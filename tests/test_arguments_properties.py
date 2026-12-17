"""A property of restoring tool arguments that holds for every argument, checked on generated
ones: a value leaves the vault only into an argument that was one token, with nothing but
whitespace around it, of a kind the argument accepts.

The examples are derived from the test's source (derandomize), so a run is repeatable and needs
no example database; the repository is read-only during the checks.
"""

import json

from hypothesis import given, settings
from hypothesis import strategies as st

from piitoken.identifiers import Identifiers
from piitoken.tokenizer import ArgumentsRefused, Tokenizer
from piitoken.vault import TOKEN, MemoryStore, Vault, local_mac

EXAMPLES = settings(max_examples=400, deadline=None, derandomize=True, database=None)
IDS = Identifiers.load()
VALUES = {"NAME": "Jane Doe", "NATIONAL_ID": "12345678903"}
FIELDS = {"claimId", "nationalId"}

VAULT = Vault(local_mac(b"k" * 32), MemoryStore())
TOKENS = {kind: VAULT.tokenize(kind, value) for kind, value in VALUES.items()}
SUBJECT = Tokenizer(IDS, VAULT, lambda text: [])

around = st.text(' \n\t"[]{}:,\\abcu005f_', max_size=6)


def spelled(draw: st.DrawFn, token: str) -> str:
    """One spelling of a token: as it is, with escapes a JSON parser resolves, or wrapped as
    JSON text, each once or nested."""
    text = token
    for _ in range(draw(st.integers(0, 3))):
        text = draw(
            st.sampled_from(
                [
                    text.replace("_", "\\u005f"),
                    text.replace("-", "\\u002d"),
                    json.dumps([text]),
                    json.dumps({"id": text}),
                    json.dumps(text),
                ]
            )
        )
    return text


@st.composite
def arguments(draw: st.DrawFn) -> dict[str, str]:
    out = {}
    for field in draw(st.sets(st.sampled_from(sorted(FIELDS)), min_size=1)):
        token = TOKENS[draw(st.sampled_from(sorted(TOKENS)))]
        out[field] = draw(around) + spelled(draw, token) + draw(around)
    return out


@EXAMPLES
@given(arguments())
def test_a_value_is_restored_only_into_an_argument_that_was_one_accepted_token(given_arguments):
    try:
        restored, _ = SUBJECT.detokenize_arguments(given_arguments, FIELDS)
    except ArgumentsRefused:
        return
    for field, text in restored.items():
        written = given_arguments[field]
        if text == written:
            continue
        token = written.strip()
        assert TOKEN.fullmatch(token)
        kind = next(kind for kind, issued in TOKENS.items() if issued == token)
        assert kind in IDS.argument_kinds.get(field, [])
        assert text == VALUES[kind]
    for text in restored.values():
        for value in VALUES.values():
            assert value not in text or text == value
