"""A value repeated within one question or one tool result is tokenized once (ADR 0008)."""

import json
import re

from piitoken.identifiers import Identifiers
from piitoken.tokenizer import Finding, Tokenizer
from piitoken.vault import MemoryStore, Vault, local_mac


class CountingVault(Vault):
    def __init__(self) -> None:
        super().__init__(local_mac(b"k" * 32), MemoryStore())
        self.calls: list[tuple[str, str]] = []

    def tokenize(self, kind: str, value: str) -> str:
        self.calls.append((kind, value))
        return super().tokenize(kind, value)


def tokenizer(vault: Vault, find_pii=lambda text: []) -> Tokenizer:
    return Tokenizer(Identifiers.load(), vault, find_pii)


def test_a_value_repeated_in_one_result_is_tokenized_once():
    vault = CountingVault()
    data = {"claimantName": "Jane Doe", "holderName": "jane  DOE"}
    out, replacements = tokenizer(vault).tokenize(data)
    assert vault.calls == [("NAME", "Jane Doe")]
    assert out["claimantName"] == out["holderName"]
    assert replacements == 2


def test_a_value_repeated_in_one_tool_result_is_tokenized_once():
    vault = CountingVault()
    text = json.dumps([{"claimantName": "Jane Doe"}, {"claimantName": "Jane Doe"}])
    answer = {"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": text}]}}
    out, replacements, _ = tokenizer(vault).tokenize_tool_result(answer, set())
    first, second = json.loads(out["result"]["content"][0]["text"])
    assert vault.calls == [("NAME", "Jane Doe")]
    assert first == second
    assert replacements == 2


def test_a_value_repeated_in_one_question_is_tokenized_once():
    vault = CountingVault()
    question = "Is Jane Doe the holder? Ask Jane Doe."

    def find(text):
        return [Finding("NAME", m.start(), m.end()) for m in re.finditer("Jane Doe", text)]

    text, replacements = tokenizer(vault, find).tokenize_question(question)
    assert vault.calls == [("NAME", "Jane Doe")]
    assert "Jane Doe" not in text
    assert replacements == 2


def test_the_same_kind_and_value_in_two_calls_reads_the_vault_each_time():
    vault = CountingVault()
    tok = tokenizer(vault)
    first, _ = tok.tokenize({"claimantName": "Jane Doe"})
    second, _ = tok.tokenize({"claimantName": "Jane Doe"})
    assert vault.calls == [("NAME", "Jane Doe")] * 2
    assert first == second


def test_one_value_of_two_kinds_is_tokenized_for_each_kind():
    vault = CountingVault()
    tokenizer(vault).tokenize({"claimantName": "Jane Doe", "claimantAddress": "Jane Doe"})
    assert sorted(vault.calls) == [("ADDRESS", "Jane Doe"), ("NAME", "Jane Doe")]
