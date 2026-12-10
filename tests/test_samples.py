import json
from collections import Counter

from piitoken.identifiers import Identifiers
from scripts.regex_ref import DATA, reference


def test_reference_file_is_current():
    assert json.loads((DATA / "regex_python.json").read_text()) == reference()


def test_expected_matches():
    found = {sample: m["NATIONAL_ID"] for sample, m in reference().items()}
    assert found["valid"] == ["12345678903"]
    assert found["wrong_check_digit"] == ["12345678901"]  # masked, not tokenized
    assert found["account_26"] == []
    assert found["digits_10"] == []
    assert found["digits_12"] == []
    assert found["glued_letters"] == ["12345678903"]
    assert len(found["two_in_line"]) == 2
    for separated in (
        "spaced",
        "hyphenated",
        "dotted",
        "slashed",
        "after_number",
        "spaced_wrong_check_digit",
    ):
        assert found[separated] == []  # no run of 11 digits; the tokenizer joins them
    assert found["token_new"] == []
    assert found["token_old"] == ["12345678903"]
    assert found["comma_pair"] == ["12345678903", "98765432106"]
    for longer in ("timestamp_13", "account_12", "nanos_19"):
        assert found[longer] == []


def test_sample_sets_are_complete():
    regex = json.loads((DATA / "regex_samples.json").read_text())
    free = json.loads((DATA / "freetext.json").read_text())["samples"]
    assert len(regex) == 24 and len({s["id"] for s in regex}) == 24
    assert len({s["id"] for s in free}) == len(free)


def test_free_text_labels_are_exact_and_cover_every_type_and_language():
    data = json.loads((DATA / "freetext.json").read_text())
    types = Identifiers.load().guardrail_types
    counts = Counter()
    for s in data["samples"]:
        assert s["lang"] in ("en", "pl")
        for e in s["entities"]:
            assert e["type"] in types
            assert s["text"].count(e["text"]) == 1, (s["id"], e["text"])
            counts[e["type"], s["lang"]] += 1
    assert all(counts[t, lang] >= 8 for t in types for lang in ("en", "pl")), counts
    assert 60 <= sum(counts.values()) <= 100
    assert set(data["minRecall"]) == set(types)
    assert all(0 < v <= 1 for v in data["minRecall"].values())
    for lang in ("en", "pl"):
        assert any(not s["entities"] for s in data["samples"] if s["lang"] == lang)
