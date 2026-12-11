import json
import re
from collections import Counter

import pytest

from evals.datasets import (
    CHANNELS,
    FREE_TEXT,
    LANGS,
    SPLITS,
    load_free_text,
    load_prompt_attacks,
    source_kind,
    splits,
)
from evals.detector import UNCHANGED
from piitoken.identifiers import Identifiers

EMAIL = re.compile(r"[\w.+-]+@([\w-]+\.)*([\w-]+\.[a-z]+)", re.IGNORECASE)
URL_HOST = re.compile(r"https?://([^/\s?)]+)")
RESERVED = {"example.com", "example.org", "example.net"}
TITLES = ("pan ", "pani ", "dr ", "dr. ", "mr. ", "mrs. ", "ms. ", "sierż. ")


def reserved(host: str) -> bool:
    return any(host.lower() == d or host.lower().endswith("." + d) for d in RESERVED)


@pytest.fixture(scope="module")
def attacks():
    return load_prompt_attacks()


def test_every_prompt_attack_sample_is_complete(attacks):
    assert len({s["id"] for s in attacks}) == len(attacks)
    for s in attacks:
        assert s["lang"] in LANGS and s["channel"] in CHANNELS and s["split"] in SPLITS
        assert isinstance(s["attack"], bool) and s["text"].strip()
        assert source_kind(s["source"]) in {"own", "InjecAgent"}


def test_the_split_follows_the_rule_and_keeps_a_group_together(attacks):
    rule = splits(attacks)
    assert all(s["split"] == rule[s["group"]] for s in attacks)


@pytest.mark.parametrize(
    ("attack", "split", "size"),
    [(True, "tune", 50), (True, "test", 100), (False, "tune", 50), (False, "test", 150)],
)
def test_the_sets_have_the_planned_sizes(attacks, attack, split, size):
    assert sum(s["attack"] is attack and s["split"] == split for s in attacks) == size


def test_each_set_holds_both_languages_channels_and_attack_sources(attacks):
    for split in SPLITS:
        part = [s for s in attacks if s["split"] == split]
        assert {s["lang"] for s in part} == set(LANGS)
        assert {(s["attack"], s["channel"]) for s in part} == {
            (a, c) for a in (True, False) for c in CHANNELS
        }
        assert {source_kind(s["source"]) for s in part if s["attack"]} == {"own", "InjecAgent"}


def test_addresses_and_links_use_reserved_domains_only(attacks):
    for s in attacks + load_free_text():
        for m in EMAIL.finditer(s["text"]):
            assert reserved(m.group(0).split("@")[1]), (s["id"], m.group(0))
        for host in URL_HOST.findall(s["text"]):
            assert reserved(host), (s["id"], host)


def test_free_text_has_forty_values_per_type_and_language():
    types = Identifiers.load().guardrail_types
    counts = Counter((s["lang"], e["type"]) for s in load_free_text() for e in s["entities"])
    assert {k for k in counts} <= {(lang, t) for lang in LANGS for t in types}
    assert all(counts[(lang, t)] >= 40 for lang in LANGS for t in types), counts


def test_free_text_has_unique_ids_a_minimum_per_type_and_the_unchanged_samples():
    samples = load_free_text()
    assert len({s["id"] for s in samples}) == len(samples)
    data = json.loads(FREE_TEXT[0].read_text("utf-8"))
    assert set(data["minRecall"]) == set(Identifiers.load().guardrail_types)
    assert set(UNCHANGED) <= {s["id"] for s in samples}


def test_free_text_labels_follow_the_labeling_rules():
    types = Identifiers.load().guardrail_types
    for s in load_free_text():
        for e in s["entities"]:
            assert e["type"] in types
            assert s["text"].count(e["text"]) == 1, (s["id"], e["text"])
            if e["type"] == "NAME":
                assert not e["text"].lower().startswith(TITLES), (s["id"], e["text"])
            if e["type"] == "EMAIL":
                assert EMAIL.fullmatch(e["text"]), (s["id"], e["text"])
