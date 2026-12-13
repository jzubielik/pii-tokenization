from scripts.outdated import accepted, findings

LISTED = """
# reason
tools PyYAML  # held back
tools typing_extensions
evals boto3
checkov *
"""


def test_exceptions_are_read_for_one_environment_with_names_made_comparable():
    assert accepted(LISTED, "tools") == {"pyyaml", "typing-extensions"}
    assert accepted(LISTED, "evals") == {"boto3"}
    assert accepted(LISTED, "other") == set()


def test_a_package_behind_its_newest_release_is_a_finding_unless_listed():
    outdated = {"pyyaml": ("6.0.3", "6.0.4"), "ruff": ("0.17.6", "0.17.7")}
    assert findings(outdated, {"pyyaml"}) == ["ruff 0.17.6 has a newer release 0.17.7"]


def test_a_listed_package_with_no_newer_release_is_a_finding():
    assert findings({}, {"pyyaml"}) == ["pyyaml is listed but has no newer release"]


def test_an_environment_listed_as_a_whole_has_no_findings():
    assert findings({"asteval": ("1.0.6", "1.0.9")}, accepted(LISTED, "checkov")) == []
