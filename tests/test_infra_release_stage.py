"""What the prod release stage leaves out: the roles, the log group and the settings that serve
only the checks and the evaluations."""

import json

import pytest

from infra.app import build
from infra.naming import names

ENV = "prod"


def synthesized(test_context: dict, stage: str, **context) -> dict[str, dict]:
    app = build({**test_context, "env": ENV, "releaseStage": stage, **context})
    return {s.stack_name: s.template for s in app.synth().stacks}


@pytest.fixture(scope="module")
def stages(test_context) -> dict[str, dict[str, dict]]:
    return {stage: synthesized(test_context, stage) for stage in ("test", "prod")}


def role_names(templates: dict[str, dict]) -> set[str]:
    return {
        r["Properties"].get("RoleName")
        for t in templates.values()
        for r in t["Resources"].values()
        if r["Type"] == "AWS::IAM::Role"
    }


def logical_ids(templates: dict[str, dict]) -> set[str]:
    return {i for t in templates.values() for i in t["Resources"]}


def test_the_roles_of_the_checks_exist_in_the_test_release_stage_only(stages):
    scaffolding = {f"pii-token-{ENV}-tester", f"pii-token-{ENV}-probe"}
    assert scaffolding <= role_names(stages["test"])
    assert not scaffolding & role_names(stages["prod"])


def test_the_probe_log_group_and_the_probes_model_access_exist_in_the_test_release_stage_only(
    stages, test_context
):
    c = test_context
    probe_group = names(ENV, c["account"], c["region"], c["loginSuffix"], "prod").probe_group
    for stage, present in (("test", True), ("prod", False)):
        ids = logical_ids(stages[stage])
        assert any(i.startswith("RegexProbe") for i in ids) is present
        assert any(i.startswith("ProbeModelPolicy") for i in ids) is present
        assert (probe_group in json.dumps(stages[stage])) is present


def test_the_scripted_model_is_refused_in_the_prod_release_stage(test_context):
    with pytest.raises(ValueError, match="scriptedModel"):
        synthesized(test_context, "prod", scriptedModel="1")


def test_a_policy_variant_is_refused_in_the_prod_release_stage(test_context):
    with pytest.raises(ValueError, match="policyVariant"):
        synthesized(test_context, "prod", policyVariant="p1")
