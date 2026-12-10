"""The prompt injection scenarios of make injection: each ends as docs/threat-model.md states."""

import pytest

from lambdas import tools
from scripts.injection import CLAIM, SCENARIOS, claim_description, run


@pytest.mark.parametrize("scenario", SCENARIOS, ids=[s.name for s in SCENARIOS])
def test_each_scenario_ends_as_the_threat_model_states(scenario):
    assert scenario.holds(run(scenario))


def test_the_planted_description_is_put_back():
    before = tools.CLAIMS[CLAIM]["description"]
    with claim_description("changed"):
        assert tools.CLAIMS[CLAIM]["description"] == "changed"
    assert tools.CLAIMS[CLAIM]["description"] == before
