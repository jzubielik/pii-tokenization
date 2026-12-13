import json

import pytest

from infra.config import DEFAULT_MODEL, model
from infra.stacks.agent import model_statements
from scripts.model_route import route

MODEL = "amazon.nova-micro-v1:0"


def test_the_model_is_the_environments_setting_or_the_default():
    assert model({"MODEL": "amazon.nova-lite-v1:0"}) == "amazon.nova-lite-v1:0"
    assert model({"MODEL": ""}) == model({}) == DEFAULT_MODEL == MODEL


FM = "arn:aws:bedrock:{}::foundation-model/amazon.nova-micro-v1:0"


class NotFound(Exception):
    pass


class FakeBedrock:
    """GetFoundationModel and ListInferenceProfiles as one Region answers them."""

    exceptions = type("E", (), {"ResourceNotFoundException": NotFound})

    def __init__(self, on_demand: bool | None, profiles: list[dict]):
        self.on_demand = on_demand
        self.profiles = profiles

    def get_foundation_model(self, modelIdentifier):
        if self.on_demand is None:
            raise NotFound()
        types = ["ON_DEMAND"] if self.on_demand else ["INFERENCE_PROFILE"]
        return {"modelDetails": {"modelArn": FM.format("here-1"), "inferenceTypesSupported": types}}

    def get_paginator(self, name):
        profiles = self.profiles

        class Pages:
            def paginate(self, typeEquals):
                assert typeEquals == "SYSTEM_DEFINED"
                return [{"inferenceProfileSummaries": profiles}]

        return Pages()


def profile(profile_id: str, regions: list[str], model: str = MODEL) -> dict:
    return {
        "inferenceProfileId": profile_id,
        "inferenceProfileArn": f"arn:aws:bedrock:here-1:1:inference-profile/{profile_id}",
        "models": [{"modelArn": f"arn:aws:bedrock:{r}::foundation-model/{model}"} for r in regions],
    }


def test_in_region_when_on_demand():
    found = route(FakeBedrock(True, []), MODEL)
    assert found == {"modelId": MODEL, "profileArn": None, "modelArns": [FM.format("here-1")]}


def test_geographic_profile_with_its_destinations():
    profiles = [
        profile("global.amazon.nova-micro-v1:0", ["a-1", "b-1"]),
        profile("us.other-model", ["a-1"], model="other-model"),
        profile("us.amazon.nova-micro-v1:0", ["us-west-2", "us-east-1", "here-1"]),
    ]
    found = route(FakeBedrock(False, profiles), MODEL)
    assert found["modelId"] == "us.amazon.nova-micro-v1:0"
    assert found["profileArn"].endswith("inference-profile/us.amazon.nova-micro-v1:0")
    assert found["modelArns"] == sorted(FM.format(r) for r in ["us-west-2", "us-east-1", "here-1"])


def test_no_route_stops():
    with pytest.raises(SystemExit):
        route(FakeBedrock(None, [profile("global.amazon.nova-micro-v1:0", ["a-1"])]), MODEL)


def test_statements_in_region():
    [statement] = model_statements({"modelId": MODEL, "modelArns": [FM.format("here-1")]})
    assert statement.to_json()["Resource"] == FM.format("here-1")
    assert "Condition" not in statement.to_json()


def test_statements_through_profile_are_conditioned():
    arn = "arn:aws:bedrock:here-1:1:inference-profile/us.amazon.nova-micro-v1:0"
    models = [FM.format(r) for r in ("us-east-1", "us-west-2")]
    first, second = (
        s.to_json()
        for s in model_statements({"modelId": "us.x", "profileArn": arn, "modelArns": models})
    )
    assert first["Resource"] == arn and "Condition" not in first
    assert second["Resource"] == models
    assert second["Condition"] == {"StringEquals": {"bedrock:InferenceProfileArn": arn}}
    assert json.dumps(first).count("foundation-model") == 0
