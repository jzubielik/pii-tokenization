"""How the agent reaches the model in the account's region (read-only; runs before a deploy).

In-Region when the foundation model supports on-demand inference there; otherwise through the
system-defined geographic inference profile that serves it, whose destination Regions come
from the account (ListInferenceProfiles), not from a table in this repository. Prints JSON for
the CDK context modelRoute:

  {"modelId": ..., "profileArn": ... | null, "modelArns": [...]}

The IAM grant follows the Bedrock guide for geographic cross-Region inference: the profile,
and the model in every destination Region with the condition bedrock:InferenceProfileArn.
"""

import json
import os
import sys
from typing import Any

import boto3

from infra.config import model


def in_region(bedrock: Any, model: str) -> dict[str, Any] | None:
    try:
        details = bedrock.get_foundation_model(modelIdentifier=model)["modelDetails"]
    except bedrock.exceptions.ResourceNotFoundException:
        return None
    if "ON_DEMAND" not in details.get("inferenceTypesSupported", []):
        return None
    return {"modelId": model, "profileArn": None, "modelArns": [details["modelArn"]]}


def through_profile(bedrock: Any, model: str) -> dict[str, Any] | None:
    suffix = f"foundation-model/{model}"
    paginator = bedrock.get_paginator("list_inference_profiles")
    for page in paginator.paginate(typeEquals="SYSTEM_DEFINED"):
        for profile in page["inferenceProfileSummaries"]:
            arns = [m["modelArn"] for m in profile["models"]]
            # A geographic profile of this model only; global profiles route worldwide.
            if profile["inferenceProfileId"].startswith("global."):
                continue
            if arns and all(arn.endswith(suffix) for arn in arns):
                return {
                    "modelId": profile["inferenceProfileId"],
                    "profileArn": profile["inferenceProfileArn"],
                    "modelArns": sorted(arns),
                }
    return None


def route(bedrock: Any, model: str) -> dict[str, Any]:
    found = in_region(bedrock, model) or through_profile(bedrock, model)
    if found is None:
        raise SystemExit(f"{model} is neither in this Region nor in a geographic profile here")
    return found


if __name__ == "__main__":
    print(json.dumps(route(boto3.client("bedrock"), model(os.environ))))
    sys.exit(0)
