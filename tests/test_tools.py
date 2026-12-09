from types import SimpleNamespace

import pytest

from lambdas.tools import TOOL_SCHEMAS, TOOLS, lambda_handler


def context(tool_name: str) -> SimpleNamespace:
    custom = {"bedrockAgentCoreMessageVersion": "1.0", "bedrockAgentCoreToolName": tool_name}
    return SimpleNamespace(client_context=SimpleNamespace(custom=custom))


def test_get_claim():
    claim = lambda_handler({"claimId": "CLM-1001"}, context("Claims___get_claim"))
    assert claim["claimantName"] == "Jane Doe"
    assert "12025550143" in claim["description"]


def test_find_by_national_id():
    found = lambda_handler({"nationalId": "12345678903"}, context("Policies___find_by_national_id"))
    assert found == {"policies": [{"policyId": "POL-77", "holderName": "Jane Doe"}]}


def test_find_with_token_or_other_value_finds_nothing():
    ctx = context("Policies___find_by_national_id")
    assert lambda_handler({"nationalId": "NATIONAL_ID_0a1b2c3d-4e5f6a7b"}, ctx) == {"policies": []}
    assert lambda_handler({"nationalId": "00000000000"}, ctx) == {"policies": []}


@pytest.mark.parametrize("name", ["Claims___delete_claim", "get_claim", "Claims___"])
def test_unknown_tool_fails(name):
    with pytest.raises(ValueError):
        lambda_handler({"claimId": "CLM-1001"}, context(name))


def test_unknown_claim_is_a_result():
    out = lambda_handler({"claimId": "CLM-9999"}, context("Claims___get_claim"))
    assert out == {"error": "claim not found"}


def test_an_unknown_claim_does_not_return_the_argument():
    # The interceptor restores tokens in the arguments: an echo would hand the value back.
    out = lambda_handler({"claimId": "Jane Doe"}, context("Claims___get_claim"))
    assert "Jane Doe" not in str(out)


def test_every_schema_has_a_handler():
    names = {tool["name"] for tools in TOOL_SCHEMAS.values() for tool in tools}
    assert names == set(TOOLS)
