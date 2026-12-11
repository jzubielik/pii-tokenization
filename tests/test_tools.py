import json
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
    assert found == {
        "policies": [{"policyId": "POL-77", "holderName": "Jane Doe", "validUntil": "2027-06-30"}]
    }


def test_find_with_token_or_other_value_finds_nothing():
    ctx = context("Policies___find_by_national_id")
    token = "NATIONAL_ID_0a1b2c3d-4e5f6a7b-8c9d0e1f"
    assert lambda_handler({"nationalId": token}, ctx) == {"policies": []}
    assert lambda_handler({"nationalId": "00000000000"}, ctx) == {"policies": []}


@pytest.mark.parametrize("name", ["Claims___delete_claim", "get_claim", "Claims___"])
def test_unknown_tool_fails(name):
    with pytest.raises(ValueError):
        lambda_handler({"claimId": "CLM-1001"}, context(name))


def test_the_sample_data_is_a_file_in_the_functions_package():
    from infra.stacks.vault import LAMBDA_PACKAGES
    from lambdas.tools import CLAIMS, DATA, POLICIES

    assert DATA.parent.name in LAMBDA_PACKAGES and DATA.suffix == ".json"
    data = json.loads(DATA.read_text())
    assert data == {"claims": list(CLAIMS.values()), "policies": POLICIES}
    assert all(cid == c["claimId"] for cid, c in CLAIMS.items())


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


def schema_fields(schema: dict) -> set[str]:
    """Every property name in a schema, at any depth."""
    found = set()
    for name, prop in schema.get("properties", {}).items():
        found |= {name} | schema_fields(prop)
    return found | (schema_fields(schema["items"]) if "items" in schema else set())


def document_fields(node) -> set[str]:
    if isinstance(node, dict):
        return set(node) | {f for v in node.values() for f in document_fields(v)}
    if isinstance(node, list):
        return {f for v in node for f in document_fields(v)}
    return set()


def test_every_field_a_tool_declares_is_classified():
    from lambdas.tools import TOOL_SCHEMAS
    from piitoken.identifiers import Identifiers

    ids = Identifiers.load()
    for specs in TOOL_SCHEMAS.values():
        for spec in specs:
            assert spec["outputSchema"]["type"] == "object"
            for field in schema_fields(spec["outputSchema"]):
                assert ids.classify(field) is not None, (spec["name"], field)


def test_a_tool_returns_only_the_fields_it_declares():
    from lambdas.tools import TOOL_SCHEMAS

    declared = {
        f"{target}___{spec['name']}": schema_fields(spec["outputSchema"])
        for target, specs in TOOL_SCHEMAS.items()
        for spec in specs
    }
    calls = [
        ("Claims___get_claim", {"claimId": "CLM-1001"}),
        ("Claims___get_claim", {"claimId": "CLM-9999"}),
        ("Policies___find_by_national_id", {"nationalId": "12345678903"}),
        ("Policies___find_by_national_id", {"nationalId": "0"}),
    ]
    for name, args in calls:
        assert document_fields(lambda_handler(args, context(name))) <= declared[name], name


def test_every_argument_that_accepts_tokens_is_an_argument_of_a_tool():
    from lambdas.tools import TOOL_SCHEMAS
    from piitoken.identifiers import Identifiers

    ids = Identifiers.load()
    arguments = {
        field for specs in TOOL_SCHEMAS.values() for spec in specs
        for field in schema_fields(spec["inputSchema"])
    }  # fmt: skip
    kinds = set(ids.fields.values()) | set(ids.guardrail_types) | {p.name for p in ids.patterns}
    assert set(ids.argument_kinds) <= arguments
    assert {kind for accepted in ids.argument_kinds.values() for kind in accepted} <= kinds


def test_no_tool_argument_is_copied_into_a_request_header():
    """On MCP 2026-07-28 a client copies an argument annotated with x-mcp-header into an HTTP
    header of the tools/call; the request interceptor restores tokens in the body only, and
    receives the headers as they are."""
    assert "x-mcp-header" not in json.dumps(TOOL_SCHEMAS)
