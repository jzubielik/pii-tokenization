import json

from scripts.probe_mcp_protocol import requests, summary


def test_each_request_of_the_project_version_carries_it_in_header_and_meta():
    for body, headers in requests():
        if body["method"] == "initialize":
            continue
        version = body["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"]
        assert headers["MCP-Protocol-Version"] == version == "2026-07-28"
        assert headers["Mcp-Method"] == body["method"]


def test_the_earlier_handshake_is_sent_with_its_own_version():
    [(body, headers)] = [r for r in requests() if r[0]["method"] == "initialize"]
    assert headers == {"MCP-Protocol-Version": body["params"]["protocolVersion"]}
    assert body["params"]["protocolVersion"] != "2026-07-28"


def test_the_summary_names_the_parts_of_a_result_without_their_values():
    answer = {"jsonrpc": "2.0", "id": 3, "result": {
        "isError": False, "content": [{"type": "text", "text": "Jane Doe"}],
        "resultType": "complete"}}  # fmt: skip
    [row] = summary([{"request": {"method": "tools/call"}, "status": 200,
                      "responseBody": json.dumps(answer)}])  # fmt: skip
    assert row["resultParts"] == ["content", "isError", "resultType"]
    assert row["resultType"] == "complete"
    assert "Jane Doe" not in json.dumps(row)


def test_an_answer_that_is_no_json_is_summarized_as_without_result():
    [row] = summary([{"request": {"method": "tools/list"}, "status": 502, "responseBody": "x"}])
    assert (row["status"], row["resultParts"]) == (502, None)
