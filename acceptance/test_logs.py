"""No plain value where a question leaves a trace: the application logs of both gateways after
a scripted question (scripts/verify_gateway_logs.py), the agent's log group, the model
invocation log and Memory after a question answered by the model (scripts/verify_model_log.py),
and the Runtime's spans when the model itself writes a national ID
(scripts/verify_span_values.py)."""

from __future__ import annotations

from collections.abc import Callable

import pytest

from acceptance.conftest import Environment
from acceptance.support import Asked, stop_unless_ready
from scripts.mcp_call import post
from scripts.verify_gateway_logs import (
    entries_with_body,
    gateway_groups,
    plain_values,
    settled_entries,
)
from scripts.verify_model_log import PLACES, judge, places_of_run
from scripts.verify_span_values import measure


@pytest.fixture(scope="module")
def gateway_entries(environment: Environment, scripted_run: Asked) -> list[dict]:
    """The entries of both gateways since the scripted question, read by the auditor unmasked.
    They include the later questions of the run, which the same expectations hold for."""
    e = environment
    groups = stop_unless_ready(lambda: gateway_groups(e.session.client("logs"), e.name))
    auditor = e.role("auditor").client("logs")
    return settled_entries(auditor, list(groups.values()), scripted_run.start_ms)


def test_gateway_logs_have_entries_for_the_run(
    gateway_entries: list[dict], record_property: Callable[[str, object], None]
) -> None:
    record_property("entries", len(gateway_entries))
    assert gateway_entries


def test_restorer_records_who_received_the_values_of_which_tokens(
    scripted_run: Asked,
    restorer_records: Callable[..., list[dict]],
    adjuster_subject: str,
    record_property: Callable[[str, object], None],
) -> None:
    """The record of docs/runbook.md, Find who received a record: the restored answer names the
    user it was restored for, and a tool call with a restored argument names its caller."""
    start = scripted_run.start_ms
    answers = restorer_records(start, direction="agent-response", caller=adjuster_subject)
    calls = [r for r in restorer_records(start, direction="tool-request") if r.get("tokens")]
    record_property("answersWithCaller", len(answers))
    record_property("callsWithTokens", len(calls))
    record_property("callsWithCaller", sum(r.get("caller") == adjuster_subject for r in calls))
    assert any(r.get("tokens") for r in answers)
    assert calls and all(r.get("caller") == adjuster_subject for r in calls)


def test_tokenizer_records_who_received_which_record_under_which_tokens(
    scripted_run: Asked,
    tool_result_records: Callable[..., list[dict]],
    adjuster_subject: str,
    record_property: Callable[[str, object], None],
) -> None:
    """The access record of docs/runbook.md, Find who received a record: the result of the claim
    the scripted question names is logged with the user it was fetched for, the number of the
    claim and the tokens issued for its values."""
    results = tool_result_records(
        scripted_run.start_ms, direction="tool-response", caller=adjuster_subject
    )
    claims = [r for r in results if "CLM-1001" in r.get("records", {}).get("claimId", [])]
    record_property("resultsWithCaller", len(results))
    record_property("resultsOfTheClaim", len(claims))
    assert claims and all(r.get("tokens") for r in claims)


def test_gateway_logs_hold_no_request_or_response_body(gateway_entries: list[dict]) -> None:
    if not gateway_entries:
        pytest.skip("no entries to read")
    assert entries_with_body(gateway_entries) == 0


def test_gateway_logs_hold_no_plain_value(gateway_entries: list[dict]) -> None:
    if not gateway_entries:
        pytest.skip("no entries to read")
    assert plain_values(gateway_entries) == []


@pytest.fixture(scope="module")
def model_places(environment: Environment, outputs: dict, model_run: Asked) -> dict[str, dict]:
    assert model_run.status == 200, "the model's answer is what leaves the traces to read"
    e = environment
    return places_of_run(
        e.session, e.account, e.name, outputs["Agent"], model_run.session_id, model_run.start_ms
    )


@pytest.mark.paid
@pytest.mark.parametrize("place", PLACES)
def test_model_run_leaves_no_plain_value(
    place: str, model_places: dict[str, dict], record_property: Callable[[str, object], None]
) -> None:
    found = model_places[place]
    spans_have_token = bool(model_places["agent log group"].get("withToken"))
    failures, notes = judge(place, found, spans_have_token)
    for name, value in found.items():
        record_property(name, value)
    if notes:
        record_property("notes", notes)
    assert failures == []


@pytest.mark.paid
def test_national_id_written_by_model_is_masked_in_spans(
    environment: Environment,
    outputs: dict,
    entry_url: str,
    logins: dict[str, str],
    record_property: Callable[[str, object], None],
) -> None:
    e = environment

    def ask(question: str, headers: dict) -> dict:
        return post(entry_url, logins["adjuster"], {"prompt": question, "mode": "model"}, headers)

    result = measure(e.session, e.account, e.name, outputs["Agent"]["AgentLogGroup"], ask)
    for name, value in result.items():
        record_property(name, value)
    assert result["status"] == 200
    assert result["verdict"] == "masked"
