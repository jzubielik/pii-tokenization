import json

import pytest

from scripts.run import expected_status


@pytest.mark.parametrize(
    ("user", "direct", "status"),
    [
        ("adjuster", False, 200),
        ("intern", False, 403),
        ("adjuster", True, 401),
        ("intern", True, 401),
    ],
)
def test_expected_status(user, direct, status):
    assert expected_status(user, direct) == status


def test_the_texts_of_a_session_are_read_from_the_stored_messages():
    from datetime import UTC, datetime

    from scripts.run import message_texts

    def event(second: int, payload: dict) -> dict:
        return {"eventTimestamp": datetime(2026, 12, 12, 0, 0, second, tzinfo=UTC),
                "payload": [payload]}  # fmt: skip

    def message(role: str, content: list[dict]) -> dict:
        stored = {"message": {"role": role, "content": content}, "message_id": 0}
        return {"conversational": {"role": role.upper(), "content": {"text": json.dumps(stored)}}}

    events = [
        event(4, message("assistant", [{"text": "NAME_1 holds POL-77."}])),
        event(1, message("user", [{"text": "Who holds the policy?"}])),
        event(0, {"blob": json.dumps({"session_id": "s"})}),
        event(2, message("assistant", [{"toolUse": {"name": "get_claim", "input": {}}}])),
        event(3, message("user", [{"toolResult": {"content": [{"text": "{}"}]}}])),
    ]
    assert message_texts(events) == [
        ("user", "Who holds the policy?"),
        ("assistant", "NAME_1 holds POL-77."),
    ]


def test_a_stored_message_is_readable_text_for_a_scan_for_values():
    from scripts.run import readable

    stored = json.dumps({"message": {"role": "user", "content": [{"text": "Zażółć Gęślą"}]}})
    assert "Zażółć" not in stored
    event = {"eventId": "1", "payload": [{"conversational": {"content": {"text": stored}}}]}
    assert "Zażółć Gęślą" in readable(event)
    plain = {"payload": [{"conversational": {"content": {"text": "not json"}}}]}
    assert "not json" in readable(plain)
    assert "state" in readable({"payload": [{"blob": '{"state": 1}'}]})
