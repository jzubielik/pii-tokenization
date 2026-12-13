import json

from scripts import auth
from scripts.auth import Endpoints, access_token

LOGIN = Endpoints("https://login.example", "client-1")
NOW = 1_000_000.0


def cached(monkeypatch, tmp_path, seconds_left: float) -> list[dict]:
    monkeypatch.setattr(auth, "CACHE_ROOT", tmp_path)
    path = tmp_path / "dev" / "adjuster.json"
    path.parent.mkdir()
    path.write_text(
        json.dumps(
            {
                "client_id": "client-1",
                "access_token": "old",
                "id_token": "id",
                "refresh_token": "refresh",
                "expires_at": NOW + seconds_left,
            }
        )
    )
    sent: list[dict] = []

    def post_form(url: str, form: dict) -> dict:
        sent.append(form)
        return {"access_token": "new", "expires_in": 3600}

    monkeypatch.setattr(auth, "_post_form", post_form)
    return sent


def test_a_token_the_gateways_would_refuse_before_a_call_ends_is_refreshed(monkeypatch, tmp_path):
    # 60 seconds of the gateways' refusal before expiry and 60 seconds of the longest call.
    sent = cached(monkeypatch, tmp_path, seconds_left=120)
    assert access_token(LOGIN, "dev", "adjuster", now=lambda: NOW) == "new"
    assert sent[0]["grant_type"] == "refresh_token"


def test_a_token_with_time_for_a_whole_call_is_used_as_it_is(monkeypatch, tmp_path):
    sent = cached(monkeypatch, tmp_path, seconds_left=auth.MIN_VALIDITY + 1)
    assert access_token(LOGIN, "dev", "adjuster", now=lambda: NOW) == "old"
    assert sent == []
