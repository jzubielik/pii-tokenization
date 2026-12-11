import base64
import hashlib
import json
import urllib.parse

from scripts.auth import CACHE_ROOT, Endpoints, _cache_path, authorize_url, pkce_pair

ANY = "0.0.0.0"  # noqa: S104 - an argument compared, not bound


def test_pkce_challenge_is_the_s256_of_the_verifier():
    verifier, challenge = pkce_pair()
    digest = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=")
    assert challenge == digest.decode()


def test_authorize_url_binds_the_external_audience():
    url = authorize_url(
        Endpoints("https://d", "c"), "ch", "st", "https://pii-token-dev.invalid/agent"
    )
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
    assert q["resource"] == ["https://pii-token-dev.invalid/agent"]
    assert q["code_challenge_method"] == ["S256"] and q["scope"] == ["openid"]
    assert q["redirect_uri"] == ["http://localhost:8976/callback"]


def test_tokens_are_cached_per_environment_and_user():
    assert _cache_path("dev", "adjuster") == CACHE_ROOT / "dev" / "adjuster.json"
    assert json.dumps(str(CACHE_ROOT)).endswith('pii-tokenization"')


def test_the_listener_is_on_loopback_unless_another_address_is_given(monkeypatch, capsys):
    import scripts.auth as auth

    seen = []

    def wait_for_code(state, host):
        seen.append(host)
        raise auth.LoginError("stop here")

    monkeypatch.setattr(auth, "wait_for_code", wait_for_code)
    base = ["--login-domain", "https://d", "--client-id", "c", "--audience", "https://a"]
    base += ["--env", "dev", "--user", "adjuster", "--print-url"]
    assert auth.main(base) == 1
    assert auth.main([*base, "--listen-host", ANY]) == 1
    assert seen == ["127.0.0.1", ANY]
    assert "Open this address" in capsys.readouterr().out
