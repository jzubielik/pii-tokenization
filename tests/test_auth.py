import base64
import hashlib
import json
import urllib.parse

from scripts.auth import CACHE_ROOT, Endpoints, _cache_path, authorize_url, pkce_pair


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
