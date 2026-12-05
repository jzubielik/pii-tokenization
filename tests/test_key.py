import pytest

from infra.naming import names
from scripts.key import KEY_BYTES, put_key


class FakeSsm:
    def __init__(self, present=False):
        self.present = present
        self.calls = []

    def describe_parameters(self, ParameterFilters):
        return {"Parameters": [{"Name": ParameterFilters[0]["Values"][0]}] if self.present else []}

    def put_parameter(self, **kwargs):
        self.calls.append(kwargs)


NAME = names("dev", "123456789012", "us-east-2", "0a1b2c3d").key_parameter


def test_name_matches_naming():
    assert NAME == "/pii-token/dev/hmac-key"


def test_creates_a_secure_standard_hex_key():
    ssm = FakeSsm()
    assert put_key(ssm, NAME, rotate=False) == "created"
    (call,) = ssm.calls
    assert call["Type"] == "SecureString" and call["Tier"] == "Standard"
    assert call["Overwrite"] is False
    assert len(bytes.fromhex(call["Value"])) == KEY_BYTES


def test_existing_key_is_kept_without_rotate():
    ssm = FakeSsm(present=True)
    with pytest.raises(SystemExit):
        put_key(ssm, NAME, rotate=False)
    assert ssm.calls == []


def test_rotate_replaces_the_key():
    ssm = FakeSsm(present=True)
    assert put_key(ssm, NAME, rotate=True) == "replaced"
    assert ssm.calls[0]["Overwrite"] is True and "Tags" not in ssm.calls[0]
