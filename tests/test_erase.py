import io

import pytest

from infra.naming import names
from piitoken.identifiers import Identifiers
from scripts.erase import checked_kind, hmac_key_arn, read_value


def test_only_a_kind_a_token_can_have_is_accepted():
    kinds = Identifiers.load().kinds()
    assert checked_kind("NAME", kinds) == "NAME"
    with pytest.raises(SystemExit, match="KIND must be one of"):
        checked_kind("name", kinds)
    with pytest.raises(SystemExit):
        checked_kind("", kinds)


def test_the_value_is_the_whole_input_without_its_final_line_break():
    assert read_value(io.StringIO("Jane Doe\n"), interactive=False) == "Jane Doe"
    assert read_value(io.StringIO(" 12 Example Street "), interactive=False) == (
        " 12 Example Street "
    )
    for empty in ("", "\n", "  \n"):
        with pytest.raises(SystemExit, match="no value"):
            read_value(io.StringIO(empty), interactive=False)


def test_a_typed_value_is_not_echoed(monkeypatch):
    monkeypatch.setattr("scripts.erase.getpass.getpass", lambda prompt: "Jane Doe")
    assert read_value(io.StringIO("ignored"), interactive=True) == "Jane Doe"


class FakeCfn:
    def describe_stacks(self, StackName):
        assert StackName == "PiiToken-dev-Keys"
        return {"Stacks": [{"Outputs": [
            {"OutputKey": "VaultKeyArn", "OutputValue": "arn:vault"},
            {"OutputKey": "HmacKeyArn", "OutputValue": "arn:hmac"},
        ]}]}  # fmt: skip


def test_the_hmac_key_comes_from_the_keys_stack():
    n = names("dev", "111122223333", "us-east-2", "abcdef12", "test")
    assert hmac_key_arn(FakeCfn(), n) == "arn:hmac"
