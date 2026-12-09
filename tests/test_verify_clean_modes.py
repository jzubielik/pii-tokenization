import pytest

from scripts import verify_clean


class Sts:
    def get_caller_identity(self):
        return {"Account": "111122223333"}


class Session:
    def client(self, name):
        assert name == "sts", "an unknown check calls no other service"
        return Sts()


def test_unknown_check_is_refused(monkeypatch):
    monkeypatch.setenv("ACCOUNT", "111122223333")
    monkeypatch.setattr(verify_clean.boto3, "Session", Session)
    with pytest.raises(SystemExit, match="unknown check"):
        verify_clean.main(["clean"])


def test_the_two_checks_have_separate_scopes():
    account_kinds = {"stack", "tagged", "project role", "assets bucket", "image repository",
                     "bootstrap role", "account log group", "account setting"}  # fmt: skip

    class Any:
        def client(self, name):
            return object()

    assert set(verify_clean.account_checks(Any())) == account_kinds
    assert "account setting" not in verify_clean.env_checks(Any(), "pr-1")
