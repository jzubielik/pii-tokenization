import pytest

from infra.naming import names
from scripts.keys import approved, require_key_admin, require_prod


def test_only_the_key_administrator_deploys_the_keys():
    require_key_admin("arn:aws:sts::1:assumed-role/pii-token-key-admin/s")
    for arn in (
        "arn:aws:sts::1:assumed-role/pii-token-pipeline-sso/s",
        "arn:aws:sts::1:assumed-role/AWSReservedSSO_Admin_0123456789abcdef/me",
        "arn:aws:iam::1:user/pii-token-key-admin",
    ):
        with pytest.raises(SystemExit):
            require_key_admin(arn)


def test_make_keys_is_for_the_prod_release_stage():
    require_prod(names("prod", "111122223333", "us-east-2", "abcdef12", "prod"))
    with pytest.raises(SystemExit, match="make deploy"):
        require_prod(names("prod", "111122223333", "us-east-2", "abcdef12", "test"))


CHANGE = [{"ResourceChange": {"Action": "Add", "ResourceType": "AWS::KMS::Key",
                              "LogicalResourceId": "VaultKey1"}}]  # fmt: skip


def test_without_a_terminal_only_approve_never_applies():
    assert approved(CHANGE, interactive=False, approve="never")
    assert not approved(CHANGE, interactive=False, approve="")
