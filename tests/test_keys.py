import pytest

from infra.naming import names
from scripts.keys import (
    approved,
    changes_of,
    destroyed_keys,
    principals_for,
    require_key_admin,
    require_prod,
)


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


def test_the_keys_stack_is_synthesized_with_the_erasers_own_principals():
    n = names("prod", "111122223333", "us-east-2", "abcdef12", "prod")
    eraser = "arn:aws:iam::111122223333:role/team/privacy"
    found = principals_for(n, "Keys", {"ERASER_PRINCIPALS": eraser})
    assert found["eraser"] == [eraser]
    assert found["auditor"] == ["arn:aws:iam::111122223333:role/unused"]
    # The Backup stack has no eraser role: a placeholder is enough.
    assert principals_for(n, "Backup", {})["eraser"] == ["arn:aws:iam::111122223333:role/unused"]
    with pytest.raises(SystemExit, match="ERASER_PRINCIPALS"):
        principals_for(n, "Keys", {})


CHANGE = [{"ResourceChange": {"Action": "Add", "ResourceType": "AWS::KMS::Key",
                              "LogicalResourceId": "VaultKey1"}}]  # fmt: skip


def test_without_a_terminal_only_approve_never_applies():
    assert approved(CHANGE, interactive=False, approve="never")
    assert not approved(CHANGE, interactive=False, approve="")


def test_a_stack_without_outputs_has_its_keys_found_by_tag():
    assert destroyed_keys(["arn:key/1"], lambda: ["arn:key/2"]) == ["arn:key/1"]
    assert destroyed_keys([], lambda: ["arn:key/2"]) == ["arn:key/2"]


def test_every_page_of_a_change_set_is_read():
    class Waiter:
        def wait(self, **kwargs) -> None:
            pass

    class Cfn:
        def get_waiter(self, name: str) -> Waiter:
            return Waiter()

        def describe_change_set(self, **kwargs) -> dict:
            if "NextToken" not in kwargs:
                return {"Changes": [{"n": 1}], "NextToken": "second"}
            assert kwargs["NextToken"] == "second"
            return {"Changes": [{"n": 2}]}

    assert changes_of(Cfn(), "PiiToken-prod-Keys") == [{"n": 1}, {"n": 2}]
