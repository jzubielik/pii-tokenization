import pytest

from scripts.adopt import cdk_mappings, group_mappings, key_imports

TABLE = "arn:aws:dynamodb:us-east-2:111122223333:table/pii-token-dev-vault"
POOL = "arn:aws:cognito-idp:us-east-2:111122223333:userpool/us-east-2_AbCdEf123"
MEMORY = "arn:aws:bedrock-agentcore:us-east-2:111122223333:memory/pii_token_dev_memory-Ab12Cd34Ef"


def templates() -> dict:
    return {
        "PiiToken-dev-Users": {"Resources": {"PoolD3F588B8": {"Type": "AWS::Cognito::UserPool"}}},
        "PiiToken-dev-Vault": {
            "Resources": {
                "Vault23237E5B": {"Type": "AWS::DynamoDB::GlobalTable"},
                "Interceptor": {"Type": "AWS::Lambda::Function"},
            }
        },
        "PiiToken-dev-Agent": {
            "Resources": {"Memory1234": {"Type": "AWS::BedrockAgentCore::Memory"}}
        },
    }


def test_each_retained_resource_maps_to_its_stack_and_identifier():
    assert cdk_mappings(templates(), [TABLE, POOL, MEMORY]) == {
        "PiiToken-dev-Users": {"PoolD3F588B8": {"UserPoolId": "us-east-2_AbCdEf123"}},
        "PiiToken-dev-Vault": {"Vault23237E5B": {"TableName": "pii-token-dev-vault"}},
        "PiiToken-dev-Agent": {"Memory1234": {"MemoryArn": MEMORY}},
    }


def test_a_stack_without_retained_resources_has_no_mapping():
    assert cdk_mappings(templates(), [POOL]) == {
        "PiiToken-dev-Users": {"PoolD3F588B8": {"UserPoolId": "us-east-2_AbCdEf123"}},
    }


REGISTER = "arn:aws:dynamodb:us-east-2:111122223333:table/pii-token-dev-erasures"


def test_tables_of_one_stack_map_by_their_names():
    named = templates()
    named["PiiToken-dev-Vault"]["Resources"] = {
        "Vault23237E5B": {"Type": "AWS::DynamoDB::GlobalTable",
                          "Properties": {"TableName": "pii-token-dev-vault"}},
        "Erasures5A1B2C3D": {"Type": "AWS::DynamoDB::GlobalTable",
                             "Properties": {"TableName": "pii-token-dev-erasures"}},
    }  # fmt: skip
    assert cdk_mappings(named, [REGISTER, TABLE]) == {
        "PiiToken-dev-Vault": {
            "Erasures5A1B2C3D": {"TableName": "pii-token-dev-erasures"},
            "Vault23237E5B": {"TableName": "pii-token-dev-vault"},
        }
    }
    stray = "arn:aws:dynamodb:us-east-2:111122223333:table/pii-token-dev-other"
    with pytest.raises(SystemExit, match="no single"):
        cdk_mappings(named, [stray])


def test_two_retained_resources_of_one_type_are_refused():
    other = "arn:aws:cognito-idp:us-east-2:111122223333:userpool/us-east-2_Other"
    with pytest.raises(SystemExit):
        cdk_mappings(templates(), [POOL, other])


VAULT = "Encryption of the pii-token-dev-vault table"
MEMORY_KEY = "Encryption of the pii_token_dev_memory events"


def test_keys_are_told_apart_by_spec_and_description():
    keys = [("k-hmac", "HMAC_256", "HMAC key"), ("k-vault", "SYMMETRIC_DEFAULT", VAULT),
            ("k-mem", "SYMMETRIC_DEFAULT", MEMORY_KEY)]  # fmt: skip
    assert key_imports(keys) == {"HmacKey": "k-hmac", "VaultKey": "k-vault", "MemoryKey": "k-mem"}


def test_a_doubled_key_is_refused():
    with pytest.raises(SystemExit):
        key_imports([("a", "HMAC_256", "HMAC key"), ("b", "HMAC_256", "HMAC key")])


def test_groups_of_an_adopted_pool_map_by_pool_and_name():
    users = {"Resources": {
        "PoolD3F588B8": {"Type": "AWS::Cognito::UserPool"},
        "AdjustersFA1ECED8": {"Type": "AWS::Cognito::UserPoolGroup",
                              "Properties": {"GroupName": "adjusters"}},
    }}  # fmt: skip
    assert group_mappings(users, "us-east-2_AbCdEf123", ["adjusters", "other"]) == {
        "AdjustersFA1ECED8": {"UserPoolId": "us-east-2_AbCdEf123", "GroupName": "adjusters"},
    }


def test_a_group_missing_from_the_pool_is_left_to_deploy():
    users = {"Resources": {"G": {"Type": "AWS::Cognito::UserPoolGroup",
                                 "Properties": {"GroupName": "adjusters"}}}}  # fmt: skip
    assert group_mappings(users, "us-east-2_AbCdEf123", []) == {}


def test_key_import_template_names_only_the_key_administrator():
    from infra.naming import names
    from scripts.adopt import import_template

    n = names("dev", "111122223333", "us-east-2", "abcdef12", "test")
    keys = {"VaultKey1": {"KeyId": "k1", "Hmac": False}, "HmacKey2": {"KeyId": "k2", "Hmac": True}}
    t = import_template(n, keys)["Resources"]
    for r in t.values():
        assert (r["DeletionPolicy"], r["UpdateReplacePolicy"]) == ("Retain", "Retain")
        (st,) = r["Properties"]["KeyPolicy"]["Statement"]
        assert st["Principal"] == {
            "AWS": "arn:aws:iam::111122223333:role/pii-token/pii-token-key-admin"
        }
    assert t["HmacKey2"]["Properties"]["KeySpec"] == "HMAC_256"
    assert "KeySpec" not in t["VaultKey1"]["Properties"]


def test_import_without_a_plan_stops(tmp_path, monkeypatch):
    import pytest

    from scripts import adopt

    monkeypatch.setattr(adopt, "ROOT", tmp_path)
    with pytest.raises(SystemExit, match="make import-plan"):
        adopt.read_plan("dev")
