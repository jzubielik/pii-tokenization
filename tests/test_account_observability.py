import json

from infra.config import cloudwatch_identifiers, cloudwatch_managed_identifiers
from scripts.account_observability import ours, protection_policy, template


def test_protection_policy_audits_and_masks_managed_and_custom_identifiers():
    policy = protection_policy()
    managed = [
        f"arn:aws:dataprotection::aws:data-identifier/{name}"
        for name in cloudwatch_managed_identifiers()
    ]
    custom = [rule["name"] for rule in cloudwatch_identifiers()]
    assert len(managed) == 4
    for statement in policy["Statement"]:
        assert statement["DataIdentifier"] == managed + custom
    assert [i["Name"] for i in policy["Configuration"]["CustomDataIdentifier"]] == custom


def test_invocation_log_group_has_no_environment():
    r = template()["Resources"]
    group = r["InvocationLogs"]["Properties"]
    assert group["LogGroupName"] == "/pii-token/bedrock-invocations"
    assert group["RetentionInDays"] == 1
    custom = group["DataProtectionPolicy"]["Configuration"]["CustomDataIdentifier"]
    assert [i["Regex"] for i in custom] == [r["regex"] for r in cloudwatch_identifiers()]
    role = r["InvocationLogRole"]["Properties"]
    assert role["RoleName"] == "pii-token-bedrock-logging" and role["Path"] == "/pii-token/"
    writes = json.dumps(role["Policies"])
    assert "/pii-token/bedrock-invocations:log-stream:*" in writes
    [doc] = [p["PolicyDocument"] for p in role["Policies"]]
    [key] = [s for s in doc["Statement"] if s.get("Sid") == "OwnLogGroupKey"]
    assert key["Action"] == "kms:GenerateDataKey"
    assert key["Resource"] == {"Fn::GetAtt": ["InvocationLogKey", "Arn"]}
    assert "kms:ViaService" in key["Condition"]["StringEquals"]
    assert key["Condition"]["ArnEquals"]["kms:EncryptionContext:aws:logs:arn"] == {
        "Fn::Sub": "arn:${AWS::Partition}:logs:${AWS::Region}:${AWS::AccountId}"
        ":log-group:/pii-token/bedrock-invocations"
    }


def test_xray_writes_only_the_span_groups():
    policy = template()["Resources"]["TransactionSearchPolicy"]["Properties"]["PolicyDocument"]
    doc = json.loads(policy["Fn::Sub"])
    [s] = doc["Statement"]
    assert s["Principal"] == {"Service": "xray.amazonaws.com"}
    assert s["Action"] == "logs:PutLogEvents"
    assert [r.split("log-group:")[1] for r in s["Resource"]] == [
        "aws/spans:*",
        "/aws/application-signals/data:*",
    ]
    assert ":xray:" in s["Condition"]["ArnLike"]["aws:SourceArn"]


def test_only_this_projects_invocation_log_counts_as_ours():
    assert ours({"cloudWatchConfig": {"logGroupName": "/pii-token/bedrock-invocations"}})
    assert not ours({"cloudWatchConfig": {"logGroupName": "/other/invocations"}})
    assert not ours({"s3Config": {"bucketName": "x"}})
    assert not ours(None)
