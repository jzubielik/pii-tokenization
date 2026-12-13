"""The trail of management events that make bootstrap creates on an account without one: the
rule on changes of the data keys receives its events through a trail."""

import json
from types import SimpleNamespace

import pytest
from botocore.exceptions import ClientError

from infra.naming import ACCOUNT_TRAIL, TRAIL_BUCKET_PREFIX, trail_bucket
from scripts import bootstrap
from scripts.bootstrap import (
    TRAIL_PARAMETER,
    TRAIL_RECORD,
    bucket_exists,
    management_trail,
    trail_parameter,
    writes_management_events,
)
from tests.test_bootstrap import load

REGION = "us-east-2"
RESOURCES = load("account.yaml")["Resources"]
TRAIL_ARN = (
    "arn:${AWS::Partition}:cloudtrail:${AWS::Region}:${AWS::AccountId}:trail/" + ACCOUNT_TRAIL
)
WRITES = {"EventSelectors": [{"IncludeManagementEvents": True, "ReadWriteType": "WriteOnly"}]}


def test_the_trail_and_its_bucket_exist_only_on_an_account_that_had_no_trail():
    template = load("account.yaml")
    assert template["Parameters"][TRAIL_PARAMETER]["Default"] == "false"
    assert template["Conditions"]["ManagementEventsTrail"] == [TRAIL_PARAMETER, "true"]
    for name in ("ManagementEventsTrail", "TrailBucket", "TrailBucketPolicy"):
        assert RESOURCES[name]["Condition"] == "ManagementEventsTrail"


def test_the_trail_logs_the_write_management_events_of_its_region():
    trail = RESOURCES["ManagementEventsTrail"]["Properties"]
    assert trail["TrailName"] == ACCOUNT_TRAIL
    assert trail["IsLogging"] is True
    assert trail["IsMultiRegionTrail"] is False
    assert trail["EventSelectors"] == WRITES["EventSelectors"]
    assert writes_management_events({"EventSelectors": trail["EventSelectors"]})
    # CloudTrail checks the bucket's policy when the trail is created.
    assert RESOURCES["ManagementEventsTrail"]["DependsOn"] == "TrailBucketPolicy"


def test_the_trail_bucket_is_private_encrypted_and_keeps_a_file_for_a_day():
    bucket = RESOURCES["TrailBucket"]
    properties = bucket["Properties"]
    name = trail_bucket("${AWS::AccountId}", "${AWS::Region}")
    assert properties["BucketName"] == name and name.startswith(TRAIL_BUCKET_PREFIX)
    assert set(properties["PublicAccessBlockConfiguration"].values()) == {True}
    assert len(properties["PublicAccessBlockConfiguration"]) == 4
    assert "ServerSideEncryptionByDefault" in json.dumps(properties["BucketEncryption"])
    assert properties["OwnershipControls"]["Rules"] == [{"ObjectOwnership": "BucketOwnerEnforced"}]
    (rule,) = properties["LifecycleConfiguration"]["Rules"]
    assert (rule["Status"], rule["ExpirationInDays"]) == ("Enabled", 1)
    # make unbootstrap deletes it once the trail, which writes to it, is gone.
    assert bucket["DeletionPolicy"] == "Retain"


def test_only_this_trail_writes_to_the_bucket_and_only_over_tls():
    document = RESOURCES["TrailBucketPolicy"]["Properties"]["PolicyDocument"]
    statements = {s["Sid"]: s for s in document["Statement"]}
    assert set(statements) == {"TrailReadsTheBucketAcl", "TrailWritesItsFiles", "TlsOnly"}
    allowed = [s for s in statements.values() if s["Effect"] == "Allow"]
    assert {s["Action"] for s in allowed} == {"s3:GetBucketAcl", "s3:PutObject"}
    for statement in allowed:
        assert statement["Principal"] == {"Service": "cloudtrail.amazonaws.com"}
        assert statement["Condition"] == {"StringEquals": {"aws:SourceArn": TRAIL_ARN}}
    assert statements["TrailWritesItsFiles"]["Resource"].endswith("/AWSLogs/${AWS::AccountId}/*")
    tls = statements["TlsOnly"]
    assert (tls["Effect"], tls["Principal"], tls["Action"]) == ("Deny", "*", "s3:*")
    assert tls["Condition"] == {"Bool": {"aws:SecureTransport": "false"}}


@pytest.mark.parametrize(
    "selectors",
    [
        WRITES,
        {"EventSelectors": [{"IncludeManagementEvents": True, "ReadWriteType": "All"}]},
        {
            "AdvancedEventSelectors": [
                {"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]}]}
            ]
        },
        {
            "AdvancedEventSelectors": [
                {
                    "FieldSelectors": [
                        {"Field": "eventCategory", "Equals": ["Management"]},
                        {"Field": "readOnly", "Equals": ["false"]},
                    ]
                }
            ]
        },
    ],
)
def test_selectors_with_the_write_management_events_of_kms(selectors):
    assert writes_management_events(selectors)


@pytest.mark.parametrize(
    "selectors",
    [
        {},
        {"EventSelectors": [{"IncludeManagementEvents": False, "ReadWriteType": "All"}]},
        {"EventSelectors": [{"IncludeManagementEvents": True, "ReadWriteType": "ReadOnly"}]},
        {
            "EventSelectors": [
                {
                    "IncludeManagementEvents": True,
                    "ReadWriteType": "All",
                    "ExcludeManagementEventSources": ["kms.amazonaws.com"],
                }
            ]
        },
        {
            "AdvancedEventSelectors": [
                {"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Data"]}]}
            ]
        },
        {
            "AdvancedEventSelectors": [
                {
                    "FieldSelectors": [
                        {"Field": "eventCategory", "Equals": ["Management"]},
                        {"Field": "readOnly", "Equals": ["true"]},
                    ]
                }
            ]
        },
        {
            "AdvancedEventSelectors": [
                {
                    "FieldSelectors": [
                        {"Field": "eventCategory", "Equals": ["Management"]},
                        {"Field": "eventSource", "NotEquals": ["kms.amazonaws.com"]},
                    ]
                }
            ]
        },
    ],
)
def test_selectors_without_them(selectors):
    assert not writes_management_events(selectors)


def trail(name: str, home: str = REGION, multi_region: bool = False) -> dict:
    arn = f"arn:aws:cloudtrail:{home}:123456789012:trail/{name}"
    return {"Name": name, "TrailARN": arn, "HomeRegion": home, "IsMultiRegionTrail": multi_region}


def cloudtrail(trails: list[dict], logging: bool = True, selectors: dict = WRITES):
    return SimpleNamespace(
        describe_trails=lambda includeShadowTrails: {"trailList": trails},  # noqa: N803
        get_trail_status=lambda Name: {"IsLogging": logging},  # noqa: N803
        get_event_selectors=lambda TrailName: selectors,  # noqa: N803
    )


def test_a_logging_trail_of_the_region_or_of_every_region_counts():
    assert management_trail(cloudtrail([trail("organization")]), REGION)
    assert management_trail(cloudtrail([trail("all", "eu-west-1", multi_region=True)]), REGION)


def test_no_trail_a_stopped_one_another_regions_or_one_without_the_events_does_not_count():
    assert not management_trail(cloudtrail([]), REGION)
    assert not management_trail(cloudtrail([trail("stopped")], logging=False), REGION)
    assert not management_trail(cloudtrail([trail("elsewhere", "eu-west-1")]), REGION)
    assert not management_trail(cloudtrail([trail("data")], selectors={}), REGION)


def test_the_projects_own_trail_does_not_count_so_the_record_is_the_same_after_bootstrap():
    assert not management_trail(cloudtrail([trail(ACCOUNT_TRAIL)]), REGION)


def test_the_trail_decision_comes_from_the_recorded_state(tmp_path):
    record = tmp_path / "preflight.json"
    record.write_text(json.dumps({"region": REGION}))
    with pytest.raises(SystemExit, match="make preflight ACCOUNT=<name> again"):
        trail_parameter(record)
    record.write_text(json.dumps({TRAIL_RECORD: False}))
    assert trail_parameter(record) is True
    record.write_text(json.dumps({TRAIL_RECORD: True}))
    assert trail_parameter(record) is False


class Preflight:
    """The session and environment of make preflight on an account with one trail."""

    def __init__(self, monkeypatch, tmp_path, trails: list[dict]) -> None:
        self.file = tmp_path / "state" / "account" / "preflight.json"
        identity = {"Account": "123456789012", "Arn": "arn:aws:iam::123456789012:user/op"}
        clients = {
            "sts": SimpleNamespace(get_caller_identity=lambda: identity),
            "cloudtrail": cloudtrail(trails),
        }
        session = SimpleNamespace(client=lambda service: clients[service])
        monkeypatch.setattr(bootstrap, "PREFLIGHT", self.file)
        monkeypatch.setattr(bootstrap, "ROOT", tmp_path)
        monkeypatch.setattr(bootstrap.boto3, "Session", lambda: session)
        for name, value in (
            ("AWS_REGION", REGION),
            ("ACCOUNT", "123456789012"),
            ("ACCOUNT_NAME", "sandbox"),
        ):
            monkeypatch.setenv(name, value)


def test_preflight_adds_the_trail_record_to_a_file_written_before_it_existed(monkeypatch, tmp_path):
    run = Preflight(monkeypatch, tmp_path, [trail(ACCOUNT_TRAIL)])
    run.file.parent.mkdir(parents=True)
    before = {"region": REGION, "agentCoreServiceLinkedRole": True}
    run.file.write_text(json.dumps(before))
    assert bootstrap.main(["preflight"]) == 0
    assert json.loads(run.file.read_text()) == {**before, TRAIL_RECORD: False}


def test_preflight_keeps_a_recorded_trail_answer(monkeypatch, tmp_path):
    run = Preflight(monkeypatch, tmp_path, [trail("organization")])
    run.file.parent.mkdir(parents=True)
    run.file.write_text(json.dumps({TRAIL_RECORD: False}))
    assert bootstrap.main(["preflight"]) == 0
    assert json.loads(run.file.read_text()) == {TRAIL_RECORD: False}


def s3(code: str | None):
    def head_bucket(Bucket: str) -> dict:  # noqa: N803
        if code:
            raise ClientError({"Error": {"Code": code}}, "HeadBucket")
        return {}

    return SimpleNamespace(client=lambda service: SimpleNamespace(head_bucket=head_bucket))


def test_a_bucket_exists_unless_s3_answers_that_it_does_not():
    assert bucket_exists(s3(None), "bucket")
    assert not bucket_exists(s3("404"), "bucket")
    with pytest.raises(ClientError):
        bucket_exists(s3("403"), "bucket")
