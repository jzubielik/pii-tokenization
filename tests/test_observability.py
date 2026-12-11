import json

import pytest

import scripts.observability as o

GROUP = "/aws/bedrock-agentcore/runtimes/pii_token_pr_1_agent-abc-DEFAULT"
GROUP_ARN = f"arn:aws:logs:us-east-2:123456789012:log-group:{GROUP}"


class Logs:
    def __init__(self, resource_policies):
        self.resource_policies = resource_policies
        self.asked = None

    def create_log_group(self, **kwargs):
        pass

    def put_retention_policy(self, **kwargs):
        pass

    def put_data_protection_policy(self, **kwargs):
        pass

    def get_data_protection_policy(self, **kwargs):
        statements = [{"DataIdentifier": ["arn:aws:dataprotection::aws:data-identifier/Name"]}, {}]
        return {"policyDocument": json.dumps({"Statement": statements})}

    def describe_log_groups(self, logGroupNamePrefix):
        return {
            "logGroups": [
                {"logGroupName": f"{GROUP}-other", "logGroupArn": f"{GROUP_ARN}-other"},
                {"logGroupName": GROUP, "logGroupArn": GROUP_ARN},
            ]
        }

    def describe_resource_policies(self, **kwargs):
        self.asked = kwargs
        return {"resourcePolicies": self.resource_policies}


def protect(monkeypatch, logs):
    class Session:
        def client(self, name):
            return logs

    monkeypatch.setattr(o, "require_account_settings", lambda session: None)
    monkeypatch.setattr(
        o, "outputs", lambda session, stack: {"AgentLogGroup": GROUP, "ProjectKeyArn": "k"}
    )
    monkeypatch.setenv("LOG_RETENTION_DAYS", "")
    o.protect_agent_logs(Session(), "pr-1")


# The statement AgentCore set on a new Runtime's group, measured 2026-12-11.
XRAY = {
    "Sid": "XRayTransactionSearchAccess",
    "Effect": "Allow",
    "Principal": {"Service": "xray.amazonaws.com"},
    "Action": "logs:PutLogEvents",
    "Resource": f"{GROUP_ARN}:*",
    "Condition": {
        "StringEquals": {"aws:SourceAccount": "123456789012"},
        "ArnLike": {"aws:SourceArn": "arn:aws:xray:us-east-2:123456789012:*"},
    },
}


def policies(*statements):
    document = {"Version": "2012-10-17", "Statement": list(statements)}
    return [{"policyScope": "RESOURCE", "policyDocument": json.dumps(document)}]


def test_the_span_check_reads_the_policies_of_the_agents_own_group(monkeypatch):
    logs = Logs(policies(XRAY))
    protect(monkeypatch, logs)
    assert logs.asked == {"policyScope": "RESOURCE", "resourceArn": GROUP_ARN}


def test_an_agent_group_without_a_resource_policy_stops_the_deploy(monkeypatch):
    with pytest.raises(SystemExit, match="aws/spans"):
        protect(monkeypatch, Logs([]))


@pytest.mark.parametrize(
    "statement",
    [
        {**XRAY, "Principal": {"Service": "delivery.logs.amazonaws.com"}},
        {**XRAY, "Principal": {"AWS": "arn:aws:iam::123456789012:root"}},
        {**XRAY, "Action": "logs:CreateLogStream"},
        {**XRAY, "Resource": f"{GROUP_ARN}-other:*"},
        {**XRAY, "Effect": "Deny"},
    ],
)
def test_a_policy_that_does_not_let_xray_put_events_into_the_group_stops_the_deploy(
    monkeypatch, statement
):
    with pytest.raises(SystemExit, match="aws/spans"):
        protect(monkeypatch, Logs(policies(statement)))


def test_a_deny_of_xray_next_to_the_allow_stops_the_deploy(monkeypatch):
    with pytest.raises(SystemExit, match="aws/spans"):
        protect(monkeypatch, Logs(policies(XRAY, {**XRAY, "Effect": "Deny", "Sid": "d"})))


@pytest.mark.parametrize(
    "statement",
    [
        XRAY,
        {**XRAY, "Principal": {"Service": ["xray.amazonaws.com"]}},
        {**XRAY, "Action": ["logs:CreateLogStream", "logs:PutLogEvents"]},
        {**XRAY, "Resource": [GROUP_ARN, f"{GROUP_ARN}:*"]},
    ],
)
def test_an_allow_for_xray_to_put_events_into_the_group_passes(monkeypatch, statement):
    protect(monkeypatch, Logs(policies(statement)))


def test_the_grant_may_be_in_any_of_the_groups_policies(monkeypatch):
    other = {**XRAY, "Principal": {"Service": "delivery.logs.amazonaws.com"}}
    protect(monkeypatch, Logs(policies(other) + policies(XRAY)))
