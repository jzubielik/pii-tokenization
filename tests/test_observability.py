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


def test_the_span_check_reads_the_policies_of_the_agents_own_group(monkeypatch):
    logs = Logs([{"policyName": "p", "policyDocument": "{}"}])
    protect(monkeypatch, logs)
    assert logs.asked == {"policyScope": "RESOURCE", "resourceArn": GROUP_ARN}


def test_an_agent_group_without_a_resource_policy_stops_the_deploy(monkeypatch):
    with pytest.raises(SystemExit, match="aws/spans"):
        protect(monkeypatch, Logs([]))
