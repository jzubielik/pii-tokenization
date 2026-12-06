"""The environment's agent log group, before the first call of the agent.

The Runtime writes /aws/bedrock-agentcore/runtimes/<id>-DEFAULT, a group it creates on its own.
A data protection policy masks only events ingested after it is set, so the group is made here,
right after the deploy: created if missing, retention 1 day, the policy of the CDK stacks.
The account settings (invocation log, Transaction Search) must be in place already: they are
checked, not changed (make account-observability). make deploy runs this after the Agent stack;
make observability runs it alone.
"""

from __future__ import annotations

import json
import os
import sys

import boto3
from botocore.exceptions import ClientError

from infra.naming import PROJECT, validate_env
from scripts.account_observability import protection_policy, state


def agent_log_group(session, env: str) -> str:
    stack = session.client("cloudformation").describe_stacks(StackName=f"PiiToken-{env}-Agent")
    values = {o["OutputKey"]: o["OutputValue"] for o in stack["Stacks"][0]["Outputs"]}
    return values["AgentLogGroup"]


def require_account_settings(session) -> None:
    account = state(session)
    if not all(account.values()):
        raise SystemExit(f"account settings missing ({account}): make account-observability first")


def protect_agent_logs(session, env: str) -> None:
    require_account_settings(session)
    logs = session.client("logs")
    group = agent_log_group(session, env)
    try:
        logs.create_log_group(logGroupName=group, tags={"project": PROJECT, "env": env})
        print(f"{group}: created")
    except ClientError as e:
        if e.response["Error"]["Code"] != "ResourceAlreadyExistsException":
            raise
        print(f"{group}: exists")
    logs.put_retention_policy(logGroupName=group, retentionInDays=1)
    logs.put_data_protection_policy(
        logGroupIdentifier=group, policyDocument=json.dumps(protection_policy())
    )
    policy = logs.get_data_protection_policy(logGroupIdentifier=group)
    identifiers = json.loads(policy["policyDocument"])["Configuration"]["CustomDataIdentifier"]
    print(f"{group}: retention 1 day; data protection {[i['Name'] for i in identifiers]}")
    print("account settings: invocation log and trace segments point at this project")


def main() -> int:
    env = validate_env(os.environ["ENV"])
    session = boto3.Session()
    if session.client("sts").get_caller_identity()["Account"] != os.environ["ACCOUNT"]:
        raise SystemExit(f"profile is not in ACCOUNT_{env}; nothing done")
    protect_agent_logs(session, env)
    return 0


if __name__ == "__main__":
    sys.exit(main())
