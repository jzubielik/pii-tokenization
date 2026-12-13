"""Nothing left after a teardown, two checks a person runs (admin profile):

  destroyed       make verify-destroyed ENV=<env>, after make destroy: the environment's
                  stacks, tagged resources (keys: PendingDeletion counts as gone), log groups,
                  secrets (including those planned for deletion), IAM roles, the named service
                  resources, the CodeDeploy application and the alarms
  unbootstrapped  make verify-unbootstrapped ACCOUNT=<name>, after make unbootstrap: nothing of
                  the project in the account, of any environment (stacks, tagged resources,
                  roles under /pii-token/), and none of its account layer (bootstrap and account
                  stacks, assets and trail buckets, image repository, bootstrap roles, account log
                  groups), the account settings equal to state/account/preflight.json

Neither is part of the pipeline: they list the whole account (tagging, roles, pools, AgentCore),
which would show the pipeline every application's resources. Deletion of Memory, Runtime and
the table runs in the background, so the checks are repeated for up to WAIT seconds until
nothing is left. An AWS error in a check is recorded as left (an unchecked place does not count
as empty), except a key whose state the caller may not read: that is printed as a warning.
Exit code 0 only when nothing is left.
"""

from __future__ import annotations

import json
import os
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import boto3
from botocore.exceptions import ClientError

from infra.naming import (
    ACCOUNT_ROLES_STACK,
    ACCOUNT_STACK,
    INVOCATION_LOG_GROUP,
    POLICIES_STACK,
    PREFIX,
    PROJECT,
    TOOLKIT_STACK,
    TRAIL_BUCKET_PREFIX,
    Names,
    validate_env,
)
from scripts.account_observability import invocation_log, traces
from scripts.bootstrap import LINKED_ROLES, project_stacks, role_exists

ROOT = Path(__file__).resolve().parents[1]
PREFLIGHT = ROOT / "state" / "account" / "preflight.json"
WAIT = 600
GONE = ("DELETE_COMPLETE",)
# KMS does not delete a key at once: it is scheduled for deletion and unusable until then.
KEY_GONE = ("PendingDeletion",)


# Keys whose state the caller may not read, reported once at the end.
WARNINGS: set[str] = set()


def tagged_left(arn: str, cognito: Any, kms: Any, warnings: set[str] = WARNINGS) -> bool:
    """Whether a resource the tagging API lists still exists: it lists deleted pools for a
    while, and keys scheduled for deletion until KMS deletes them. A key whose policy lets the
    caller read nothing is a warning and does not count: the check goes on."""
    is_key = ":key/" in arn and ":kms:" in arn
    try:
        if ":userpool/" in arn:
            cognito.describe_user_pool(UserPoolId=arn.rsplit("/", 1)[1])
        elif is_key:
            return kms.describe_key(KeyId=arn)["KeyMetadata"]["KeyState"] not in KEY_GONE
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code in ("ResourceNotFoundException", "NotFoundException"):
            return False
        if is_key and code == "AccessDeniedException":
            warnings.add(f"{arn}: key state unreadable ({code}), not counted")
            return False
        raise
    return True


def paged(client: Any, op: str, key: str, **kwargs: Any) -> list[Any]:
    return [x for page in client.get_paginator(op).paginate(**kwargs) for x in page[key]]


def deployments_left(codedeploy: Any, cloudwatch: Any, n: Names) -> list[str]:
    """The functions' CodeDeploy application and the environment's alarms, found by name: the
    tagging API lists only what got the tags."""
    apps = paged(codedeploy, "list_applications", "applications")
    pages = cloudwatch.get_paginator("describe_alarms").paginate(AlarmNamePrefix=n.resource(""))
    alarms = [a["AlarmName"] for p in pages for a in p["MetricAlarms"] + p["CompositeAlarms"]]
    return [a for a in apps + alarms if n.owns(a)]


def env_checks(session: Any, env: str) -> dict[str, Callable[[], list[str]]]:
    n = Names(env, "", "", "")
    dash, snake = f"{PREFIX}-{env}-", f"pii_token_{env.replace('-', '_')}_"
    logs = session.client("logs")
    control = session.client("bedrock-agentcore-control")

    def stacks() -> list[str]:
        live = project_stacks(session)
        return [s for s in live if n.owns(s)]

    def tagged() -> list[str]:
        tagging = session.client("resourcegroupstaggingapi")
        found = paged(tagging, "get_resources", "ResourceTagMappingList", TagFilters=[
            {"Key": "project", "Values": [PROJECT]}, {"Key": "env", "Values": [env]}])  # fmt: skip
        cognito, kms = session.client("cognito-idp"), session.client("kms")
        return [r["ResourceARN"] for r in found if tagged_left(r["ResourceARN"], cognito, kms)]

    def log_groups() -> list[str]:
        # (directory, start of the name in it, whether the name is the environment's own); the
        # directory /pii-token/<env>/ is the environment's as a whole.
        places = (
            (f"/{PREFIX}/{env}/", "", lambda name: True),
            ("/aws/lambda/", dash, n.owns),
            ("/aws/bedrock-agentcore/runtimes/", f"{snake}agent-", n.owns),
            (
                "/aws/vendedlogs/bedrock-agentcore/gateway/APPLICATION_LOGS/",
                dash,
                n.owns_gateway_id,
            ),
        )
        return [
            g["logGroupName"]
            for directory, start, own in places
            for g in paged(logs, "describe_log_groups", "logGroups",
                           logGroupNamePrefix=directory + start)
            if own(g["logGroupName"][len(directory):].split("/")[0])
        ]  # fmt: skip

    def secrets() -> list[str]:
        sm = session.client("secretsmanager")
        found = paged(sm, "list_secrets", "SecretList", IncludePlannedDeletion=True,
                      Filters=[{"Key": "name", "Values": [f"{PREFIX}/{env}/"]}])  # fmt: skip
        return [s["Name"] for s in found]

    def roles() -> list[str]:
        found = paged(session.client("iam"), "list_roles", "Roles", PathPrefix=f"/{PREFIX}/")
        # Named roles pii-token-<env>-*, and roles CDK names after the stack (Runtime, Memory).
        return [r["RoleName"] for r in found if n.owns(r["RoleName"])]

    def named(names: list[str]) -> list[str]:
        return [x for x in names if n.owns(x)]

    def services() -> list[str]:
        cognito, bedrock = session.client("cognito-idp"), session.client("bedrock")
        return named(
            [p["Name"] for p in paged(cognito, "list_user_pools", "UserPools", MaxResults=60)]
            + [g["name"] for g in paged(control, "list_gateways", "items")]
            + [r["agentRuntimeName"]
               for r in paged(control, "list_agent_runtimes", "agentRuntimes")]
            + [m["id"] for m in paged(control, "list_memories", "memories")]
            + [e["name"] for e in paged(control, "list_policy_engines", "policyEngines")]
            + [p["name"] for p in
               paged(control, "list_oauth2_credential_providers", "credentialProviders")]
            + [g["name"] for g in paged(bedrock, "list_guardrails", "guardrails")]
        )  # fmt: skip

    def deployments() -> list[str]:
        return deployments_left(session.client("codedeploy"), session.client("cloudwatch"), n)

    return {"stack": stacks, "tagged": tagged, "log group": log_groups,
            "secret": secrets, "role": roles,
            "service resource": services, "deployment": deployments}  # fmt: skip


def account_checks(session: Any) -> dict[str, Callable[[], list[str]]]:
    def stacks() -> list[str]:
        live = paged(session.client("cloudformation"), "list_stacks", "StackSummaries")
        wanted = (TOOLKIT_STACK, POLICIES_STACK, ACCOUNT_STACK, ACCOUNT_ROLES_STACK)
        ours = [
            s for s in live if s["StackName"] in wanted or s["StackName"].startswith("PiiToken-")
        ]
        return [s["StackName"] for s in ours if s["StackStatus"] not in GONE]

    def tagged() -> list[str]:
        tagging = session.client("resourcegroupstaggingapi")
        found = paged(tagging, "get_resources", "ResourceTagMappingList",
                      TagFilters=[{"Key": "project", "Values": [PROJECT]}])  # fmt: skip
        cognito, kms = session.client("cognito-idp"), session.client("kms")
        return [r["ResourceARN"] for r in found if tagged_left(r["ResourceARN"], cognito, kms)]

    def project_roles() -> list[str]:
        found = paged(session.client("iam"), "list_roles", "Roles", PathPrefix=f"/{PREFIX}/")
        return [r["RoleName"] for r in found]

    def buckets() -> list[str]:
        found = session.client("s3").list_buckets()["Buckets"]
        ours = ("cdk-piitoken-", TRAIL_BUCKET_PREFIX)
        return [b["Name"] for b in found if b["Name"].startswith(ours)]

    def repositories() -> list[str]:
        found = paged(session.client("ecr"), "describe_repositories", "repositories")
        return [r["repositoryName"] for r in found
                if r["repositoryName"].startswith("cdk-piitoken-")]  # fmt: skip

    def roles() -> list[str]:
        found = paged(session.client("iam"), "list_roles", "Roles")
        return [r["RoleName"] for r in found if r["RoleName"].startswith("cdk-piitoken-")]

    def groups() -> list[str]:
        logs = session.client("logs")
        before = json.loads(PREFLIGHT.read_text())["logGroups"] if PREFLIGHT.exists() else {}
        names = [INVOCATION_LOG_GROUP, *(g for g, existed in before.items() if not existed)]
        return [g for g in names if any(x["logGroupName"] == g for x in
                logs.describe_log_groups(logGroupNamePrefix=g)["logGroups"])]  # fmt: skip

    def settings() -> list[str]:
        if not PREFLIGHT.exists():
            return [f"{PREFLIGHT.relative_to(ROOT)} missing: settings cannot be compared"]
        before = json.loads(PREFLIGHT.read_text())
        left = []
        if invocation_log(session) != before["modelInvocationLogging"]:
            left.append("model invocation logging differs from preflight")
        if traces(session) != before["traceSegmentDestination"]["Destination"]:
            left.append("trace segment destination differs from preflight")
        # Created by pii-token-account only when the account had none (an older preflight
        # file does not record them).
        iam = session.client("iam")
        for record, (role, _, _) in LINKED_ROLES.items():
            if before.get(record) is False and role_exists(iam, role):
                left.append(f"{role} remains")
        return left

    return {"stack": stacks, "tagged": tagged, "project role": project_roles,
            "bucket": buckets, "image repository": repositories,
            "bootstrap role": roles, "account log group": groups,
            "account setting": settings}  # fmt: skip


def run_checks(checks: dict[str, Callable[[], list[str]]]) -> list[str]:
    left = []
    for kind, check in checks.items():
        try:
            left += [f"{kind}: {x}" for x in check()]
        except ClientError as e:
            left.append(f"{kind}: error: {e.response['Error']['Code']} (not checked)")
    return left


def main(argv: list[str] | None = None) -> int:
    (mode,) = argv or sys.argv[1:]
    session = boto3.Session()
    if session.client("sts").get_caller_identity()["Account"] != os.environ["ACCOUNT"]:
        raise SystemExit("profile is not in the account; nothing done")
    if mode == "destroyed":
        checks, name = env_checks(session, validate_env(os.environ["ENV"])), "verify-destroyed"
    elif mode == "unbootstrapped":
        checks, name = account_checks(session), "verify-unbootstrapped"
    else:
        raise SystemExit(f"unknown check {mode}")

    deadline = time.monotonic() + WAIT
    while True:
        left = run_checks(checks)
        if not left or time.monotonic() > deadline:
            break
        print(f"{len(left)} left, checking again in 30 s (deletion runs in the background)")
        time.sleep(30)
    for item in left:
        print(f"  {item}")
    for warning in sorted(WARNINGS):
        print(f"  warning: {warning}")
    print(f"{name}: left: {len(left)}")
    return 1 if left else 0


if __name__ == "__main__":
    sys.exit(main())
