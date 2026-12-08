"""The account side of the project's CDK bootstrap, run by make:

  preflight    read-only: the account settings that make account-observability changes and
               make unbootstrap restores, written once to state/account/preflight.json (a later
               run would record this project's own settings as the previous state)
  bootstrap    stack pii-token-cdk-policies (execution policies), stack pii-token-account
               (boundary, pii-token-key-admin, pii-token-pipeline-sso), then cdk
               bootstrap with the qualifier piitoken, stack PiiTokenToolkit, the narrowed
               template (infra/bootstrap_template.py) and those policies instead of
               AdministratorAccess
  unbootstrap  restore the account settings and delete pii-token-account-observability, then
               PiiTokenToolkit, its retained assets bucket, pii-token-account and
               pii-token-cdk-policies, once no
               environment of the project is left in the Region

The bootstrap is per account and Region, shared by every environment. Profile and Region come
from make (AWS_PROFILE, AWS_REGION); ACCOUNT is the account the profile must belong to.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

from infra.bootstrap_template import derive_patterns, trusted_patterns
from infra.naming import (
    ACCOUNT_ROLES_STACK,
    BOOTSTRAP_PARAMETER,
    BOOTSTRAP_QUALIFIER,
    EXECUTION_POLICIES,
    KEY_ADMIN_ROLE,
    PIPELINE_ROLES,
    POLICIES_STACK,
    PROJECT,
    TOOLKIT_STACK,
    validate_env,
)

ROOT = Path(__file__).resolve().parents[1]
POLICIES_TEMPLATE = ROOT / "infra/bootstrap/execution-policies.yaml"
ACCOUNT_TEMPLATE = ROOT / "infra/bootstrap/account.yaml"
# Log groups that AgentCore observability (Transaction Search) creates or uses account-wide.
SHARED_LOG_GROUPS = ("aws/spans", "/aws/application-signals/data")
LIVE = [
    "CREATE_IN_PROGRESS", "CREATE_COMPLETE", "ROLLBACK_IN_PROGRESS", "ROLLBACK_COMPLETE",
    "ROLLBACK_FAILED", "DELETE_IN_PROGRESS", "DELETE_FAILED", "UPDATE_IN_PROGRESS",
    "UPDATE_COMPLETE", "UPDATE_ROLLBACK_IN_PROGRESS", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_ROLLBACK_FAILED", "UPDATE_COMPLETE_CLEANUP_IN_PROGRESS",
    "UPDATE_ROLLBACK_COMPLETE_CLEANUP_IN_PROGRESS", "REVIEW_IN_PROGRESS",
]  # fmt: skip


def caller(session, account: str) -> dict:
    """The profile's identity; stops unless it belongs to ACCOUNT_<env>."""
    me = session.client("sts").get_caller_identity()
    if me["Account"] != account:
        raise SystemExit(f"profile is not in ACCOUNT_{os.environ['ENV']}; nothing done")
    return me


def preflight(session, region: str) -> dict:
    bedrock = session.client("bedrock")
    xray = session.client("xray")
    logs = session.client("logs")
    groups = {}
    for name in SHARED_LOG_GROUPS:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        groups[name] = any(g["logGroupName"] == name for g in found)
    return {
        "region": region,
        "modelInvocationLogging": bedrock.get_model_invocation_logging_configuration().get(
            "loggingConfig"
        ),
        "traceSegmentDestination": {
            k: v
            for k, v in xray.get_trace_segment_destination().items()
            if k in ("Destination", "Status")
        },
        "logResourcePolicies": [
            {"policyName": p["policyName"], "policyDocument": p["policyDocument"]}
            for p in logs.describe_resource_policies()["resourcePolicies"]
        ],
        "logGroups": groups,
    }


def run(cmd: list[str], cwd: str | None = None) -> None:
    print("+ " + " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True, cwd=cwd)


def bootstrap(session, me: dict, region: str) -> None:
    from infra.bootstrap_template import main as write_template

    partition = me["Arn"].split(":")[1]
    policy_arns = ",".join(
        f"arn:{partition}:iam::{me['Account']}:policy/{name}" for name in EXECUTION_POLICIES
    )
    print(f"bootstrap: {POLICIES_STACK} ({', '.join(EXECUTION_POLICIES)}), "
          f"{ACCOUNT_ROLES_STACK}, then {TOOLKIT_STACK}")  # fmt: skip
    print(f"    qualifier {BOOTSTRAP_QUALIFIER}, Region {region}, no AdministratorAccess")
    print(f"    CDK roles trust only: {', '.join(trusted_patterns(me['Arn']))}")
    callers = ",".join(derive_patterns(me["Arn"]))
    print(f"    {KEY_ADMIN_ROLE} and {PIPELINE_ROLES[1]} trust only: {callers}")
    stage = os.environ["BOOTSTRAP_RELEASE_STAGE"]
    keys = "deployed by make keys only" if stage == "prod" else "deployed by the pipeline"
    print(f"    release stage {stage}: key stacks {keys}")
    with tempfile.TemporaryDirectory() as tmp:
        template = Path(tmp) / "bootstrap-template.json"
        args = ["--caller-arn", me["Arn"], "--release-stage", stage, str(template)]
        if write_template(args) != 0:
            raise SystemExit("could not write the bootstrap template (see above)")
        run(["aws", "cloudformation", "deploy", "--stack-name", POLICIES_STACK,
             "--template-file", str(POLICIES_TEMPLATE), "--capabilities", "CAPABILITY_NAMED_IAM",
             "--no-fail-on-empty-changeset", "--tags", f"project={PROJECT}"])  # fmt: skip
        run(["aws", "cloudformation", "deploy", "--stack-name", ACCOUNT_ROLES_STACK,
             "--template-file", str(ACCOUNT_TEMPLATE), "--capabilities", "CAPABILITY_NAMED_IAM",
             "--no-fail-on-empty-changeset", "--tags", f"project={PROJECT}",
             "--parameter-overrides", f"BootstrapPrincipals={callers}"])  # fmt: skip
        run(["cdk", "bootstrap", f"aws://{me['Account']}/{region}", "--no-notices",
             "--qualifier", BOOTSTRAP_QUALIFIER, "--toolkit-stack-name", TOOLKIT_STACK,
             "--template", str(template), "--bootstrap-kms-key-id", "AWS_MANAGED_KEY",
             "--cloudformation-execution-policies", policy_arns,
             "--tags", f"project={PROJECT}"], cwd=tmp)  # fmt: skip
    status = session_status(session, TOOLKIT_STACK)
    print(f"{TOOLKIT_STACK}: {status}")


def session_status(session, stack: str) -> str:
    try:
        stacks = session.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as e:
        if "does not exist" in str(e):
            return "absent"
        raise
    return stacks[0]["StackStatus"]


def project_stacks(session) -> list[str]:
    """Environments still deployed: their CDK stacks, boundary or vault key stacks."""
    pages = session.client("cloudformation").get_paginator("list_stacks")
    return [
        s["StackName"]
        for page in pages.paginate(StackStatusFilter=LIVE)
        for s in page["StackSummaries"]
        if s["StackName"].startswith("PiiToken-")
        or (
            s["StackName"].startswith("pii-token-")
            and s["StackName"].endswith(("-boundary", "-vault-key"))
        )
    ]


def empty_bucket(session, bucket: str) -> None:
    """Every version and delete marker (the assets bucket is versioned), then the bucket."""
    s3 = session.client("s3")
    pages = s3.get_paginator("list_object_versions")
    for page in pages.paginate(Bucket=bucket):
        objects = [
            {"Key": o["Key"], "VersionId": o["VersionId"]}
            for o in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if objects:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objects, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def delete_stack(session, stack: str) -> None:
    cfn = session.client("cloudformation")
    print(f"--- {stack}", flush=True)
    cfn.delete_stack(StackName=stack)
    cfn.get_waiter("stack_delete_complete").wait(StackName=stack)


def unbootstrap(session) -> None:
    left = project_stacks(session)
    if left:
        raise SystemExit(f"environments are still deployed ({', '.join(left)}): "
                         "make destroy ENV=<env> for each first")  # fmt: skip
    answer = input(f"Type the toolkit stack name ({TOOLKIT_STACK}) to delete the bootstrap: ")
    if answer.strip() != TOOLKIT_STACK:
        raise SystemExit("the name did not match; nothing deleted")
    from scripts.account_observability import restore

    restore(session)
    cfn = session.client("cloudformation")
    bucket = None
    if session_status(session, TOOLKIT_STACK) != "absent":
        outputs = cfn.describe_stacks(StackName=TOOLKIT_STACK)["Stacks"][0].get("Outputs", [])
        bucket = next((o["OutputValue"] for o in outputs if o["OutputKey"] == "BucketName"), None)
        delete_stack(session, TOOLKIT_STACK)
    if bucket:
        print(f"--- assets bucket retained by the stack: emptying and deleting {bucket}")
        empty_bucket(session, bucket)
    for stack in (ACCOUNT_ROLES_STACK, POLICIES_STACK):
        if session_status(session, stack) != "absent":
            delete_stack(session, stack)
    print("unbootstrap: done; make bootstrap ENV=<env> sets it up again")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=["preflight", "bootstrap", "unbootstrap"])
    args = parser.parse_args(argv)
    env = validate_env(os.environ["ENV"])
    region = os.environ["AWS_REGION"]
    session = boto3.Session()
    me = caller(session, os.environ["ACCOUNT"])
    print(f"account check: the profile is ACCOUNT_{env}; Region {region}")
    if args.command == "preflight":
        out = ROOT / "state" / "account" / "preflight.json"
        if out.exists():
            print(f"preflight: {out.relative_to(ROOT)} exists, kept (the state before the project)")
            return 0
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(preflight(session, region), indent=2, default=str) + "\n")
        print(f"preflight: written to {out.relative_to(ROOT)}")
    elif args.command == "bootstrap":
        bootstrap(session, me, region)
        param = session.client("ssm").get_parameter(Name=BOOTSTRAP_PARAMETER)["Parameter"]
        print(f"    CDK bootstrap version {param['Value']} ({BOOTSTRAP_PARAMETER})")
    else:
        unbootstrap(session)
    return 0


if __name__ == "__main__":
    sys.exit(main())
