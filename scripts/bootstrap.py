"""The account side of the project's CDK bootstrap, run by make:

  preflight    read-only: the account settings that make account-observability changes and
               make unbootstrap restores, written once to state/account/preflight.json (a later
               run would record this project's own settings as the previous state; it only
               adds the trail record when the file lacks it); prints the caller's identity
               in the form of the *_PRINCIPALS settings
  bootstrap    stack pii-token-cdk-policies (execution policies), stack pii-token-account
               (boundary, pii-token-key-admin, pii-token-pipeline-sso, each trusting its own
               principals: KEY_ADMIN_PRINCIPALS, PIPELINE_PRINCIPALS; the backup and
               restore roles, BACKUP_ADMIN_PRINCIPALS and RESTORE_PRINCIPALS,
               and the service-linked roles of AWS Backup and AgentCore, each when
               preflight recorded none; a trail of
               management events and its bucket when preflight recorded no trail), then cdk
               bootstrap with the qualifier piitoken, stack PiiTokenToolkit, the narrowed
               template (infra/bootstrap_template.py) and those policies instead of
               AdministratorAccess
  unbootstrap  restore the account settings and delete pii-token-account-observability, then
               PiiTokenToolkit, its retained assets bucket, pii-token-account,
               pii-token-cdk-policies and the retained trail bucket, once no
               environment of the project is left in the Region and its keys are scheduled
               for deletion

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
from typing import Any

import boto3
from botocore.exceptions import ClientError

from infra.bootstrap_template import derive_patterns, role_principals, trusted_patterns
from infra.naming import (
    ACCOUNT_ROLES_STACK,
    ACCOUNT_TRAIL,
    AGENTCORE_LINKED_ROLE,
    BACKUP_ADMIN_ROLE,
    BACKUP_LINKED_ROLE,
    BOOTSTRAP_PARAMETER,
    BOOTSTRAP_QUALIFIER,
    EXECUTION_POLICIES,
    KEY_ADMIN_ROLE,
    PIPELINE_ROLES,
    POLICIES_STACK,
    PROJECT,
    RESTORE_ROLE,
    TOOLKIT_STACK,
    trail_bucket,
)

ROOT = Path(__file__).resolve().parents[1]
POLICIES_TEMPLATE = ROOT / "infra/bootstrap/execution-policies.yaml"
ACCOUNT_TEMPLATE = ROOT / "infra/bootstrap/account.yaml"
PREFLIGHT = ROOT / "state" / "account" / "preflight.json"
# Log groups that AgentCore observability (Transaction Search) creates or uses account-wide.
SHARED_LOG_GROUPS = ("aws/spans", "/aws/application-signals/data")
LIVE = [
    "CREATE_IN_PROGRESS", "CREATE_COMPLETE", "ROLLBACK_IN_PROGRESS", "ROLLBACK_COMPLETE",
    "ROLLBACK_FAILED", "DELETE_IN_PROGRESS", "DELETE_FAILED", "UPDATE_IN_PROGRESS",
    "UPDATE_COMPLETE", "UPDATE_ROLLBACK_IN_PROGRESS", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_ROLLBACK_FAILED", "UPDATE_COMPLETE_CLEANUP_IN_PROGRESS",
    "UPDATE_ROLLBACK_COMPLETE_CLEANUP_IN_PROGRESS", "REVIEW_IN_PROGRESS",
    "IMPORT_IN_PROGRESS", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_IN_PROGRESS",
    "IMPORT_ROLLBACK_FAILED", "IMPORT_ROLLBACK_COMPLETE",
]  # fmt: skip


def caller(session: Any, account: str) -> dict[str, Any]:
    """The profile's identity; stops unless it belongs to the account (ACCOUNT_ID in
    [account.<name>])."""
    me: dict[str, Any] = session.client("sts").get_caller_identity()
    if me["Account"] != account:
        raise SystemExit(f"profile is not in account {os.environ['ACCOUNT_NAME']}; nothing done")
    return me


def preflight(session: Any, region: str) -> dict[str, Any]:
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
        **{
            record: role_exists(session.client("iam"), role)
            for record, (role, _) in LINKED_ROLES.items()
        },
        TRAIL_RECORD: management_trail(session.client("cloudtrail"), region),
    }


TRAIL_RECORD = "managementEventsTrail"
TRAIL_PARAMETER = "CreateManagementEventsTrail"
KMS_SOURCE = "kms.amazonaws.com"


def writes_management_events(selectors: dict[str, Any]) -> bool:
    """Whether a trail's event selectors include the write management events of KMS, the events
    the rule on key changes matches."""
    for selector in selectors.get("EventSelectors") or []:
        if (
            selector.get("IncludeManagementEvents")
            and selector.get("ReadWriteType") in ("All", "WriteOnly")
            and KMS_SOURCE not in selector.get("ExcludeManagementEventSources", [])
        ):
            return True
    for selector in selectors.get("AdvancedEventSelectors") or []:
        fields = {f["Field"]: f for f in selector["FieldSelectors"]}
        if (
            fields.get("eventCategory", {}).get("Equals") == ["Management"]
            and fields.get("readOnly", {}).get("Equals") != ["true"]
            and KMS_SOURCE not in fields.get("eventSource", {}).get("NotEquals", [])
        ):
            return True
    return False


def management_trail(cloudtrail: Any, region: str) -> bool:
    """Whether a trail other than the project's own logs the Region's management events. The
    project's trail is left out by its name, so the answer is the same before and after make
    bootstrap."""
    for trail in cloudtrail.describe_trails(includeShadowTrails=True)["trailList"]:
        arn = trail["TrailARN"]
        if (
            trail["Name"] != ACCOUNT_TRAIL
            and (trail.get("IsMultiRegionTrail") or trail.get("HomeRegion") == region)
            and cloudtrail.get_trail_status(Name=arn)["IsLogging"]
            and writes_management_events(cloudtrail.get_event_selectors(TrailName=arn))
        ):
            return True
    return False


def role_exists(iam: Any, name: str) -> bool:
    try:
        iam.get_role(RoleName=name)
    except iam.exceptions.NoSuchEntityException:
        return False
    return True


def run(cmd: list[str], cwd: str | None = None) -> None:
    print("+ " + " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True, cwd=cwd)  # noqa: S603 - argument list, no shell


# Account role -> (setting in local.toml and the environment, parameter of account.yaml).
ROLE_PRINCIPALS = {
    KEY_ADMIN_ROLE: ("KEY_ADMIN_PRINCIPALS", "KeyAdminPrincipals"),
    PIPELINE_ROLES[1]: ("PIPELINE_PRINCIPALS", "PipelinePrincipals"),
    BACKUP_ADMIN_ROLE: ("BACKUP_ADMIN_PRINCIPALS", "BackupAdminPrincipals"),
    RESTORE_ROLE: ("RESTORE_PRINCIPALS", "RestorePrincipals"),
}


def without_comment_lines(template: Path, directory: str) -> str:
    """A copy of the template without its comment lines, in directory. A template body in a
    request is at most 51,200 bytes (CloudFormation quotas), and account.yaml exceeds it with
    its comments; without a bucket before the bootstrap, the body is the only way to send it."""
    copy = Path(directory) / template.name
    lines = template.read_text().splitlines(keepends=True)
    copy.write_text("".join(s for s in lines if not s.lstrip().startswith("#")))
    return str(copy)


def account_role_principals(account: str) -> dict[str, tuple[str, list[str]]]:
    """Each account role's template parameter and the principals it trusts; stops on a missing
    or invalid setting before anything is deployed."""
    try:
        return {
            role: (parameter, role_principals(setting, os.environ.get(setting, ""), account))
            for role, (setting, parameter) in ROLE_PRINCIPALS.items()
        }
    except ValueError as e:
        account = os.environ["ACCOUNT_NAME"]
        raise SystemExit(f"{e} ({account} in local.toml); nothing done") from None


# Service-linked roles of the account that the project needs: record in the preflight file ->
# (role, parameter of account.yaml).
LINKED_ROLES = {
    "agentCoreServiceLinkedRole": (AGENTCORE_LINKED_ROLE, "CreateAgentCoreLinkedRole"),
    "backupServiceLinkedRole": (BACKUP_LINKED_ROLE, "CreateBackupLinkedRole"),
}


def linked_role_parameters(preflight_file: Path = PREFLIGHT) -> dict[str, bool]:
    """{parameter: whether pii-token-account creates the service-linked role}: true for a
    role the account needs and did not have before the project. The answer must not change
    once the stack has created the role, so it comes from the recorded state, not from the
    account."""
    name = "state/account/preflight.json"
    if not preflight_file.exists():
        raise SystemExit(f"{name} is missing: run make preflight ACCOUNT=<name> first")
    recorded = json.loads(preflight_file.read_text())
    found = {}
    for record, (role, parameter) in LINKED_ROLES.items():
        if record not in recorded:
            raise SystemExit(
                f"{name} does not record whether {role} existed. While the account holds "
                "nothing of the project (make verify-unbootstrapped), delete the file and run "
                "make preflight ACCOUNT=<name> again; nothing done"
            )
        found[parameter] = not recorded[record]
    return found


def trail_parameter(preflight_file: Path = PREFLIGHT) -> bool:
    """Whether pii-token-account creates the trail of management events: true on an account
    that had none for the Region before the project."""
    recorded = json.loads(preflight_file.read_text())
    if TRAIL_RECORD not in recorded:
        raise SystemExit(
            "state/account/preflight.json does not record whether a trail logged the "
            "management events: run make preflight ACCOUNT=<name> again, it adds the record; "
            "nothing done"
        )
    return not recorded[TRAIL_RECORD]


def bootstrap(session: Any, me: dict[str, Any], region: str) -> None:
    from infra.bootstrap_template import main as write_template

    partition = me["Arn"].split(":")[1]
    policy_arns = ",".join(
        f"arn:{partition}:iam::{me['Account']}:policy/{name}" for name in EXECUTION_POLICIES
    )
    print(f"bootstrap: {POLICIES_STACK} ({', '.join(EXECUTION_POLICIES)}), "
          f"{ACCOUNT_ROLES_STACK}, then {TOOLKIT_STACK}")  # fmt: skip
    print(f"    qualifier {BOOTSTRAP_QUALIFIER}, Region {region}, no AdministratorAccess")
    print(f"    CDK roles trust only: {', '.join(trusted_patterns(me['Arn']))}")
    stage = os.environ["BOOTSTRAP_RELEASE_STAGE"]
    trusted = account_role_principals(me["Account"])
    for role, (_, patterns) in trusted.items():
        print(f"    {role} trusts only: {', '.join(patterns)}")
    linked_roles = linked_role_parameters()
    for role, parameter in LINKED_ROLES.values():
        origin = "created by this stack" if linked_roles[parameter] else "existed, kept"
        print(f"    {role}: {origin}")
    create_trail = trail_parameter()
    origin = f"{ACCOUNT_TRAIL}, created by this stack" if create_trail else "the account's, kept"
    print(f"    trail of management events: {origin}")
    keys = "deployed by make keys only" if stage == "prod" else "deployed by the pipeline"
    print(f"    release stage {stage}: key stacks {keys}")
    with tempfile.TemporaryDirectory() as tmp:
        template = Path(tmp) / "bootstrap-template.json"
        args = ["--caller-arn", me["Arn"], "--release-stage", stage, str(template)]
        if write_template(args) != 0:
            raise SystemExit("could not write the bootstrap template (see above)")
        policies = without_comment_lines(POLICIES_TEMPLATE, tmp)
        account = without_comment_lines(ACCOUNT_TEMPLATE, tmp)
        run(["aws", "cloudformation", "deploy", "--stack-name", POLICIES_STACK,
             "--template-file", policies, "--capabilities", "CAPABILITY_NAMED_IAM",
             "--no-fail-on-empty-changeset", "--tags", f"project={PROJECT}"])  # fmt: skip
        run(["aws", "cloudformation", "deploy", "--stack-name", ACCOUNT_ROLES_STACK,
             "--template-file", account, "--capabilities", "CAPABILITY_NAMED_IAM",
             "--no-fail-on-empty-changeset", "--tags", f"project={PROJECT}",
             "--parameter-overrides", f"ReleaseStage={stage}",
             f"{TRAIL_PARAMETER}={str(create_trail).lower()}",
             *(f"{name}={str(create).lower()}" for name, create in linked_roles.items()),
             *(f"{name}={','.join(found)}" for name, found in trusted.values())])  # fmt: skip
        run(["cdk", "bootstrap", f"aws://{me['Account']}/{region}", "--no-notices",
             "--qualifier", BOOTSTRAP_QUALIFIER, "--toolkit-stack-name", TOOLKIT_STACK,
             "--template", str(template), "--bootstrap-kms-key-id", "AWS_MANAGED_KEY",
             "--cloudformation-execution-policies", policy_arns,
             "--tags", f"project={PROJECT}"], cwd=tmp)  # fmt: skip
    status = session_status(session, TOOLKIT_STACK)
    print(f"{TOOLKIT_STACK}: {status}")


def session_status(session: Any, stack: str) -> str:
    try:
        stacks = session.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as e:
        if "does not exist" in str(e):
            return "absent"
        raise
    return str(stacks[0]["StackStatus"])


def project_stacks(session: Any) -> list[str]:
    """Environments still deployed: their CDK stacks."""
    pages = session.client("cloudformation").get_paginator("list_stacks")
    return [
        s["StackName"]
        for page in pages.paginate(StackStatusFilter=LIVE)
        for s in page["StackSummaries"]
        if s["StackName"].startswith("PiiToken-")
    ]


def empty_bucket(session: Any, bucket: str) -> None:
    """Every version and delete marker (the assets bucket is versioned; an object of the
    unversioned trail bucket is listed as one version), then the bucket."""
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


def bucket_exists(session: Any, bucket: str) -> bool:
    try:
        session.client("s3").head_bucket(Bucket=bucket)
    except ClientError as e:
        if e.response["Error"]["Code"] in ("404", "NoSuchBucket"):
            return False
        raise
    return True


def delete_stack(session: Any, stack: str) -> None:
    cfn = session.client("cloudformation")
    print(f"--- {stack}", flush=True)
    cfn.delete_stack(StackName=stack)
    cfn.get_waiter("stack_delete_complete").wait(StackName=stack)


def keys_left(session: Any) -> list[str]:
    """The project's keys that are not scheduled for deletion. Their administrators,
    pii-token-key-admin, pii-token-backup-admin and the CloudFormation execution role, are
    deleted with the bootstrap, and the account itself may only describe the vault, HMAC and
    backup keys. A key whose state cannot be read counts as left."""
    from scripts.verify_clean import KEY_GONE, paged

    tagging = session.client("resourcegroupstaggingapi")
    tagged = paged(tagging, "get_resources", "ResourceTagMappingList",
                   TagFilters=[{"Key": "project", "Values": [PROJECT]}])  # fmt: skip
    kms, left = session.client("kms"), []
    for resource in tagged:
        arn = str(resource["ResourceARN"])
        if ":kms:" not in arn or ":key/" not in arn:
            continue
        # The key of the account layer is deleted with its stack, by make unbootstrap itself.
        if {"Key": "layer", "Value": "account"} in resource.get("Tags", []):
            continue
        try:
            if kms.describe_key(KeyId=arn)["KeyMetadata"]["KeyState"] in KEY_GONE:
                continue
        except ClientError as e:
            if e.response["Error"]["Code"] == "NotFoundException":
                continue
        left.append(arn)
    return left


def unbootstrap(session: Any) -> None:
    left = project_stacks(session)
    if left:
        raise SystemExit(f"environments are still deployed ({', '.join(left)}): "
                         "make destroy ENV=<env> for each first")  # fmt: skip
    keys = keys_left(session)
    if keys:
        raise SystemExit(f"keys of the project are not scheduled for deletion ({', '.join(keys)}): "
                         "their administrators go with the bootstrap; make keys-destroy ENV=<env> "
                         "and make backup-destroy ENV=<env> for each first")  # fmt: skip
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
    account = session.client("sts").get_caller_identity()["Account"]
    trail_files = trail_bucket(account, session.region_name)
    if bucket_exists(session, trail_files):
        print(f"--- trail bucket retained by the stack: emptying and deleting {trail_files}")
        empty_bucket(session, trail_files)
    print("unbootstrap: done; make bootstrap ACCOUNT=<name> sets it up again")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=["preflight", "bootstrap", "unbootstrap"])
    args = parser.parse_args(argv)
    region = os.environ["AWS_REGION"]
    session = boto3.Session()
    me = caller(session, os.environ["ACCOUNT"])
    print(f"account check: the profile is in account {os.environ['ACCOUNT_NAME']}; Region {region}")
    if args.command == "preflight":
        print("preflight: this identity as a pattern for the *_PRINCIPALS settings in local.toml: "
              + ",".join(derive_patterns(me["Arn"])))  # fmt: skip
        out = PREFLIGHT
        if out.exists():
            print(f"preflight: {out.relative_to(ROOT)} exists, kept (the state before the project)")
            recorded = json.loads(out.read_text())
            if TRAIL_RECORD not in recorded:
                # The one record that can be read after make bootstrap as well.
                recorded[TRAIL_RECORD] = management_trail(session.client("cloudtrail"), region)
                out.write_text(json.dumps(recorded, indent=2, default=str) + "\n")
                print(f"preflight: {TRAIL_RECORD} added: {recorded[TRAIL_RECORD]}")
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
