"""Account settings of the project, shared by every environment in the Region.

The model invocation log and Transaction Search have one value per account and Region, so an
environment must not set or restore them: two environments would overwrite each other, and
destroying one would switch the log off for the other. They are set here, once per account,
and restored only by make unbootstrap, from state/account/preflight.json.

  apply    the stack pii-token-account-observability (invocation log group, the role Bedrock
           writes it with, the Logs resource policy for X-Ray), then the invocation log and the
           trace segment destination. A setting that points elsewhere stops the script: it was
           made outside this project and is left as it is.
  check    whether both settings point at this project (used by make observability)
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import boto3
from botocore.exceptions import ClientError

from infra.config import cloudwatch_identifiers, cloudwatch_managed_identifiers
from infra.naming import (
    ACCOUNT_STACK,
    INVOCATION_LOG_GROUP,
    INVOCATION_ROLE,
    PREFIX,
    PROJECT,
    ROLE_PATH,
)
from infra.retention import LOG_PERIODS

ROOT = Path(__file__).resolve().parents[1]
PREFLIGHT = ROOT / "state" / "account" / "preflight.json"
TRACES = "CloudWatchLogs"
HERE = "${AWS::Partition}:{service}:${AWS::Region}:${AWS::AccountId}"
ROOT_PRINCIPAL = "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"
LOGS = "arn:" + HERE.replace("{service}", "logs") + ":log-group:"
XRAY = "arn:" + HERE.replace("{service}", "xray") + ":*"
BEDROCK = "arn:" + HERE.replace("{service}", "bedrock") + ":*"
INVOCATION_LOG_RETENTION_DAYS = 1


MANAGED_IDENTIFIER = "arn:aws:dataprotection::aws:data-identifier/"


def protection_policy() -> dict[str, Any]:
    """The data protection policy that the CDK stacks get from logs.DataProtectionPolicy."""
    names = [MANAGED_IDENTIFIER + name for name in cloudwatch_managed_identifiers()]
    names += [r["name"] for r in cloudwatch_identifiers()]
    return {
        "Name": PREFIX,
        "Version": "2021-06-01",
        "Statement": [
            {"Sid": "audit", "DataIdentifier": names,
             "Operation": {"Audit": {"FindingsDestination": {}}}},
            {"Sid": "redact", "DataIdentifier": names,
             "Operation": {"Deidentify": {"MaskConfig": {}}}},
        ],
        "Configuration": {
            "CustomDataIdentifier": [{"Name": r["name"], "Regex": r["regex"]}
                                     for r in cloudwatch_identifiers()]
        },
    }  # fmt: skip


def invocation_log_retention(environ: Any) -> int:
    """INVOCATION_LOG_RETENTION_DAYS of the account: one of the periods CloudWatch Logs accepts;
    1 when not set. One value for the account, because every environment shares the group."""
    given = environ.get("INVOCATION_LOG_RETENTION_DAYS", "")
    if not given:
        return INVOCATION_LOG_RETENTION_DAYS
    if not given.isdigit() or int(given) not in LOG_PERIODS:
        raise SystemExit(
            f"INVOCATION_LOG_RETENTION_DAYS: one of {', '.join(map(str, LOG_PERIODS))}; "
            "nothing changed"
        )
    return int(given)


def template(retention_days: int = INVOCATION_LOG_RETENTION_DAYS) -> dict[str, Any]:
    tags = [{"Key": "project", "Value": PROJECT}]
    # The resource policy that lets X-Ray write spans to CloudWatch Logs (Transaction Search).
    xray_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "TransactionSearchXRayAccess",
                "Effect": "Allow",
                "Principal": {"Service": "xray.amazonaws.com"},
                "Action": "logs:PutLogEvents",
                "Resource": [
                    LOGS + "aws/spans:*",
                    LOGS + "/aws/application-signals/data:*",
                ],
                "Condition": {
                    "ArnLike": {"aws:SourceArn": XRAY},
                    "StringEquals": {"aws:SourceAccount": "${AWS::AccountId}"},
                },
            }
        ],
    }
    return {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Description": "pii-tokenization: account settings shared by every environment",
        "Resources": {
            # The invocation log's key belongs to the account layer, not to an environment: a
            # group shared by every environment cannot depend on a key one of them deletes.
            "InvocationLogKey": {
                "Type": "AWS::KMS::Key",
                "DeletionPolicy": "Delete",
                "Properties": {
                    "Description": f"{PREFIX}: encryption of {INVOCATION_LOG_GROUP}",
                    "EnableKeyRotation": True,
                    "PendingWindowInDays": 7,
                    "KeyPolicy": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Sid": "AccountDelegation",
                                "Effect": "Allow",
                                "Principal": {"AWS": {"Fn::Sub": ROOT_PRINCIPAL}},
                                "Action": "kms:*",
                                "Resource": "*",
                            },
                            {
                                # CloudWatch Logs guide, "Step 2: Set permissions on the KMS key".
                                "Sid": "LogsInvocationGroup",
                                "Effect": "Allow",
                                "Principal": {
                                    "Service": {"Fn::Sub": "logs.${AWS::Region}.amazonaws.com"}
                                },
                                "Action": [
                                    "kms:Encrypt",
                                    "kms:Decrypt",
                                    "kms:ReEncrypt*",
                                    "kms:GenerateDataKey*",
                                    "kms:Describe*",
                                ],
                                "Resource": "*",
                                "Condition": {
                                    "ArnEquals": {
                                        "kms:EncryptionContext:aws:logs:arn": {
                                            "Fn::Sub": f"{LOGS}{INVOCATION_LOG_GROUP}"
                                        }
                                    }
                                },
                            },
                        ],
                    },
                    "Tags": tags + [{"Key": "layer", "Value": "account"}],
                },
            },
            "InvocationLogs": {
                "Type": "AWS::Logs::LogGroup",
                "DeletionPolicy": "Delete",
                "Properties": {
                    "LogGroupName": INVOCATION_LOG_GROUP,
                    "RetentionInDays": retention_days,
                    "DataProtectionPolicy": protection_policy(),
                    "KmsKeyId": {"Fn::GetAtt": ["InvocationLogKey", "Arn"]},
                    "Tags": tags,
                },
            },
            "InvocationLogRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "RoleName": INVOCATION_ROLE,
                    "Path": ROLE_PATH,
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {"Service": "bedrock.amazonaws.com"},
                                "Action": "sts:AssumeRole",
                                "Condition": {
                                    "StringEquals": {
                                        "aws:SourceAccount": {"Ref": "AWS::AccountId"}
                                    },
                                    "ArnLike": {"aws:SourceArn": {"Fn::Sub": BEDROCK}},
                                },
                            }
                        ],
                    },
                    "Policies": [
                        {
                            "PolicyName": "write-invocation-log",
                            "PolicyDocument": {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                                        "Resource": {
                                            "Fn::Sub": f"{LOGS}{INVOCATION_LOG_GROUP}:log-stream:*"
                                        },
                                    },
                                    {
                                        # Denied GenerateDataKey with this role's session,
                                        # invokedBy bedrock (CloudTrail, 2026-12-07).
                                        "Sid": "OwnLogGroupKey",
                                        "Effect": "Allow",
                                        "Action": "kms:GenerateDataKey",
                                        "Resource": {"Fn::GetAtt": ["InvocationLogKey", "Arn"]},
                                        "Condition": {
                                            "StringEquals": {
                                                "kms:ViaService": {
                                                    "Fn::Sub": "logs.${AWS::Region}.amazonaws.com"
                                                }
                                            },
                                            "ArnEquals": {
                                                "kms:EncryptionContext:aws:logs:arn": {
                                                    "Fn::Sub": f"{LOGS}{INVOCATION_LOG_GROUP}"
                                                }
                                            },
                                        },
                                    },
                                ],
                            },
                        }
                    ],
                    "Tags": tags,
                },
            },
            "TransactionSearchPolicy": {
                "Type": "AWS::Logs::ResourcePolicy",
                "Properties": {
                    "PolicyName": f"{PREFIX}-transaction-search",
                    "PolicyDocument": {"Fn::Sub": json.dumps(xray_policy)},
                },
            },
        },
        "Outputs": {
            "InvocationLogRoleArn": {"Value": {"Fn::GetAtt": ["InvocationLogRole", "Arn"]}}
        },
    }


def deploy_stack(session: Any, retention_days: int) -> str:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "account-observability.json"
        path.write_text(json.dumps(template(retention_days), indent=2))
        cmd = ["aws", "cloudformation", "deploy", "--stack-name", ACCOUNT_STACK,
               "--template-file", str(path), "--capabilities", "CAPABILITY_NAMED_IAM",
               "--no-fail-on-empty-changeset", "--tags", f"project={PROJECT}"]  # fmt: skip
        print("+ " + " ".join(cmd), flush=True)
        subprocess.run(cmd, check=True)  # noqa: S603 - fixed aws command, no shell
    outputs = session.client("cloudformation").describe_stacks(StackName=ACCOUNT_STACK)
    values = {o["OutputKey"]: o["OutputValue"] for o in outputs["Stacks"][0]["Outputs"]}
    return str(values["InvocationLogRoleArn"])


def invocation_log(session: Any) -> dict[str, Any] | None:
    bedrock = session.client("bedrock")
    answer: dict[str, Any] = bedrock.get_model_invocation_logging_configuration()
    return answer.get("loggingConfig")


def ours(config: dict[str, Any] | None) -> bool:
    group = ((config or {}).get("cloudWatchConfig") or {}).get("logGroupName")
    return group == INVOCATION_LOG_GROUP


def traces(session: Any) -> str:
    return str(session.client("xray").get_trace_segment_destination()["Destination"])


def state(session: Any) -> dict[str, Any]:
    return {"invocationLog": ours(invocation_log(session)), "traces": traces(session) == TRACES}


def apply(session: Any) -> None:
    retention_days = invocation_log_retention(os.environ)
    if not PREFLIGHT.exists():
        raise SystemExit(f"{PREFLIGHT.relative_to(ROOT)} is missing: make preflight first, "
                         "so that make unbootstrap can restore the account")  # fmt: skip
    current = invocation_log(session)
    if current and not ours(current):
        raise SystemExit("the model invocation log is already set outside this project "
                         f"({json.dumps(current, default=str)}); nothing changed")  # fmt: skip
    role = deploy_stack(session, retention_days)
    if ours(current):
        print(f"invocation log: already {INVOCATION_LOG_GROUP}")
    else:
        session.client("bedrock").put_model_invocation_logging_configuration(
            loggingConfig={
                "cloudWatchConfig": {"logGroupName": INVOCATION_LOG_GROUP, "roleArn": role},
                "textDataDeliveryEnabled": True,
                "imageDataDeliveryEnabled": False,
                "embeddingDataDeliveryEnabled": False,
                "videoDataDeliveryEnabled": False,
            }
        )
        print(f"invocation log: set to {INVOCATION_LOG_GROUP}")
    if traces(session) == TRACES:
        print(f"trace segments: already {TRACES}")
    else:
        session.client("xray").update_trace_segment_destination(Destination=TRACES)
        print(f"trace segments: set to {TRACES}")


def created_groups(before: dict[str, Any], logs: Any) -> list[str]:
    """Transaction Search's shared groups absent before the project and present now."""
    return [
        group
        for group, existed in before.get("logGroups", {}).items()
        if not existed
        and any(
            g["logGroupName"] == group
            for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        )
    ]


def restore(session: Any) -> None:
    """Back to state/account/preflight.json, then the stack; called by make unbootstrap."""
    if not PREFLIGHT.exists():
        print(f"{PREFLIGHT.relative_to(ROOT)} is missing: account settings left as they are")
        return
    before = json.loads(PREFLIGHT.read_text())
    if ours(invocation_log(session)):
        if before["modelInvocationLogging"]:
            session.client("bedrock").put_model_invocation_logging_configuration(
                loggingConfig=before["modelInvocationLogging"]
            )
        else:
            session.client("bedrock").delete_model_invocation_logging_configuration()
        print("invocation log: restored")
    destination = before["traceSegmentDestination"]["Destination"]
    if traces(session) != destination:
        session.client("xray").update_trace_segment_destination(Destination=destination)
        print(f"trace segments: restored to {destination}")
    logs = session.client("logs")
    for group in created_groups(before, logs):
        logs.delete_log_group(logGroupName=group)
        print(f"--- {group} (created by Transaction Search during the project)")
    cfn = session.client("cloudformation")
    try:
        cfn.describe_stacks(StackName=ACCOUNT_STACK)
    except ClientError as e:
        if "does not exist" in str(e):
            return
        raise
    print(f"--- {ACCOUNT_STACK}", flush=True)
    cfn.delete_stack(StackName=ACCOUNT_STACK)
    cfn.get_waiter("stack_delete_complete").wait(StackName=ACCOUNT_STACK)


def main(argv: list[str] | None = None) -> int:
    command = (argv or sys.argv[1:] or ["apply"])[0]
    session = boto3.Session()
    if session.client("sts").get_caller_identity()["Account"] != os.environ["ACCOUNT"]:
        raise SystemExit(f"profile is not in account {os.environ['ACCOUNT_NAME']}; nothing done")
    if command == "apply":
        apply(session)
    elif command == "check":
        s = state(session)
        print(f"account settings: {s}")
        if not all(s.values()):
            raise SystemExit("make account-observability ACCOUNT=<name> first")
    else:
        raise SystemExit(f"unknown command {command}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
