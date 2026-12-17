"""Write the CDK bootstrap template with the deploy-side roles trusting only the pipeline.

The stock template (the installed CDK CLI's bootstrap-template.yaml) lets every principal of
the account assume cdk-<qualifier>-deploy-role, -file-publishing-role, -image-publishing-role
and -lookup-role (Principal: the account; IAM policies of the caller decide). This script
copies it and:
- narrows those four trust policies to the pipeline roles pii-token-pipeline-github and
  pii-token-pipeline-sso (aws:PrincipalArn, ArnLike; infra/bootstrap/account.yaml), and drops
  the cross-account trust statements: a person deploys exactly as the pipeline does;
- keeps the deploy role off other applications' stacks: CloudFormation writes (import and
  refactor included) only on PiiToken-*; with --release-stage prod also off PiiToken-*-Keys,
  which the key administrator deploys (make keys), and PiiToken-*-Backup, which the backup
  administrator deploys (make backup);
- removes ReadOnlyAccess from the lookup role (the app makes no lookups) and lets it read only
  the templates of PiiToken-* stacks, for the IAM change review of cdk deploy.
make bootstrap passes the result to cdk bootstrap --template.

    python -m infra.bootstrap_template --caller-arn <sts arn> --release-stage test|prod OUT

Each account role a person assumes (pii-token-key-admin, pii-token-pipeline-sso,
pii-token-backup-admin, pii-token-restore) trusts its own list of
principals from local.toml (role_principals), so the separation of duties is a setting of the
account, not of whoever runs make bootstrap. derive_patterns writes the caller's identity in
the form those lists take (make preflight prints it): an IAM Identity Center role
(AWSReservedSSO_<PermissionSet>_<16 hex>) gives every role of that permission set, under
aws-reserved/sso.amazonaws.com/ with and without a region segment; another assumed role gives
that role (path /); an IAM user gives that user. The trusted pipeline roles are printed on
stdout.
"""

from __future__ import annotations

import argparse
import copy
import json
import re
import sys
from pathlib import Path
from typing import Any

import yaml

from infra.naming import PIPELINE_ROLES, RELEASE_STAGES, ROLE_PATH

# The template of the CDK CLI installed in the tools image (Dockerfile).
STOCK = Path("/opt/cdk-cli/node_modules/aws-cdk/lib/api/bootstrap/bootstrap-template.yaml")
RESTRICTED_ROLES = (
    "DeploymentActionRole",
    "FilePublishingRole",
    "ImagePublishingRole",
    "LookupRole",
)
# The environments' stacks PiiToken-<env>-<Part>; not PiiTokenToolkit, not pii-token-*.
STACKS = "PiiToken-*/*"
KEY_STACKS = "PiiToken-*-Keys/*"
BACKUP_STACKS = "PiiToken-*-Backup/*"
# Every CloudFormation write the stock deploy role allows (DeployPermissions, CliPermissions,
# Refactor); all authorize on the stack (Service Authorization Reference, CloudFormation).
STACK_WRITES = [
    "cloudformation:CreateStackRefactor",
    "cloudformation:ExecuteStackRefactor",
    "cloudformation:CreateChangeSet",
    "cloudformation:DeleteChangeSet",
    "cloudformation:ExecuteChangeSet",
    "cloudformation:CreateStack",
    "cloudformation:UpdateStack",
    "cloudformation:RollbackStack",
    "cloudformation:ContinueUpdateRollback",
    "cloudformation:DeleteStack",
    "cloudformation:UpdateTerminationProtection",
]
ACCOUNT = {"Ref": "AWS::AccountId"}
NO_VALUE = {"Ref": "AWS::NoValue"}

_STS = re.compile(r"^arn:(aws[\w-]*):sts::(\d{12}):assumed-role/([\w+=,.@-]+)/[\w+=,.@-]+$")
_IAM_USER = re.compile(r"^arn:(aws[\w-]*):iam::(\d{12}):user/([\w+=,.@/-]+)$")
_SSO_ROLE = re.compile(r"^AWSReservedSSO_(.+)_[0-9a-f]{16}$")
SSO_PATH = "aws-reserved/sso.amazonaws.com/"


def derive_patterns(caller_arn: str) -> list[str]:
    """The caller's identity as trust patterns (see the module docstring)."""
    if m := _STS.match(caller_arn):
        partition, account, role = m.groups()
        if sso := _SSO_ROLE.match(role):
            name = f"AWSReservedSSO_{sso[1]}_{'?' * 16}"
            base = f"arn:{partition}:iam::{account}:role/{SSO_PATH}"
            return [f"{base}{name}", f"{base}*/{name}"]
        return [f"arn:{partition}:iam::{account}:role/{role}"]
    if _IAM_USER.match(caller_arn):
        return [caller_arn]
    raise ValueError(
        "cannot derive the deployer from the caller identity (root or federated user): "
        "bootstrap as an IAM Identity Center role, an IAM role or an IAM user"
    )


_PRINCIPAL = re.compile(r"^arn:aws[\w-]*:iam::(\d{12}):(?:role|user)/([\w+=,.@/*?-]+)$")


def role_principals(setting: str, value: str, account: str) -> list[str]:
    """The ARN patterns one account role trusts (<setting> in [account.<name>] of local.toml, comma
    separated): IAM roles or users of this account. Refused: no pattern, another account, the
    account root, and a pattern whose last path segment is only wildcards, which would trust
    every role or user under that path."""
    patterns = [p.strip() for p in value.split(",") if p.strip()]
    if not patterns:
        raise ValueError(f"{setting} is empty: name the IAM roles or users the role trusts")
    for pattern in patterns:
        m = _PRINCIPAL.match(pattern)
        if not m or m[1] != account or not m[2].rsplit("/", 1)[-1].strip("*?"):
            raise ValueError(
                f"{setting}: {pattern!r} is not an ARN pattern of one IAM role or user of "
                f"account {account} (arn:aws:iam::{account}:role/<path>/<name>)"
            )
    return patterns


def trusted_patterns(caller_arn: str) -> list[str]:
    """The pipeline roles of the caller's account (infra/bootstrap/account.yaml): a person
    deploys through pii-token-pipeline-sso, as the pipeline does through -github. An ARN of a
    role that does not exist (yet) matches no principal."""
    partition, account = caller_arn.split(":")[1], caller_arn.split(":")[4]
    return [f"arn:{partition}:iam::{account}:role{ROLE_PATH}{name}" for name in PIPELINE_ROLES]


def _stack_arn(pattern: str) -> dict[str, Any]:
    return {
        "Fn::Sub": f"arn:${{AWS::Partition}}:cloudformation:*:${{AWS::AccountId}}:stack/{pattern}"
    }


def deploy_role_denies(release_stage: str) -> list[dict[str, Any]]:
    """Writes (import and refactor included) only on the environments' stacks; on a prod
    account not on their key stacks (make keys) or backup stacks (make backup) either."""
    denies: list[dict[str, Any]] = [
        {
            "Sid": "DenyOtherStacks",
            "Effect": "Deny",
            "Action": STACK_WRITES,
            "NotResource": _stack_arn(STACKS),
        }
    ]
    if release_stage == "prod":
        denies.append(
            {
                "Sid": "DenyKeyStacks",
                "Effect": "Deny",
                "Action": STACK_WRITES,
                "Resource": [_stack_arn(KEY_STACKS), _stack_arn(BACKUP_STACKS)],
            }
        )
        # The pipeline never deletes production (cdk destroy goes through this role).
        denies.append(
            {
                "Sid": "DenyDeleteStacks",
                "Effect": "Deny",
                "Action": "cloudformation:DeleteStack",
                "Resource": "*",
            }
        )
    return denies


def narrow_policies(template: dict[str, Any], release_stage: str) -> dict[str, Any]:
    """Deploy role: Deny statements added (deploy_role_denies). Lookup role: no
    ReadOnlyAccess (the app makes no lookups); it reads only the templates of the environments'
    stacks, which cdk deploy reads with it to show the IAM changes before asking for approval
    (readCurrentTemplate; without --require-approval never). A role it can assume but that
    cannot read fails the deploy: cdk falls back to the deploy role only when the assumption
    fails."""
    if release_stage not in RELEASE_STAGES:
        raise ValueError(f"release stage must be one of {RELEASE_STAGES}: {release_stage!r}")
    out = copy.deepcopy(template)
    deploy = out["Resources"]["DeploymentActionRole"]["Properties"]
    (default,) = deploy["Policies"]
    default["PolicyDocument"]["Statement"].extend(deploy_role_denies(release_stage))
    lookup = out["Resources"]["LookupRole"]["Properties"]
    lookup.pop("ManagedPolicyArns", None)
    (read,) = lookup["Policies"]
    read["PolicyDocument"]["Statement"].append(
        {
            "Sid": "ReadEnvironmentStackTemplates",
            "Effect": "Allow",
            "Action": ["cloudformation:DescribeStacks", "cloudformation:GetTemplate"],
            "Resource": _stack_arn(STACKS),
        }
    )
    return out


def _restrict(condition: Any, pattern: Any) -> dict[str, Any]:
    """Add ArnLike aws:PrincipalArn to a statement condition (plain or Fn::If)."""
    arn_like = {"ArnLike": {"aws:PrincipalArn": pattern}}
    if condition is None or condition == NO_VALUE:
        return arn_like
    if isinstance(condition, dict) and set(condition) == {"Fn::If"}:
        name, then, other = condition["Fn::If"]
        return {"Fn::If": [name, _restrict(then, pattern), _restrict(other, pattern)]}
    if isinstance(condition, dict) and "ArnLike" not in condition:
        return {**condition, **arn_like}
    raise ValueError(f"unexpected trust condition in the bootstrap template: {condition!r}")


def restrict_template(template: dict[str, Any], pattern: Any) -> dict[str, Any]:
    out = copy.deepcopy(template)
    for name in RESTRICTED_ROLES:
        doc = out["Resources"][name]["Properties"]["AssumeRolePolicyDocument"]
        kept = []
        for st in doc["Statement"]:
            if "Fn::If" in st:  # cross-account trust (--trust / --trust-for-lookup): dropped
                continue
            if st.get("Principal") != {"AWS": ACCOUNT}:
                raise ValueError(f"{name}: unexpected trust statement {st!r}")
            kept.append({**st, "Condition": _restrict(st.get("Condition"), pattern)})
        if not kept:
            raise ValueError(f"{name}: no same-account trust statement found")
        doc["Statement"] = kept
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--caller-arn", required=True)
    parser.add_argument("--release-stage", required=True, choices=RELEASE_STAGES)
    parser.add_argument("--stock", type=Path, default=STOCK)
    parser.add_argument("out", type=Path)
    args = parser.parse_args(argv)
    try:
        patterns = trusted_patterns(args.caller_arn)
        template = yaml.safe_load(args.stock.read_text())
        narrowed = narrow_policies(restrict_template(template, patterns), args.release_stage)
        args.out.write_text(json.dumps(narrowed, indent=1))
    except (ValueError, OSError, KeyError) as e:
        print(f"bootstrap_template: {e}", file=sys.stderr)
        return 2
    print(",".join(patterns))
    return 0


if __name__ == "__main__":
    sys.exit(main())
