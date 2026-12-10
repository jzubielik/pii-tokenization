"""Deploy an environment, or one stack of it with STACK, run by
make deploy:

1. the project's CDK bootstrap must exist in the Region (make bootstrap): its boundary, its
   pipeline roles, and the CDK roles every stack is deployed through;
2. in the prod release stage (Names.release_stage) the Keys stack is the key administrator's
   (make keys): left out, and required to exist;
3. the model route in the Region (scripts/model_route.py), context modelRoute: the app
   synthesizes all stacks, so every deploy needs it;
4. the stacks (or STACK) synthesized into a temporary directory (the repository stays
   read-only), then one by one in the order of their imports, Keys and Masking first: a
   change set is prepared, and if it would replace or remove a resource that holds data
   (DATA_TYPES) the deploy stops and the change set is deleted; otherwise it is executed. A
   replacement is never let through: make destroy PURGE=1 when the data does not matter, a
   migration when it does;
5. after the Agent stack, the agent log group with data protection (scripts/observability.py),
   before the agent's first call;
6. after a full deploy, guardrail versions beyond the newest KEEP_GUARDRAIL_VERSIONS deleted.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import boto3
from botocore.exceptions import ClientError, WaiterError

from infra.bootstrap_template import role_principals
from infra.config import MODEL, READER_PRINCIPALS
from infra.naming import BOOTSTRAP_PARAMETER, STACK_PARTS, names
from scripts.model_route import route
from scripts.observability import protect_agent_logs, require_account_settings

ROOT = Path(__file__).resolve().parents[1]


def run(cmd: list[str], cwd: Path | None = None) -> None:
    print("+ " + " ".join(cmd[:4]) + (" ..." if len(cmd) > 4 else ""), flush=True)
    subprocess.run(cmd, check=True, cwd=cwd)  # noqa: S603 - argument list, no shell


def need_bootstrap(session) -> str:
    try:
        return session.client("ssm").get_parameter(Name=BOOTSTRAP_PARAMETER)["Parameter"]["Value"]
    except ClientError as e:
        if e.response["Error"]["Code"] == "ParameterNotFound":
            raise SystemExit(
                f"no CDK bootstrap of this project in the Region ({BOOTSTRAP_PARAMETER}): "
                "run make bootstrap ACCOUNT=<name>"
            ) from None
        raise


# Resources whose replacement or removal loses or orphans data: the keys (a new HMAC key makes
# every stored token unverifiable), the vault table, the user pool and its group (who may use the
# agent), Memory, and the backup vault (its recovery points).
DATA_TYPES = {
    "AWS::Backup::BackupVault",
    "AWS::KMS::Key",
    "AWS::DynamoDB::GlobalTable",
    "AWS::Cognito::UserPool",
    "AWS::Cognito::UserPoolGroup",
    "AWS::BedrockAgentCore::Memory",
}
CHANGE_SET = "pii-token-deploy"
NO_CHANGES = ("didn't contain changes", "No updates are to be performed")


def replaced_data(changes: list[dict]) -> list[str]:
    """Data resources the change set would replace (Replacement True or Conditional) or remove."""
    found = []
    for c in changes:
        r = c.get("ResourceChange", {})
        if r.get("ResourceType") not in DATA_TYPES:
            continue
        name = f"{r['LogicalResourceId']} ({r['ResourceType']}"
        if r.get("Action") == "Remove":
            found.append(f"{name}, Remove)")
        elif r.get("Action") == "Modify" and r.get("Replacement") in ("True", "Conditional"):
            found.append(f"{name}, Replacement {r['Replacement']})")
    return found


def execute_checked(cfn, stack: str) -> None:
    """Waits for the prepared change set CHANGE_SET of the stack, refuses it if it touches
    data resources, otherwise executes it and waits for the stack."""
    try:
        cfn.get_waiter("change_set_create_complete").wait(
            StackName=stack, ChangeSetName=CHANGE_SET, WaiterConfig={"Delay": 5}
        )
    except WaiterError:
        found = cfn.describe_change_set(StackName=stack, ChangeSetName=CHANGE_SET)
        if any(text in found.get("StatusReason", "") for text in NO_CHANGES):
            cfn.delete_change_set(StackName=stack, ChangeSetName=CHANGE_SET)
            print(f"{stack}: no changes")
            return
        raise SystemExit(f"{stack}: change set failed: {found.get('StatusReason')}") from None
    changes, token = [], None
    while True:
        page = cfn.describe_change_set(
            StackName=stack, ChangeSetName=CHANGE_SET, **({"NextToken": token} if token else {})
        )
        changes += page["Changes"]
        token = page.get("NextToken")
        if not token:
            break
    refused = replaced_data(changes)
    if refused:
        cfn.delete_change_set(StackName=stack, ChangeSetName=CHANGE_SET)
        raise SystemExit(
            f"{stack}: the change would replace or remove data: {'; '.join(refused)}. Nothing "
            "changed. If the data does not matter: make destroy PURGE=1 and deploy again; "
            "otherwise migrate it (docs/runbook.md)."
        )
    new = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"] == "REVIEW_IN_PROGRESS"
    cfn.execute_change_set(StackName=stack, ChangeSetName=CHANGE_SET)
    waiter = "stack_create_complete" if new else "stack_update_complete"
    cfn.get_waiter(waiter).wait(StackName=stack, WaiterConfig={"Delay": 10, "MaxAttempts": 360})
    print(f"{stack}: {'created' if new else 'updated'}")


def stack_exists(cfn, stack: str) -> bool:
    try:
        status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
    except ClientError as e:
        if "does not exist" in str(e):
            return False
        raise
    return status != "REVIEW_IN_PROGRESS"


def pipeline_parts(cfn, n, parts: list[str]) -> list[str]:
    """The parts the pipeline deploys. In the prod release stage the key administrator deploys
    the Keys stack (make keys): it is left out, and must exist before anything else."""
    if n.release_stage != "prod" or "Keys" not in parts:
        return parts
    if not stack_exists(cfn, n.stack("Keys")):
        raise SystemExit(
            f"{n.stack('Keys')} is not deployed: in the prod release stage the key "
            f"administrator deploys it first (make keys ENV={n.env})"
        )
    print(f"{n.stack('Keys')}: deployed by the key administrator (make keys), left out")
    return [p for p in parts if p != "Keys"]


def environment(session):
    """The caller and the environment's names; refuses a profile outside ACCOUNT_<env>."""
    me = session.client("sts").get_caller_identity()
    if me["Account"] != os.environ["ACCOUNT"]:
        raise SystemExit(f"profile is not in ACCOUNT_{os.environ['ENV']}; nothing done")
    region = os.environ["AWS_REGION"]
    return me, names(os.environ["ENV"], me["Account"], region, os.environ["LOGIN_SUFFIX"],
                     os.environ["BOOTSTRAP_RELEASE_STAGE"])  # fmt: skip


# Placeholder guardrailVersion for a synthesis from which only the Masking stack is deployed.
UNKNOWN_VERSION = "pending"


def guardrail_version(cfn, n) -> str:
    """The guardrail version the deployed Masking stack published (its output)."""
    try:
        stack = cfn.describe_stacks(StackName=n.stack("Masking"))["Stacks"][0]
    except ClientError as e:
        if "does not exist" in str(e):
            raise SystemExit(f"{n.stack('Masking')} is not deployed: deploy it first") from None
        raise
    outputs = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}
    return outputs["GuardrailVersionNumber"]


# Bedrock keeps at most 20 versions per guardrail (not adjustable) and the Masking stack retains
# each one it replaces. After a full deploy every consumer uses the current one; the two before
# it stay for a manual rollback.
KEEP_GUARDRAIL_VERSIONS = 3


def old_guardrail_versions(versions: list[str], current: str) -> list[str]:
    """Numbered versions beyond the newest KEEP_GUARDRAIL_VERSIONS; none when current is not
    among the kept ones."""
    numbered = sorted((v for v in versions if v.isdigit()), key=int, reverse=True)
    kept, old = numbered[:KEEP_GUARDRAIL_VERSIONS], numbered[KEEP_GUARDRAIL_VERSIONS:]
    return sorted(old, key=int) if current in kept else []


def delete_old_guardrail_versions(session, cfn, n) -> None:
    """Runs after a full deploy only: with one stack deployed, the others may still use an older
    version. A failed deletion is reported; the environment already runs."""
    stack = cfn.describe_stacks(StackName=n.stack("Masking"))["Stacks"][0]
    masking = {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}
    guardrail, current = masking["GuardrailIdentifier"], masking["GuardrailVersionNumber"]
    bedrock = session.client("bedrock")
    found = [g["version"] for page in bedrock.get_paginator("list_guardrails").paginate(
        guardrailIdentifier=guardrail) for g in page["guardrails"]]  # fmt: skip
    for version in old_guardrail_versions(found, current):
        try:
            bedrock.delete_guardrail(guardrailIdentifier=guardrail, guardrailVersion=version)
            print(f"--- guardrail version {version} deleted")
        except ClientError as e:
            print(f"--- guardrail version {version} not deleted: {e}")


def reader_context(account: str) -> list[str]:
    """Who may assume each reader role, from the settings of local.mk, as context of the app;
    stops on a missing or invalid setting before anything is synthesized."""
    try:
        given = {
            role: role_principals(setting, os.environ.get(setting, ""), account)
            for role, setting in READER_PRINCIPALS.items()
        }
    except ValueError as e:
        raise SystemExit(f"{e} ({os.environ['ACCOUNT_NAME']} in local.mk); nothing done") from None
    return ["-c", f"readerPrincipals={json.dumps(given)}"]


def synth(session, n, out: str, version: str, variant: str | None = None) -> None:
    """The CDK app synthesized into out with the model route found in the Region and the
    guardrail version for the Vault and Agent stacks."""
    model_route = route(session.client("bedrock"), MODEL)
    print(f"--- model route: {model_route['modelId']}")
    extra = reader_context(n.account) + (["-c", f"policyVariant={variant}"] if variant else [])
    if os.environ.get("MEMORY_EXPIRY_DAYS"):
        extra += ["-c", f"memoryExpiryDays={os.environ['MEMORY_EXPIRY_DAYS']}"]
    run(["cdk", "synth", "--quiet", "--no-notices", "--output", out,
         "-c", f"env={n.env}", "-c", f"account={n.account}", "-c", f"region={n.region}",
         "-c", f"loginSuffix={n.login_suffix}", "-c", f"releaseStage={n.release_stage}",
         "-c", f"modelRoute={json.dumps(model_route)}",
         "-c", f"guardrailVersion={version}", *extra], cwd=ROOT)  # fmt: skip


def deploy_stack(cfn, stack: str, app: str, require_approval: str) -> None:
    """One stack from the synthesized app through a checked change set."""
    print(f"--- {stack}", flush=True)
    run(["cdk", "deploy", stack, "--app", app, "--exclusively", "--no-notices",
         "--require-approval", require_approval,
         "--method=prepare-change-set", "--change-set-name", CHANGE_SET],
        cwd=ROOT)  # fmt: skip
    try:
        execute_checked(cfn, stack)
    except ClientError as e:
        if e.response["Error"]["Code"] != "ChangeSetNotFound":
            raise
        print(f"{stack}: no changes")


def deploy(
    session, parts: list[str], variant: str | None = None, require_approval: str = "broadening"
) -> None:
    """Each PiiToken-<env>-<part> through a checked change set: Keys, Masking, then the rest.
    variant sets the context policyVariant of the Gateway stack (infra/stacks/gateway.py
    VARIANTS)."""
    _, n = environment(session)
    cfn = session.client("cloudformation")
    # Asked before the prod release stage leaves Keys out: the environment is whole either way.
    whole = parts == list(STACK_PARTS)
    parts = pipeline_parts(cfn, n, parts)
    stacks = [n.stack(p) for p in parts]
    print(f"deploy: {', '.join(stacks)} in {n.region}; CDK bootstrap version "
          f"{need_bootstrap(session)}")  # fmt: skip
    if "Agent" in parts:
        require_account_settings(session)  # before any change, not after the Agent stack
    # Data retained by an earlier destroy is not searched for here: finding it by tag lists the
    # whole account (tag:GetResources has no resource or condition). Rebuilding an environment
    # whose data was retained: make import first (docs/runbook.md).

    print(f"--- {', '.join(stacks)}" + (f" (policyVariant {variant})" if variant else ""))
    first = [p for p in ("Keys", "Masking") if p in parts]
    rest = [p for p in parts if p not in first]
    if first:
        # Keys first (the other stacks name its keys and role), then Masking: it publishes the
        # guardrail version the other stacks are built with.
        with tempfile.TemporaryDirectory() as out:
            synth(session, n, out, UNKNOWN_VERSION, variant)
            for part in first:
                deploy_stack(cfn, n.stack(part), out, require_approval)
    if rest:
        version = guardrail_version(cfn, n)
        print(f"--- guardrail version {version}")
        with tempfile.TemporaryDirectory() as out:
            synth(session, n, out, version, variant)
            for part in rest:
                deploy_stack(cfn, n.stack(part), out, require_approval)
    if "Agent" in parts:
        print("--- agent log group")
        protect_agent_logs(session, n.env)
    if whole:
        delete_old_guardrail_versions(session, cfn, n)
    print(f"deploy: done ({', '.join(stacks)})")


def parts_to_deploy(stack: str) -> list[str]:
    if not stack:
        return list(STACK_PARTS)
    if stack not in STACK_PARTS:
        raise SystemExit(f"STACK must be one of {', '.join(STACK_PARTS)}")
    return [stack]


APPROVALS = ("broadening", "any-change", "never")


def approval(value: str) -> str:
    """cdk --require-approval; empty keeps cdk's default (broadening: asks before IAM changes)."""
    value = value or "broadening"
    if value not in APPROVALS:
        raise SystemExit(f"APPROVE must be one of {', '.join(APPROVALS)}")
    return value


def main() -> int:
    parts = parts_to_deploy(os.environ.get("STACK", ""))
    deploy(boto3.Session(), parts, os.environ.get("VARIANT") or None,
           approval(os.environ.get("APPROVE", "")))  # fmt: skip
    return 0


if __name__ == "__main__":
    sys.exit(main())
