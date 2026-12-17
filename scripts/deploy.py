"""Deploy an environment, or one stack of it with STACK, run by
make deploy:

1. in the prod release stage (Names.release_stage) the Keys stack is the key administrator's
   (make keys): left out, and required to exist;
2. the project's CDK bootstrap must exist in the Region (make bootstrap): its boundary, its
   pipeline role, and the CDK roles every stack is deployed through;
3. the model route in the Region (scripts/model_route.py), context modelRoute: the app
   synthesizes all stacks, so every deploy needs it;
4. the stacks (or STACK) synthesized into a temporary directory (the repository stays
   read-only), then one by one in the order of their imports, Keys and Masking first: a
   change set is prepared, and if it would replace or remove a resource that holds data
   (DATA_TYPES) the deploy stops and the change set is deleted; otherwise it is executed. A
   replacement is never let through: make destroy PURGE=1 when the data does not matter, a
   migration when it does;
5. after the Agent stack, the agent log group with data protection (scripts/observability.py),
   before the agent's first call.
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
from botocore.exceptions import ClientError, WaiterError

from infra.bootstrap_template import role_principals
from infra.config import model, reader_roles, scripted_model_context
from infra.naming import BOOTSTRAP_PARAMETER, STACK_PARTS, Names, names
from infra.retention import retention_context
from scripts.model_route import route
from scripts.observability import protect_agent_logs, require_account_settings

ROOT = Path(__file__).resolve().parents[1]


def run(cmd: list[str], cwd: Path | None = None) -> None:
    print("+ " + " ".join(cmd[:4]) + (" ..." if len(cmd) > 4 else ""), flush=True)
    subprocess.run(cmd, check=True, cwd=cwd)  # noqa: S603 - argument list, no shell


def need_bootstrap(session: Any) -> str:
    try:
        found = session.client("ssm").get_parameter(Name=BOOTSTRAP_PARAMETER)
        return str(found["Parameter"]["Value"])
    except ClientError as e:
        if e.response["Error"]["Code"] == "ParameterNotFound":
            raise SystemExit(
                f"no CDK bootstrap of this project in the Region ({BOOTSTRAP_PARAMETER}): "
                "run make bootstrap ACCOUNT=<name>"
            ) from None
        raise


# Resources whose replacement or removal loses or orphans data: the keys (a new HMAC key leaves
# every stored value unfindable), the vault table and the register of erasures, the user pool and
# its group (who may use the agent), Memory, and the backup vault (its recovery points).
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


def replaced_data(changes: list[dict[str, Any]]) -> list[str]:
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


def execute_checked(cfn: Any, stack: str) -> None:
    """Waits for the prepared change set CHANGE_SET of the stack, refuses it if it would
    replace or remove a data resource (replaced_data), otherwise executes it and waits for the
    stack."""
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


def stack_exists(cfn: Any, stack: str) -> bool:
    try:
        status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
    except ClientError as e:
        if "does not exist" in str(e):
            return False
        raise
    return bool(status != "REVIEW_IN_PROGRESS")


def pipeline_parts(cfn: Any, n: Any, parts: list[str]) -> list[str]:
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


def environment(session: Any) -> tuple[dict[str, Any], Names]:
    """The caller and the environment's names; refuses a profile outside ACCOUNT in [env.<env>]."""
    me: dict[str, Any] = session.client("sts").get_caller_identity()
    if me["Account"] != os.environ["ACCOUNT"]:
        env = os.environ["ENV"]
        raise SystemExit(f"profile is not in ACCOUNT of [env.{env}] (local.toml); nothing done")
    region = os.environ["AWS_REGION"]
    return me, names(os.environ["ENV"], me["Account"], region, os.environ["LOGIN_SUFFIX"],
                     os.environ["BOOTSTRAP_RELEASE_STAGE"])  # fmt: skip


def reader_context(n: Any) -> list[str]:
    """Who may assume each reader role, from the settings of local.toml, as context of the app;
    stops on a missing or invalid setting before anything is synthesized. TESTER_PRINCIPALS is
    not read in the prod release stage, which has no roles of the checks (Names.checks)."""
    try:
        given = {
            role: role_principals(setting, os.environ.get(setting, ""), n.account)
            for role, setting in reader_roles(n.checks).items()
        }
    except ValueError as e:
        account = os.environ["ACCOUNT_NAME"]
        raise SystemExit(f"{e} ({account} in local.toml); nothing done") from None
    return ["-c", f"readerPrincipals={json.dumps(given)}"]


def synth(session: Any, n: Any, out: str, variant: str | None = None) -> None:
    """The CDK app synthesized into out with the model route found in the Region."""
    model_route = route(session.client("bedrock"), model(os.environ))
    print(f"--- model route: {model_route['modelId']}")
    extra = reader_context(n) + (["-c", f"policyVariant={variant}"] if variant else [])
    extra += retention_context(os.environ)
    try:
        extra += scripted_model_context(os.environ)
    except ValueError as e:
        raise SystemExit(f"{e} (local.toml); nothing done") from None
    run(["cdk", "synth", "--quiet", "--no-notices", "--output", out,
         "-c", f"env={n.env}", "-c", f"account={n.account}", "-c", f"region={n.region}",
         "-c", f"loginSuffix={n.login_suffix}", "-c", f"releaseStage={n.release_stage}",
         "-c", f"modelRoute={json.dumps(model_route)}", *extra], cwd=ROOT)  # fmt: skip


def deploy_stack(cfn: Any, stack: str, app: str, require_approval: str) -> None:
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
    session: Any, parts: list[str], variant: str | None = None, require_approval: str = "broadening"
) -> None:
    """Each PiiToken-<env>-<part> through a checked change set: Keys, Masking, then the rest.
    variant sets the context policyVariant of the Gateway stack (infra/stacks/gateway.py
    VARIANTS)."""
    _, n = environment(session)
    cfn = session.client("cloudformation")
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
    # Keys first (the other stacks name its keys and roles), then Masking (the project key).
    first = [p for p in ("Keys", "Masking") if p in parts]
    with tempfile.TemporaryDirectory() as out:
        synth(session, n, out, variant)
        for part in first + [p for p in parts if p not in first]:
            deploy_stack(cfn, n.stack(part), out, require_approval)
    if "Agent" in parts:
        print("--- agent log group")
        protect_agent_logs(session, n.env)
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
