"""Deploy an environment, or one stack of it with STACK, run by
make deploy:

1. the project's CDK bootstrap must exist in the Region (make bootstrap);
2. stack pii-token-<env>-boundary (infra/bootstrap/boundary.yaml) with the operator's own
   credentials: the CDK execution role may not create policies, so it cannot set its own
   boundary; every role of the environment carries this one;
2a. stack pii-token-<env>-vault-key (infra/bootstrap/vault-key.yaml), also with the operator's
   credentials: the vault key, administered by the operator so that no template deployed by
   the execution role can change its policy, and the interceptor role its policy names;
3. the model route in the Region (scripts/model_route.py), context modelRoute: the app
   synthesizes all five stacks, so every deploy needs it;
4. the five stacks (or STACK) synthesized once into a temporary directory (the repository stays
   read-only), then one by one in the order of their imports: a change set is prepared, and
   if it would replace or remove a resource that holds data (DATA_TYPES) the deploy stops
   and the change set is deleted; otherwise it is executed. The vault key stack goes through
   the same check. A replacement is never let through: make destroy PURGE=1 when the data
   does not matter, a migration when it does;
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

from infra.config import MODEL
from infra.naming import BOOTSTRAP_PARAMETER, PROJECT, STACK_PARTS, names
from scripts.model_route import route
from scripts.observability import protect_agent_logs, require_account_settings

ROOT = Path(__file__).resolve().parents[1]
BOUNDARY_TEMPLATE = ROOT / "infra/bootstrap/boundary.yaml"
VAULT_KEY_TEMPLATE = ROOT / "infra/bootstrap/vault-key.yaml"


def run(cmd: list[str], cwd: Path | None = None) -> None:
    print("+ " + " ".join(cmd[:4]) + (" ..." if len(cmd) > 4 else ""), flush=True)
    subprocess.run(cmd, check=True, cwd=cwd)


def need_bootstrap(session) -> str:
    try:
        return session.client("ssm").get_parameter(Name=BOOTSTRAP_PARAMETER)["Parameter"]["Value"]
    except ClientError as e:
        if e.response["Error"]["Code"] == "ParameterNotFound":
            raise SystemExit(
                f"no CDK bootstrap of this project in the Region ({BOOTSTRAP_PARAMETER}): "
                f"run make bootstrap ENV={os.environ['ENV']}"
            ) from None
        raise


# Resources whose replacement or removal loses or orphans data: the keys (a new HMAC key makes
# every stored token unverifiable), the vault table, the user pool and its group (who may use the
# agent), and Memory.
DATA_TYPES = {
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


def execute_checked(cfn, stack: str, may_change: bool = True) -> None:
    """Waits for the prepared change set CHANGE_SET of the stack, refuses it if it touches
    data resources, or changes anything when may_change is False (the key stack deployed by
    a role that is not its admin), otherwise executes it and waits for the stack."""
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
    if changes and not may_change:
        cfn.delete_change_set(StackName=stack, ChangeSetName=CHANGE_SET)
        raise SystemExit(
            f"{stack}: the keys would change, and only their admin (the role that created them) "
            "may change them. Nothing changed. Deploy as that role."
        )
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


def role_name(caller_arn: str) -> str:
    """The IAM role behind a role session."""
    if ":assumed-role/" not in caller_arn:
        raise SystemExit(f"deploy needs a role session, not {caller_arn}")
    return caller_arn.split(":assumed-role/", 1)[1].split("/", 1)[0]


def operator_role(session, caller_arn: str) -> str:
    """The IAM role behind the operator's session, with its path (e.g. an SSO role under
    /aws-reserved/)."""
    return session.client("iam").get_role(RoleName=role_name(caller_arn))["Role"]["Arn"]


def key_admin(stack_parameters: dict | None, caller_role: str, caller_role_arn) -> tuple:
    """The OperatorRole parameter of the key stack and whether the caller may change it. The
    role that creates the keys administers them, and a deploy never replaces it: a CI role
    deploying an environment a person created gets an empty change set and no KMS call. An
    imported key stack has no parameters; its first deploy takes the caller."""
    admin = (stack_parameters or {}).get("OperatorRole")
    if not admin:
        return {"ParameterKey": "OperatorRole", "ParameterValue": caller_role_arn()}, True
    previous = {"ParameterKey": "OperatorRole", "UsePreviousValue": True}
    return previous, admin.rsplit("/", 1)[1] == caller_role


def environment(session):
    """The caller and the environment's names; refuses a profile outside ACCOUNT_<env>."""
    me = session.client("sts").get_caller_identity()
    if me["Account"] != os.environ["ACCOUNT"]:
        raise SystemExit(f"profile is not in ACCOUNT_{os.environ['ENV']}; nothing done")
    region = os.environ["AWS_REGION"]
    return me, names(os.environ["ENV"], me["Account"], region, os.environ["LOGIN_SUFFIX"])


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


def synth(session, n, out: str, version: str, variant: str | None = None) -> None:
    """The CDK app synthesized into out with the model route found in the Region and the
    guardrail version for the Vault and Agent stacks."""
    model_route = route(session.client("bedrock"), MODEL)
    print(f"--- model route: {model_route['modelId']}")
    extra = ["-c", f"policyVariant={variant}"] if variant else []
    if os.environ.get("MEMORY_EXPIRY_DAYS"):
        extra += ["-c", f"memoryExpiryDays={os.environ['MEMORY_EXPIRY_DAYS']}"]
    run(["cdk", "synth", "--quiet", "--no-notices", "--output", out,
         "-c", f"env={n.env}", "-c", f"account={n.account}", "-c", f"region={n.region}",
         "-c", f"loginSuffix={n.login_suffix}", "-c", f"modelRoute={json.dumps(model_route)}",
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


def refuse_retained_without_stack(session, cfn, n, parts: list[str]) -> None:
    """Stops before creating a stack whose data resources were retained by an earlier destroy:
    creating them again would collide with the retained names (make import adopts them)."""
    from scripts.adopt import owners, retained_resources

    missing = [s for s in [n.vault_key_stack, *[n.stack(p) for p in parts]]
               if not stack_exists(cfn, s)]  # fmt: skip
    if not missing:
        # Nothing to create, nothing to collide with; and no DescribeKey on keys the caller
        # may not be named in (a CI role on an environment a person created).
        return
    left = [r for r in retained_resources(session, n.env) if owners(n, r) in missing]
    if left:
        raise SystemExit(
            "retained data of an earlier destroy: " + ", ".join(left) + ". Run make import "
            f"ENV={n.env} to adopt it, or make destroy ENV={n.env} PURGE=1 to delete it."
        )


def deploy(
    session, parts: list[str], variant: str | None = None, require_approval: str = "broadening"
) -> None:
    """Boundary stack, vault key stack, then each PiiToken-<env>-<part> through a checked
    change set. variant sets the context policyVariant of the Gateway stack
    (infra/stacks/gateway.py VARIANTS)."""
    me, n = environment(session)
    region = n.region
    stacks = [n.stack(p) for p in parts]
    print(f"deploy: {', '.join(stacks)} in {region}; CDK bootstrap version "
          f"{need_bootstrap(session)}")  # fmt: skip
    if "Agent" in parts:
        require_account_settings(session)  # before any change, not after the Agent stack

    print(f"--- {n.boundary_stack} (permissions boundary of the environment's roles)")
    run(["aws", "cloudformation", "deploy", "--stack-name", n.boundary_stack,
         "--template-file", str(BOUNDARY_TEMPLATE),
         "--parameter-overrides", f"Env={n.env}", f"EnvSnake={n.env.replace('-', '_')}",
         "--capabilities", "CAPABILITY_NAMED_IAM", "--no-fail-on-empty-changeset",
         "--tags", f"project={PROJECT}", f"env={n.env}"])  # fmt: skip

    cfn = session.client("cloudformation")
    refuse_retained_without_stack(session, cfn, n, parts)
    print(f"--- {n.vault_key_stack} (keys, administered by their creator; interceptor role)")
    exists = stack_exists(cfn, n.vault_key_stack)
    parameters = None
    if exists:
        found = cfn.describe_stacks(StackName=n.vault_key_stack)["Stacks"][0]
        parameters = {p["ParameterKey"]: p["ParameterValue"] for p in found.get("Parameters", [])}
    admin, may_change = key_admin(parameters, role_name(me["Arn"]),
                                  lambda: operator_role(session, me["Arn"]))  # fmt: skip
    cfn.create_change_set(
        StackName=n.vault_key_stack,
        ChangeSetName=CHANGE_SET,
        ChangeSetType="UPDATE" if exists else "CREATE",
        TemplateBody=VAULT_KEY_TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": "Env", "ParameterValue": n.env}, admin],
        Capabilities=["CAPABILITY_NAMED_IAM"],
        Tags=[{"Key": "project", "Value": PROJECT}, {"Key": "env", "Value": n.env}],
    )
    execute_checked(cfn, n.vault_key_stack, may_change=may_change)

    print(f"--- {', '.join(stacks)}" + (f" (policyVariant {variant})" if variant else ""))
    rest = [p for p in parts if p != "Masking"]
    if "Masking" in parts:
        # Masking first: it publishes the guardrail version the other stacks are built with.
        with tempfile.TemporaryDirectory() as out:
            synth(session, n, out, UNKNOWN_VERSION, variant)
            deploy_stack(cfn, n.stack("Masking"), out, require_approval)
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
    if parts == list(STACK_PARTS):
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
