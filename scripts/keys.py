"""PiiToken-<env>-Keys as the key administrator: make keys deploys it (prod release stage),
make keys-destroy schedules its keys' deletion (every account: the key policies admit the key
administrator, on a test account also the execution role and, for the Memory key, whom IAM
allows; make destroy PURGE=1 leaves the keys alone).

In the prod release stage (Names.release_stage) the pipeline leaves the Keys stack out
(scripts/deploy.py pipeline_parts, scripts/destroy.py targets), and on a prod account its roles
are denied it (infra/bootstrap). The key administrator deploys it (make keys):

1. the caller must be the role pii-token-key-admin (KEY_ADMIN_PROFILE in [account.<name>]);
2. the app is synthesized with a placeholder model route (stack_template);
3. a change set with the caller's credentials, no CloudFormation service role
   (apply_as_caller, shared with scripts/backup.py);
4. its changes are printed; a replacement or removal of a key is refused (scripts/deploy.py
   replaced_data); unless APPROVE=never, the change set runs only after "yes";
5. the keys are checked: enabled, rotation on for the vault and Memory keys, and every policy
   holds the statements that keep key management with the key administrator, found by their
   statement ids; the text of a statement is the template's and is not compared.

and deletes them (make keys-destroy), once the environment's other stacks are gone (they use
its exports) and the stack name is typed (CONFIRM without a terminal): the stack, whose keys
are retained, then each of its keys scheduled for deletion (7 days, cancellable until then).
Keys the stack no longer holds (an earlier failed run) are found among the keys the key
administrator may read, by their project and env tags.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

import boto3
from botocore.exceptions import WaiterError

from infra.bootstrap_template import role_principals
from infra.config import READER_PRINCIPALS
from infra.naming import KEY_ADMIN_ROLE, PROJECT, STACK_PARTS
from scripts.deploy import (
    CHANGE_SET,
    NO_CHANGES,
    ROOT,
    environment,
    replaced_data,
    run,
    stack_exists,
)

PLACEHOLDER_ROUTE = {
    "modelId": "unused",
    "modelArns": ["arn:aws:bedrock:::foundation-model/unused"],
}


def require_role(caller_arn: str, role: str, target: str, setting: str) -> None:
    """Stops unless the caller is a session of the role that owns the target."""
    assumed = caller_arn.split(":assumed-role/", 1)[-1].split("/", 1)[0]
    if ":assumed-role/" not in caller_arn or assumed != role:
        raise SystemExit(f"make {target} runs as {role} ({setting} in [account.<name>]), "
                         f"not {caller_arn}; nothing done")  # fmt: skip


def require_key_admin(caller_arn: str) -> None:
    require_role(caller_arn, KEY_ADMIN_ROLE, "keys", "KEY_ADMIN_PROFILE")


def require_prod(n: Any) -> None:
    if n.release_stage != "prod":
        raise SystemExit(f"{n.env} is in the {n.release_stage} release stage: make deploy "
                         f"deploys its Keys stack; make keys is for prod")  # fmt: skip


def principals_for(n: Any, part: str, environ: Any) -> dict[str, list[str]]:
    """The principals of the people's roles for the synthesis of one stack: placeholders for the log
    readers and the roles of the checks, which neither the Keys nor the Backup stack uses; the
    eraser's own for the Keys stack, whose eraser role trusts them (ERASER_PRINCIPALS in
    [account.<name>])."""
    found = {role: [f"arn:aws:iam::{n.account}:role/unused"] for role in READER_PRINCIPALS}
    if part == "Keys":
        try:
            found["eraser"] = role_principals(
                "ERASER_PRINCIPALS", environ.get("ERASER_PRINCIPALS", ""), n.account
            )
        except ValueError as e:
            raise SystemExit(f"{e} (local.toml); nothing done") from None
    return found


def stack_template(n: Any, part: str) -> str:
    """The template of one stack, synthesized with a placeholder model route: neither the Keys
    nor the Backup stack uses it, and their administrators have no Bedrock permissions to find
    the real route."""
    readers = principals_for(n, part, os.environ)
    with tempfile.TemporaryDirectory() as out:
        run(["cdk", "synth", "--quiet", "--no-notices", "--output", out,
             "-c", f"env={n.env}", "-c", f"account={n.account}", "-c", f"region={n.region}",
             "-c", f"loginSuffix={n.login_suffix}", "-c", f"releaseStage={n.release_stage}",
             "-c", f"modelRoute={json.dumps(PLACEHOLDER_ROUTE)}",
             "-c", f"readerPrincipals={json.dumps(readers)}"], cwd=ROOT)  # fmt: skip
        return (Path(out) / f"{n.stack(part)}.template.json").read_text()


def changes_of(cfn: Any, stack: str) -> list[dict[str, Any]] | None:
    """The change set's changes; None when it has none."""
    try:
        cfn.get_waiter("change_set_create_complete").wait(
            StackName=stack, ChangeSetName=CHANGE_SET, WaiterConfig={"Delay": 5}
        )
    except WaiterError:
        found = cfn.describe_change_set(StackName=stack, ChangeSetName=CHANGE_SET)
        if any(text in found.get("StatusReason", "") for text in NO_CHANGES):
            cfn.delete_change_set(StackName=stack, ChangeSetName=CHANGE_SET)
            return None
        raise SystemExit(f"{stack}: change set failed: {found.get('StatusReason')}") from None
    changes: list[dict[str, Any]] = []
    token = None
    while True:
        page = cfn.describe_change_set(
            StackName=stack, ChangeSetName=CHANGE_SET, **({"NextToken": token} if token else {})
        )
        changes += page["Changes"]
        token = page.get("NextToken")
        if not token:
            return changes


def approved(
    changes: list[dict[str, Any]], interactive: bool, approve: str, what: str = "the keys"
) -> bool:
    for c in changes:
        r = c["ResourceChange"]
        replacement = f" (replacement {r['Replacement']})" if r.get("Replacement") else ""
        print(f"    {r['Action']:<8} {r['ResourceType']:<22} {r['LogicalResourceId']}{replacement}")
    if approve == "never":
        return True
    return interactive and input(f"Apply these changes to {what}? (yes) ").strip() == "yes"


def apply_as_caller(cfn: Any, n: Any, part: str, what: str) -> None:
    """The stack through a change set with the caller's credentials, no CloudFormation service
    role: the changes are printed, a replacement or removal of data (scripts/deploy.py
    replaced_data) is refused, and the rest runs after "yes" (APPROVE=never without asking)."""
    stack = n.stack(part)
    cfn.create_change_set(
        StackName=stack,
        ChangeSetName=CHANGE_SET,
        ChangeSetType="UPDATE" if stack_exists(cfn, stack) else "CREATE",
        TemplateBody=stack_template(n, part),
        Capabilities=["CAPABILITY_NAMED_IAM"],
        Tags=[{"Key": "project", "Value": PROJECT}, {"Key": "env", "Value": n.env}],
    )
    changes = changes_of(cfn, stack)
    if changes is None:
        print(f"{stack}: no changes")
        return
    refused = replaced_data(changes)
    if refused:
        cfn.delete_change_set(StackName=stack, ChangeSetName=CHANGE_SET)
        raise SystemExit(f"{stack}: would replace or remove {'; '.join(refused)}. "
                         "Nothing changed.")  # fmt: skip
    if not approved(changes, sys.stdin.isatty(), os.environ.get("APPROVE", ""), what):
        cfn.delete_change_set(StackName=stack, ChangeSetName=CHANGE_SET)
        raise SystemExit("not approved; nothing changed")
    new = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"] == "REVIEW_IN_PROGRESS"
    cfn.execute_change_set(StackName=stack, ChangeSetName=CHANGE_SET)
    waiter = "stack_create_complete" if new else "stack_update_complete"
    cfn.get_waiter(waiter).wait(StackName=stack, WaiterConfig={"Delay": 10, "MaxAttempts": 180})
    print(f"{stack}: {'created' if new else 'updated'}")


def check_keys(session: Any, cfn: Any, stack: str) -> list[str]:
    """Problems found in the deployed keys; none when all is as designed. A policy is checked by
    the ids of its statements, not by their text."""
    kms = session.client("kms")
    found = cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])
    outputs = {o["OutputKey"]: o["OutputValue"] for o in found}
    problems = []
    for name in ("VaultKeyArn", "HmacKeyArn", "MemoryKeyArn"):
        arn = outputs[name]
        meta = kms.describe_key(KeyId=arn)["KeyMetadata"]
        if meta["KeyState"] != "Enabled":
            problems.append(f"{name}: {meta['KeyState']}")
        if (
            name != "HmacKeyArn"
            and not kms.get_key_rotation_status(KeyId=arn)["KeyRotationEnabled"]
        ):
            problems.append(f"{name}: rotation off")
        sids = {
            s.get("Sid") for s in json.loads(kms.get_key_policy(KeyId=arn)["Policy"])["Statement"]
        }
        if not {"KeyAdmin", "OnlyKeyAdminManages", "OnlyKeyAdminGrants"} <= sids:
            problems.append(f"{name}: policy statements {sorted(sids)}")
    return problems


def stack_keys(cfn: Any, stack: str) -> list[str]:
    found = cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])
    return [o["OutputValue"] for o in found if o["OutputKey"].endswith("KeyArn")]


def orphan_keys(kms: Any, env: str) -> list[str]:
    """The environment's keys outside any stack, among those whose tags the key administrator
    may read (the others' policies do not name it: AccessDenied, skipped)."""
    found = []
    for page in kms.get_paginator("list_keys").paginate():
        for k in page["Keys"]:
            try:
                tags = {t["TagKey"]: t["TagValue"]
                        for t in kms.list_resource_tags(KeyId=k["KeyId"])["Tags"]}  # fmt: skip
            except kms.exceptions.ClientError as e:
                if e.response["Error"]["Code"] in ("AccessDeniedException", "NotFoundException"):
                    continue
                raise
            if tags.get("project") == PROJECT and tags.get("env") == env:
                found.append(k["KeyArn"])
    return found


def destroyed_keys(of_stack: list[str], orphans: Any) -> list[str]:
    """The keys make keys-destroy schedules for deletion: those in the stack's outputs. A stack
    whose creation failed has no outputs while its keys are retained, so without outputs, as
    without a stack, they are the environment's keys found by tag."""
    return of_stack or orphans()


def destroy(session: Any, n: Any) -> None:
    from scripts.destroy import confirmed

    cfn, kms = session.client("cloudformation"), session.client("kms")
    stack = n.stack("Keys")
    others = [n.stack(p) for p in STACK_PARTS if p != "Keys" and stack_exists(cfn, n.stack(p))]
    if others:
        raise SystemExit(f"the environment's other stacks use the keys ({', '.join(others)}): "
                         f"make destroy ENV={n.env} first")  # fmt: skip
    has_stack = stack_exists(cfn, stack)
    of_stack = stack_keys(cfn, stack) if has_stack else []
    keys = destroyed_keys(of_stack, lambda: orphan_keys(kms, n.env))
    live = [
        k for k in keys if kms.describe_key(KeyId=k)["KeyMetadata"]["KeyState"] != "PendingDeletion"
    ]
    if not has_stack and not live:
        print("keys-destroy: nothing to delete")
        return
    print(f"keys-destroy: deletes {stack if has_stack else '(no stack)'}; schedules deletion "
          f"(7 days) of {', '.join(live) or 'no key'}")  # fmt: skip
    if confirmed(stack, os.environ.get("CONFIRM", ""), sys.stdin.isatty()) != stack:
        raise SystemExit("the name did not match; nothing deleted")
    if has_stack:
        print(f"--- {stack} (its keys are retained)", flush=True)
        cfn.delete_stack(StackName=stack)
        cfn.get_waiter("stack_delete_complete").wait(
            StackName=stack, WaiterConfig={"Delay": 10, "MaxAttempts": 180}
        )
    for key in live:
        kms.schedule_key_deletion(KeyId=key, PendingWindowInDays=7)
        print(f"--- {key}: PendingDeletion (7 days)")
    print("keys-destroy: done")


def adopt_retained_keys(cfn: Any, n: Any) -> None:
    """A rebuild: the Keys stack is gone and make import-plan found its retained keys. They are
    imported into a new Keys stack first; the change set that follows writes their policies."""
    from scripts.adopt import import_keys, plan_path

    path = plan_path(n.env)
    if stack_exists(cfn, n.stack("Keys")) or not path.exists():
        return
    keys = json.loads(path.read_text())["keys"]
    if keys:
        import_keys(cfn, n, keys, role_arn=None)


def main(argv: list[str] | None = None) -> int:
    (command,) = argv or sys.argv[1:] or ["deploy"]
    session = boto3.Session()
    me, n = environment(session)
    require_key_admin(me["Arn"])
    if command == "destroy":
        # On every account: the keys' policies let the key administrator schedule their deletion
        # (on a test account, also the execution role and, for the Memory key, whom IAM allows).
        destroy(session, n)
        return 0
    require_prod(n)
    cfn = session.client("cloudformation")
    stack = n.stack("Keys")
    print(f"keys: {stack} as {KEY_ADMIN_ROLE}, no service role")
    adopt_retained_keys(cfn, n)
    apply_as_caller(cfn, n, "Keys", "the keys")
    problems = check_keys(session, cfn, stack)
    if problems:
        raise SystemExit("keys: " + "; ".join(problems))
    print(
        "keys: enabled; rotation on (vault, Memory); every key policy holds the statements "
        "of the key administrator"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
