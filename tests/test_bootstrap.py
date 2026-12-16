import json
import os
import re
import shutil
from fnmatch import fnmatchcase
from pathlib import Path

import pytest
import yaml

from infra.app import build
from infra.bootstrap_template import (
    RELEASE_STAGES,
    STACK_WRITES,
    STOCK,
    derive_patterns,
    narrow_policies,
    restrict_template,
    role_principals,
    trusted_patterns,
)
from infra.naming import (
    BACKUP_ADMIN_ROLE,
    BACKUP_ROLES,
    BACKUP_SERVICE_ROLE,
    BOOTSTRAP_QUALIFIER,
    BOUNDARY_POLICY,
    EXECUTION_POLICIES,
    KEY_ADMIN_ROLE,
    PIPELINE_POLICY,
    PIPELINE_ROLES,
    PITR_AUTOMATION_ROLE,
    PITR_DOCUMENT,
    PITR_DOCUMENT_VERSION,
    PREFIX,
    RESTORE_ROLE,
    RESTORE_SERVICE_ROLE,
    ROLE_PATH,
)
from scripts.bootstrap import (
    ACCOUNT_TEMPLATE,
    POLICIES_TEMPLATE,
    account_role_principals,
    linked_role_parameters,
    without_comment_lines,
)

ROOT = Path(__file__).resolve().parents[1]
BOOTSTRAP = ROOT / "infra/bootstrap"

# Outside the tools image the CDK CLI is not installed; inside it the template must be there.
NEEDS_STOCK = pytest.mark.skipif(
    not STOCK.exists() and not os.environ.get("TOOLS_IMAGE"),
    reason="the CDK CLI of the tools image",
)


class CfnLoader(yaml.SafeLoader):
    pass


def _cfn_tag(loader, tag, node):
    if isinstance(node, yaml.SequenceNode):
        items = loader.construct_sequence(node, deep=True)
        return {"Fn::If": items} if tag == "If" else items
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node, deep=True)
    return loader.construct_scalar(node)


CfnLoader.add_multi_constructor("!", _cfn_tag)


def load(name: str) -> dict:
    return yaml.load((BOOTSTRAP / name).read_text(), Loader=CfnLoader)


def policies_of(resources: dict) -> dict:
    return {
        r["Properties"]["ManagedPolicyName"]: r["Properties"]["PolicyDocument"]
        for r in resources.values()
        if r["Type"] == "AWS::IAM::ManagedPolicy"
    }


def policies(name: str) -> dict:
    return policies_of(load(name)["Resources"])


def test_execution_policy_names_match_naming():
    assert tuple(policies("execution-policies.yaml")) == EXECUTION_POLICIES


def test_each_execution_policy_fits_the_iam_size_limit():
    # IAM counts 6144 characters without whitespace in the policy as deployed, with !Sub
    # resolved: each placeholder is replaced by its longest real value.
    longest = {
        "${AWS::Partition}": "aws-us-gov",
        "${AWS::AccountId}": "123456789012",
        "${AWS::Region}": "ap-southeast-4",
    }
    for policy, doc in policies("execution-policies.yaml").items():
        text = json.dumps(doc)
        for placeholder, value in longest.items():
            text = text.replace(placeholder, value)
        assert "${" not in text, f"{policy}: unknown placeholder"
        size = len(re.sub(r"\s", "", text))
        assert size <= 6144, f"{policy}: {size}"


def test_execution_policies_never_allow_admin_or_unscoped_iam():
    for doc in policies("execution-policies.yaml").values():
        for st in doc["Statement"]:
            actions = st["Action"] if isinstance(st["Action"], list) else [st["Action"]]
            if st["Effect"] == "Allow":
                assert "*" not in actions
                assert not any(a.startswith("iam:") and a.endswith("*") for a in actions)


def test_execution_policies_reference_the_bootstrap_qualifier():
    text = (BOOTSTRAP / "execution-policies.yaml").read_text()
    assert f"/cdk-bootstrap/{BOOTSTRAP_QUALIFIER}/version" in text
    assert f"cdk-{BOOTSTRAP_QUALIFIER}-assets-" in text
    assert f"role{ROLE_PATH}*" in text


def test_every_role_has_the_path_and_the_account_boundary(test_context):
    app = build(test_context)
    roles = 0
    for stack in app.synth().stacks:
        for res in stack.template["Resources"].values():
            if res["Type"] != "AWS::IAM::Role":
                continue
            roles += 1
            props = res["Properties"]
            assert props["Path"] == ROLE_PATH
            assert json.dumps(props["PermissionsBoundary"]).endswith(
                f':policy/{BOUNDARY_POLICY}"]]}}'
            ) or f'policy/{BOUNDARY_POLICY}"' in json.dumps(props["PermissionsBoundary"])
    assert roles > 0


def test_execution_role_requires_exactly_the_account_boundary():
    text = (BOOTSTRAP / "execution-policies.yaml").read_text()
    assert f"policy/{BOUNDARY_POLICY}-" not in text
    assert f"policy/{BOUNDARY_POLICY}\n" in text


def test_execution_role_cannot_touch_the_account_roles():
    (deny,) = [
        st
        for doc in policies("execution-policies.yaml").values()
        for st in doc["Statement"]
        if st.get("Sid") == "DenyAccountRoles"
    ]
    assert deny["Effect"] == "Deny" and deny["Action"] == "iam:*"
    text = json.dumps(deny["Resource"])
    assert KEY_ADMIN_ROLE in text and "pii-token-pipeline-*" in text
    for role in BACKUP_ROLES:
        assert f'role{ROLE_PATH}{role}"' in text


def test_role_names_fall_under_the_execution_policy_scope(test_context):
    for stack in build(test_context).synth().stacks:
        for res in stack.template["Resources"].values():
            name = res["Properties"].get("RoleName") if res["Type"] == "AWS::IAM::Role" else None
            assert name is None or name.startswith(f"{PREFIX}-")


@pytest.mark.parametrize(
    "arn, expected",
    [
        (
            "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_Admin_0123456789abcdef/me",
            [
                "arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/"
                "AWSReservedSSO_Admin_????????????????",
                "arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/*/"
                "AWSReservedSSO_Admin_????????????????",
            ],
        ),
        (
            "arn:aws:sts::123456789012:assumed-role/deployer/s",
            ["arn:aws:iam::123456789012:role/deployer"],
        ),
        ("arn:aws:iam::123456789012:user/ops", ["arn:aws:iam::123456789012:user/ops"]),
    ],
)
def test_derive_patterns(arn, expected):
    assert derive_patterns(arn) == expected


def test_root_cannot_bootstrap():
    with pytest.raises(ValueError):
        derive_patterns("arn:aws:iam::123456789012:root")


@NEEDS_STOCK
def test_stock_template_narrows_to_the_caller():
    out = restrict_template(yaml.safe_load(STOCK.read_text()), "arn:aws:iam::1:role/deployer")
    for name in ("DeploymentActionRole", "FilePublishingRole", "ImagePublishingRole", "LookupRole"):
        statements = out["Resources"][name]["Properties"]["AssumeRolePolicyDocument"]["Statement"]
        assert statements and all("Fn::If" not in st for st in statements)
        assert "arn:aws:iam::1:role/deployer" in json.dumps(statements)


def test_cdk_roles_trust_only_the_pipeline_roles():
    caller = "arn:aws:sts::123456789012:assumed-role/deployer/me"
    assert trusted_patterns(caller) == [
        f"arn:aws:iam::123456789012:role{ROLE_PATH}{name}" for name in PIPELINE_ROLES
    ]


def deploy_statements(release_stage: str) -> dict:
    out = narrow_policies(yaml.safe_load(STOCK.read_text()), release_stage)
    (policy,) = out["Resources"]["DeploymentActionRole"]["Properties"]["Policies"]
    return {st.get("Sid"): st for st in policy["PolicyDocument"]["Statement"]}


@NEEDS_STOCK
@pytest.mark.parametrize("release_stage", RELEASE_STAGES)
def test_deploy_role_writes_only_the_environment_stacks(release_stage):
    statements = deploy_statements(release_stage)
    allows = [st for st in statements.values() if st["Effect"] == "Allow"]
    allowed = {a for a in actions_of(allows) if a.startswith("cloudformation:")}
    # Every CloudFormation write it is allowed, refactor included, is denied off PiiToken-*.
    assert allowed == set(STACK_WRITES)
    assert statements["DenyOtherStacks"]["Action"] == STACK_WRITES
    assert "stack/PiiToken-*/*" in json.dumps(statements["DenyOtherStacks"]["NotResource"])
    assert not [s for s in statements if s and "Import" in s]


@NEEDS_STOCK
def test_only_a_prod_account_keeps_the_pipeline_off_the_key_stacks():
    assert "DenyKeyStacks" not in deploy_statements("test")
    deny = deploy_statements("prod")["DenyKeyStacks"]
    assert deny["Action"] == STACK_WRITES
    assert "stack/PiiToken-*-Keys/*" in json.dumps(deny["Resource"])
    assert "stack/PiiToken-*-Backup/*" in json.dumps(deny["Resource"])


@NEEDS_STOCK
def test_only_a_prod_account_denies_the_deploy_role_any_stack_deletion():
    assert "DenyDeleteStacks" not in deploy_statements("test")
    deny = deploy_statements("prod")["DenyDeleteStacks"]
    assert (deny["Action"], deny["Resource"]) == ("cloudformation:DeleteStack", "*")


def test_unknown_release_stage_is_refused():
    with pytest.raises(ValueError):
        narrow_policies({}, "staging")


@NEEDS_STOCK
@pytest.mark.parametrize("release_stage", RELEASE_STAGES)
def test_lookup_role_reads_only_the_environment_stack_templates(release_stage):
    """cdk deploy without --require-approval never reads the deployed template with the
    lookup role (readCurrentTemplate) to show the IAM changes; nothing else."""
    out = narrow_policies(yaml.safe_load(STOCK.read_text()), release_stage)
    lookup = out["Resources"]["LookupRole"]["Properties"]
    assert "ManagedPolicyArns" not in lookup
    allows = [
        s
        for p in lookup["Policies"]
        for s in p["PolicyDocument"]["Statement"]
        if s["Effect"] == "Allow"
    ]
    assert allows == [
        {
            "Sid": "ReadEnvironmentStackTemplates",
            "Effect": "Allow",
            "Action": ["cloudformation:DescribeStacks", "cloudformation:GetTemplate"],
            "Resource": {
                "Fn::Sub": "arn:${AWS::Partition}:cloudformation:*:${AWS::AccountId}:stack/"
                "PiiToken-*/*"
            },
        }
    ]


def account_resources() -> dict:
    return load("account.yaml")["Resources"]


def test_account_policy_names_match_naming():
    assert list(policies_of(account_resources())) == [BOUNDARY_POLICY, PIPELINE_POLICY]


def boundary_doc() -> dict:
    return policies_of(account_resources())[BOUNDARY_POLICY]


def test_account_boundary_names_no_environment():
    text = json.dumps(account_resources()["PermissionsBoundaryPolicy"])
    assert "${Env" not in text and "aws:ResourceTag/env" not in text


def listed(value: str | list[str]) -> list[str]:
    return value if isinstance(value, list) else [value]


def boundary_allows(action: str, arn: str) -> bool:
    """Whether an Allow of the boundary without a condition covers the action on the ARN; the
    placeholders of !Sub match any value."""
    for st in boundary_doc()["Statement"]:
        if st["Effect"] != "Allow" or "Condition" in st:
            continue
        patterns = [re.sub(r"\$\{[^}]+\}", "*", r) for r in listed(st["Resource"])]
        if any(fnmatchcase(action, a) for a in listed(st["Action"])) and any(
            fnmatchcase(arn, p) for p in patterns
        ):
            return True
    return False


def policy_documents(resource: dict) -> list[dict]:
    if resource["Type"] == "AWS::IAM::Policy":
        return [resource["Properties"]["PolicyDocument"]]
    if resource["Type"] == "AWS::IAM::Role":
        return [p["PolicyDocument"] for p in resource["Properties"].get("Policies", [])]
    return []


def test_every_table_permission_of_a_role_is_within_the_account_boundary(test_context):
    # The boundary caps every role of an environment: an action a stack grants outside it is
    # denied on the account, which neither cdk synth nor the template assertions show.
    checked = 0
    for stack in build(test_context).synth().stacks:
        resources = stack.template["Resources"]
        tables = {
            logical: r["Properties"]["TableName"]
            for logical, r in resources.items()
            if r["Type"] == "AWS::DynamoDB::GlobalTable"
        }
        documents = [doc for r in resources.values() for doc in policy_documents(r)]
        for st in (st for doc in documents for st in doc["Statement"]):
            actions = [a for a in listed(st["Action"]) if a.startswith("dynamodb:")]
            if st["Effect"] != "Allow" or not actions:
                continue
            for resource in listed(st["Resource"]):
                logical, attribute = resource["Fn::GetAtt"]
                assert attribute == "Arn"
                arn = f"arn:aws:dynamodb:us-east-2:123456789012:table/{tables[logical]}"
                for action in actions:
                    checked += 1
                    assert boundary_allows(action, arn), f"{action} on {tables[logical]}"
    assert checked


@pytest.mark.parametrize("name", [BOUNDARY_POLICY, PIPELINE_POLICY])
def test_account_policies_fit_the_iam_size_limit(name):
    text = json.dumps(policies_of(account_resources())[name])
    longest = {"${AWS::Partition}": "aws-us-gov", "${AWS::AccountId}": "1" * 12}
    for placeholder, value in longest.items():
        text = text.replace(placeholder, value)
    assert "${" not in text
    assert len(re.sub(r"\s", "", text)) <= 6144


def roles() -> dict:
    return {
        r["Properties"]["RoleName"]: r
        for r in account_resources().values()
        if r["Type"] == "AWS::IAM::Role"
    }


def actions_of(statements: list[dict]) -> list[str]:
    """Allow and Deny actions of plain statements (an Fn::If statement is left out)."""
    plain = [st for st in statements if "Action" in st]
    return [a for st in plain for a in (st["Action"] if isinstance(st["Action"], list)
                                        else [st["Action"]])]  # fmt: skip


def role_actions(role: dict) -> list[str]:
    return actions_of(
        [st for p in role["Properties"]["Policies"] for st in p["PolicyDocument"]["Statement"]]
    )


def test_account_roles_live_under_the_project_path():
    assert set(roles()) == {KEY_ADMIN_ROLE, PIPELINE_ROLES[1], *BACKUP_ROLES}
    for role in roles().values():
        assert role["Properties"]["Path"] == ROLE_PATH


def test_pipeline_role_has_only_the_pipeline_policy():
    props = roles()[PIPELINE_ROLES[1]]["Properties"]
    assert props["ManagedPolicyArns"] == ["PipelinePolicy"]
    assert "Policies" not in props


def test_pipeline_invokes_only_pull_request_interceptors():
    doc = policies_of(account_resources())[PIPELINE_POLICY]
    invokes = [st for st in doc["Statement"] if "lambda:InvokeFunction" in actions_of([st])]
    assert [st["Resource"] for st in invokes] == [
        [
            f"arn:${{AWS::Partition}}:lambda:*:${{AWS::AccountId}}:function:pii-token-pr-*-{name}"
            for name in ("tokenizer", "restorer")
        ]
    ]


def test_pipeline_reads_resource_policies_only_on_their_one_authorizable_resource():
    doc = policies_of(account_resources())[PIPELINE_POLICY]
    found = [st for st in doc["Statement"] if "logs:DescribeResourcePolicies" in actions_of([st])]
    assert [(st["Action"], st["Resource"]) for st in found] == [
        ("logs:DescribeResourcePolicies", "*")
    ]


def test_pipeline_policy_creates_no_iam_and_administers_no_key():
    doc = policies_of(account_resources())[PIPELINE_POLICY]
    actions = actions_of(doc["Statement"])
    # kms:DescribeKey only: CloudWatch Logs checks the project key with the caller's session.
    assert not [a for a in actions if a.startswith("iam:") or a.endswith("*")]
    assert [a for a in actions if a.startswith("kms:")] == ["kms:DescribeKey"]
    statements = {st["Sid"]: st for st in doc["Statement"] if "Sid" in st}
    assert statements["CdkRoles"]["Resource"].endswith(f":role/cdk-{BOOTSTRAP_QUALIFIER}-*")
    assert statements["EnvironmentStacks"]["Resource"].endswith(":stack/PiiToken-*/*")


ROLE_PRINCIPALS = {
    KEY_ADMIN_ROLE: "KeyAdminPrincipals",
    PIPELINE_ROLES[1]: "PipelinePrincipals",
    BACKUP_ADMIN_ROLE: "BackupAdminPrincipals",
    RESTORE_ROLE: "RestorePrincipals",
}
SERVICE_ROLES = (BACKUP_SERVICE_ROLE, RESTORE_SERVICE_ROLE, PITR_AUTOMATION_ROLE)
BACKUP_SERVICE_ROLES = (BACKUP_SERVICE_ROLE, RESTORE_SERVICE_ROLE)


@pytest.mark.parametrize("name", ROLE_PRINCIPALS)
def test_each_account_role_is_trusted_by_its_own_principals_only(name):
    (st,) = roles()[name]["Properties"]["AssumeRolePolicyDocument"]["Statement"]
    assert st["Condition"] == {"ArnLike": {"aws:PrincipalArn": ROLE_PRINCIPALS[name]}}
    assert load("account.yaml")["Parameters"][ROLE_PRINCIPALS[name]]["Type"] == "CommaDelimitedList"


def test_no_account_role_shares_its_principals_parameter():
    assert set(ROLE_PRINCIPALS) == set(roles()) - set(SERVICE_ROLES)
    assert len(set(ROLE_PRINCIPALS.values())) == len(ROLE_PRINCIPALS)


def statements_of(role: str) -> dict[str, dict]:
    return {
        st["Sid"]: st
        for p in roles()[role]["Properties"]["Policies"]
        for st in p["PolicyDocument"]["Statement"]
    }


@pytest.mark.parametrize("name", BACKUP_ROLES)
def test_backup_roles_exist_on_every_account(name):
    """Backups and restores are exercised on a test account before they are needed on a prod
    account (docs/adr/0018)."""
    assert "Condition" not in roles()[name]


@pytest.mark.parametrize("name", BACKUP_SERVICE_ROLES)
def test_backup_service_roles_are_assumed_by_aws_backup_only(name):
    (st,) = roles()[name]["Properties"]["AssumeRolePolicyDocument"]["Statement"]
    assert st["Principal"] == {"Service": "backup.amazonaws.com"}
    assert st["Action"] == "sts:AssumeRole"


def test_backup_admin_restores_and_copies_nothing_and_reads_no_data():
    statements = statements_of(BACKUP_ADMIN_ROLE)
    deny = statements["NoRestoreNoCopy"]
    assert deny["Effect"] == "Deny" and deny["Resource"] == "*"
    assert {"backup:StartRestoreJob", "backup:StartCopyJob"} <= set(deny["Action"])
    allowed = actions_of([st for st in statements.values() if st["Effect"] == "Allow"])
    assert not [a for a in allowed if a.startswith(("dynamodb:", "backup:Start")) and
                a != "backup:StartBackupJob"]  # fmt: skip
    # Key use comes from the backup key's own policy, never from this role's.
    assert [a for a in allowed if a.startswith("kms:")] == [
        "kms:CreateKey", "kms:TagResource", "kms:ListKeys", "kms:ListAliases"
    ]  # fmt: skip
    assert "backup:PutBackupVaultLockConfiguration" not in allowed
    assert statements["BackupStacks"]["Resource"].endswith(":stack/PiiToken-*-Backup/*")
    assert "backup:DescribeRecoveryPoint" in statements["ReadRecoveryPoints"]["Action"]
    assert statements["ReadRecoveryPoints"]["Condition"] == {
        "StringEquals": {"aws:ResourceTag/project": "pii-tokenization"}
    }
    assert statements["BackupVaults"]["Resource"].endswith(":backup-vault:pii-token-*")


@pytest.mark.parametrize(
    "role, passed",
    [
        (BACKUP_ADMIN_ROLE, {"PassBackupServiceRole": ("BackupServiceRole", "backup")}),
        (RESTORE_ROLE, {"PassRestoreServiceRole": ("RestoreServiceRole", "backup"),
                        "PassPitrAutomationRole": ("PitrAutomationRole", "ssm")}),
    ],
)  # fmt: skip
def test_each_backup_person_passes_only_the_service_roles_of_their_duty(role, passed):
    statements = statements_of(role)
    passes = {sid for sid, st in statements.items() if "iam:PassRole" in actions_of([st])}
    assert passes == set(passed)
    for sid, (resource, service) in passed.items():
        assert statements[sid]["Resource"] == f"{resource}.Arn"
        assert statements[sid]["Condition"] == {
            "StringEquals": {"iam:PassedToService": f"{service}.amazonaws.com"}
        }
    iam = {a for a in actions_of(list(statements.values())) if a.startswith("iam:")}
    assert iam <= {"iam:PassRole", "iam:GetRole"}


def test_restore_role_only_restores():
    statements = statements_of(RESTORE_ROLE)
    actions = set(actions_of(list(statements.values())))
    assert actions == {
        "backup:StartRestoreJob", "backup:DescribeRecoveryPoint",
        "backup:GetRecoveryPointRestoreMetadata", "backup:ListRecoveryPointsByBackupVault",
        "backup:DescribeRestoreJob", "backup:ListRestoreJobs", "iam:PassRole",
        "cloudformation:DescribeStacks", "dynamodb:DescribeTable", "dynamodb:TagResource",
        "dynamodb:UpdateTable", "dynamodb:UpdateContinuousBackups",
        "dynamodb:DescribeContinuousBackups", "dynamodb:DescribeTimeToLive",
        "dynamodb:UpdateTimeToLive", "ssm:StartAutomationExecution",
        "ssm:GetAutomationExecution",
    }  # fmt: skip
    assert statements["KeysStackRead"]["Resource"].endswith(":stack/PiiToken-*-Keys/*")
    assert statements["VaultTableMetadata"]["Resource"].endswith(":table/pii-token-*-vault")
    assert statements["PitrTableState"]["Action"] == [
        "dynamodb:DescribeTable", "dynamodb:DescribeContinuousBackups"
    ]  # fmt: skip
    assert statements["PitrTableState"]["Resource"] == [
        statements["VaultTableMetadata"]["Resource"],
        statements["VaultTableMetadata"]["Resource"] + "-pitr",
    ]
    start = statements["StartPitrRestore"]
    assert start["Resource"].rsplit(":", 1)[-1] == f"document/{PITR_DOCUMENT}"
    assert start["Condition"] == {"StringEquals": {"ssm:DocumentVersion": PITR_DOCUMENT_VERSION}}
    # The execution the call creates: with the version condition on it the call is refused.
    execution = statements["StartPitrExecution"]
    assert execution["Action"] == "ssm:StartAutomationExecution"
    assert execution["Resource"].endswith(":automation-execution/*")
    assert "Condition" not in execution
    # No item of a table is read, and no other document is run.
    assert not [a for a in actions if a.startswith("dynamodb:") and
                a.split(":")[1] in ("GetItem", "Query", "Scan", "BatchGetItem")]  # fmt: skip
    assert not [a for a in actions if a.startswith("ssm:") and "Document" in a]
    assert statements["RestoreRecoveryPoints"]["Condition"] == {
        "StringEquals": {"aws:ResourceTag/project": "pii-tokenization"}
    }


def test_the_pitr_automation_role_is_assumed_by_automation_executions_of_the_account_only():
    (st,) = roles()[PITR_AUTOMATION_ROLE]["Properties"]["AssumeRolePolicyDocument"]["Statement"]
    assert st["Principal"] == {"Service": "ssm.amazonaws.com"}
    assert st["Action"] == "sts:AssumeRole"
    assert st["Condition"]["StringEquals"] == {"aws:SourceAccount": "AWS::AccountId"}
    assert st["Condition"]["ArnLike"]["aws:SourceArn"].endswith(
        ":${AWS::AccountId}:automation-execution/*"
    )


def test_the_pitr_automation_role_restores_the_vault_and_writes_only_its_temporary_table():
    statements = statements_of(PITR_AUTOMATION_ROLE)
    vault = ":table/pii-token-*-vault"
    assert statements["RestoreFromVaultTables"]["Action"] == [
        "dynamodb:RestoreTableToPointInTime", "dynamodb:DescribeContinuousBackups"
    ]  # fmt: skip
    # PITR is turned on by the runbook on the temporary table only, before the second restore.
    assert statements["PitrOnTemporaryTable"]["Action"] == "dynamodb:UpdateContinuousBackups"
    assert statements["PitrOnTemporaryTable"]["Resource"].endswith(vault + "-pitr")
    actions = set(actions_of(list(statements.values())))
    assert not [a for a in actions if a.split(":")[1].startswith(("CreateBackup", "Delete"))
                and a != "dynamodb:DeleteItem"]  # fmt: skip
    for st in statements.values():
        resources = st["Resource"] if isinstance(st["Resource"], list) else [st["Resource"]]
        for resource in resources:
            if resource.endswith(":key/*"):
                assert st["Condition"]["StringEquals"] == {
                    "aws:ResourceTag/project": "pii-tokenization"
                }
            else:
                assert resource.endswith((vault, vault + "-pitr")), resource


@pytest.mark.parametrize("name", BACKUP_SERVICE_ROLES)
def test_backup_service_roles_reach_only_vault_tables_and_project_keys(name):
    for st in statements_of(name).values():
        resource = st["Resource"]
        if resource.endswith(":key/*"):
            assert st["Condition"]["StringEquals"] == {
                "aws:ResourceTag/project": "pii-tokenization"
            }
        else:
            assert ":table/pii-token-*-vault" in resource


def test_backup_service_role_restores_nothing_and_restore_service_role_backs_up_nothing():
    backup = set(actions_of(list(statements_of(BACKUP_SERVICE_ROLE).values())))
    restore = set(actions_of(list(statements_of(RESTORE_SERVICE_ROLE).values())))
    assert not [a for a in backup if "Restore" in a or a in ("dynamodb:Scan", "dynamodb:GetItem")]
    assert not [a for a in restore if "CreateBackup" in a or "StartAwsBackupJob" in a]


def test_backup_linked_role_is_created_only_on_an_account_that_had_none():
    template = load("account.yaml")
    assert template["Resources"]["BackupLinkedRole"]["Condition"] == "BackupLinkedRole"
    assert template["Conditions"]["BackupLinkedRole"] == ["CreateBackupLinkedRole", "true"]
    assert template["Parameters"]["CreateBackupLinkedRole"]["Default"] == "false"


def test_backup_principals_are_required_in_every_release_stage(monkeypatch):
    for setting in ("KEY_ADMIN_PRINCIPALS", "PIPELINE_PRINCIPALS"):
        monkeypatch.setenv(setting, SSO)
    monkeypatch.setenv("ACCOUNT_NAME", "sandbox")
    monkeypatch.delenv("BACKUP_ADMIN_PRINCIPALS", raising=False)
    monkeypatch.delenv("RESTORE_PRINCIPALS", raising=False)
    with pytest.raises(SystemExit, match="BACKUP_ADMIN_PRINCIPALS"):
        account_role_principals("123456789012")
    monkeypatch.setenv("BACKUP_ADMIN_PRINCIPALS", SSO)
    monkeypatch.setenv("RESTORE_PRINCIPALS", SSO)
    assert set(account_role_principals("123456789012")) == set(ROLE_PRINCIPALS)


def test_linked_role_decisions_come_from_the_recorded_state(tmp_path):
    record = tmp_path / "preflight.json"
    with pytest.raises(SystemExit, match="make preflight"):
        linked_role_parameters(record)
    record.write_text(json.dumps({"region": "us-east-2"}))
    with pytest.raises(SystemExit, match="does not record"):
        linked_role_parameters(record)
    record.write_text(json.dumps({"agentCoreServiceLinkedRole": False}))
    with pytest.raises(SystemExit, match="AWSServiceRoleForBackup"):
        linked_role_parameters(record)
    record.write_text(
        json.dumps({"agentCoreServiceLinkedRole": True, "backupServiceLinkedRole": False})
    )
    assert linked_role_parameters(record) == {
        "CreateAgentCoreLinkedRole": False,
        "CreateBackupLinkedRole": True,
    }


def test_agentcore_linked_role_is_created_only_on_an_account_that_had_none():
    template = load("account.yaml")
    role = template["Resources"]["AgentCoreLinkedRole"]
    assert role["Type"] == "AWS::IAM::ServiceLinkedRole"
    assert role["Properties"] == {
        "AWSServiceName": "runtime-identity.bedrock-agentcore.amazonaws.com"
    }
    assert role["Condition"] == "AgentCoreLinkedRole"
    assert template["Conditions"]["AgentCoreLinkedRole"] == ["CreateAgentCoreLinkedRole", "true"]
    assert template["Parameters"]["CreateAgentCoreLinkedRole"]["Default"] == "false"


def execution_statements() -> dict[str, dict]:
    return {
        st["Sid"]: st
        for doc in policies("execution-policies.yaml").values()
        for st in doc["Statement"]
    }


OURS = {"aws:ResourceTag/project": "pii-tokenization"}
TAGGED_REQUEST = {"aws:RequestTag/project": "pii-tokenization"}


def test_execution_role_may_make_the_read_calls_cloudformation_makes_on_a_deploy():
    """Both were denied on a deploy that still succeeded (CloudTrail): a denial that changes
    nothing must not be left in place."""
    found = execution_statements()
    assert "codedeploy:ListDeployments" in found["Deployments"]["Action"]
    settings = found["FunctionAccountSettings"]
    assert (settings["Action"], settings["Resource"]) == ("lambda:GetAccountSettings", "*")


def test_execution_role_creates_no_service_linked_role():
    assert "iam:CreateServiceLinkedRole" not in actions_of(list(execution_statements().values()))


def test_no_role_of_the_bootstrap_holds_a_guardrail_permission():
    """The detector needs no guardrail resource (ADR 0010) and the model calls carry none
    (ADR 0012): InvokeGuardrailChecks is the only action that names guardrails."""
    for name in ("account.yaml", "execution-policies.yaml"):
        actions = set(re.findall(r"bedrock:\w*Guardrail\w*", (BOOTSTRAP / name).read_text()))
        assert actions <= {"bedrock:InvokeGuardrailChecks"}, name


def test_execution_role_changes_only_this_projects_log_deliveries():
    found = execution_statements()
    create = found["LogDeliveryCreateTagged"]
    assert create["Resource"].endswith(":delivery:*")
    assert create["Condition"] == {"StringEquals": TAGGED_REQUEST}
    change = found["LogDeliveryChange"]
    assert change["Resource"].endswith(":delivery:*")
    assert change["Condition"] == {"StringEquals": OURS}
    assert {"logs:DeleteDelivery", "logs:UpdateDeliveryConfiguration"} <= set(change["Action"])
    unconditioned = [
        st for st in found.values()
        if st["Effect"] == "Allow" and "Condition" not in st
        and ":delivery:*" in json.dumps(st["Resource"])
    ]  # fmt: skip
    assert [st["Sid"] for st in unconditioned] == ["LogDeliveryRead"]
    assert set(found["LogDeliveryRead"]["Action"]) == {
        "logs:GetDelivery", "logs:ListTagsForResource"
    }  # fmt: skip


def test_execution_role_manages_alerts_of_this_project_only():
    found = execution_statements()
    assert found["AlertsTopic"]["Resource"].endswith(":sns:*:${AWS::AccountId}:pii-token-*")
    assert {"sns:CreateTopic", "sns:DeleteTopic", "sns:SetTopicAttributes",
            "sns:GetTopicAttributes"} <= set(found["AlertsTopic"]["Action"])  # fmt: skip
    assert not {"sns:Publish", "sns:Subscribe"} & set(found["AlertsTopic"]["Action"])
    rule = found["KeyChangesRule"]["Resource"]
    assert rule.endswith(":events:*:${AWS::AccountId}:rule/pii-token-*")
    assert {"events:PutRule", "events:DeleteRule", "events:PutTargets",
            "events:RemoveTargets"} <= set(found["KeyChangesRule"]["Action"])  # fmt: skip
    assert {"logs:PutMetricFilter", "logs:DeleteMetricFilter",
            "logs:DescribeMetricFilters"} <= set(found["LogGroups"]["Action"])  # fmt: skip
    for sid in ("AlertsTopic", "KeyChangesRule"):
        assert "Condition" not in found[sid]


def test_execution_role_touches_scalable_targets_of_dynamodb_only():
    st = execution_statements()["VaultScaling"]
    assert st["Condition"] == {
        "StringEquals": {"application-autoscaling:service-namespace": "dynamodb"}
    }
    assert not [a for a in st["Action"] if "Describe" in a]


def test_execution_role_cannot_remove_or_change_the_project_tag():
    found = execution_statements()
    removal = found["DenyProjectTagRemoval"]
    assert removal["Effect"] == "Deny" and removal["Resource"] == "*"
    assert removal["Condition"] == {"ForAnyValue:StringEquals": {"aws:TagKeys": "project"}}
    allowed = actions_of([st for st in found.values() if st["Effect"] == "Allow"])
    untag = {a for a in allowed if a.endswith((":UntagResource", ":UntagRole"))}
    assert untag and untag == set(removal["Action"])
    change = found["DenyOtherProjectTagValue"]
    assert change["Effect"] == "Deny" and change["Action"] == "*" and change["Resource"] == "*"
    assert change["Condition"] == {
        "Null": {"aws:RequestTag/project": "false"},
        "StringNotEquals": TAGGED_REQUEST,
    }


SSO = (
    "arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/*/"
    "AWSReservedSSO_Keys_????????????????"
)


def test_role_principals_are_patterns_of_roles_or_users_of_the_account():
    given = f" {SSO}, arn:aws:iam::123456789012:user/ops/alice "
    assert role_principals("KEY_ADMIN_PRINCIPALS", given, "123456789012") == [
        SSO,
        "arn:aws:iam::123456789012:user/ops/alice",
    ]


@pytest.mark.parametrize(
    "given",
    [
        "",
        " , ",
        "arn:aws:iam::123456789012:root",
        "arn:aws:iam::999999999999:role/other-account",
        "arn:aws:iam::123456789012:role/*",
        "arn:aws:iam::123456789012:role/aws-reserved/*",
        "arn:aws:sts::123456789012:assumed-role/Admin/session",
        "*",
    ],
)
def test_role_principals_refuse_missing_foreign_and_catch_all_values(given):
    with pytest.raises(ValueError, match="KEY_ADMIN_PRINCIPALS"):
        role_principals("KEY_ADMIN_PRINCIPALS", given, "123456789012")


def test_key_admin_deploys_key_stacks_and_reads_no_data():
    actions = set(role_actions(roles()[KEY_ADMIN_ROLE]))
    assert {"kms:CreateKey", "cloudformation:ExecuteChangeSet", "iam:CreateRole"} <= actions
    assert not [a for a in actions if a.startswith(("kms:Decrypt", "kms:Encrypt", "kms:Generate",
                                                     "dynamodb:"))]  # fmt: skip
    statements = {
        st["Sid"]: st
        for p in roles()[KEY_ADMIN_ROLE]["Properties"]["Policies"]
        for st in p["PolicyDocument"]["Statement"]
    }
    assert statements["KeyStacks"]["Resource"].endswith(":stack/PiiToken-*-Keys/*")
    created = statements["VaultRoles"]
    boundary = created["Condition"]["StringEquals"]["iam:PermissionsBoundary"]
    assert boundary.endswith(f":policy/{BOUNDARY_POLICY}")
    assert [r.rsplit("/", 1)[1] for r in created["Resource"]] == [
        "pii-token-*-tokenizer",
        "pii-token-*-restorer",
        "pii-token-*-eraser",
    ]
    lifecycle = statements["VaultRolesLifecycle"]["Resource"]
    assert sorted(r.rsplit("-", 1)[1] for r in lifecycle) == (
        ["eraser"] * 2 + ["restorer"] * 2 + ["tokenizer"] * 2
    )
    # Who may erase is the eraser role's trust: the key administrator changes it.
    trust = statements["EraserTrust"]
    assert trust["Action"] == "iam:UpdateAssumeRolePolicy"
    assert [r.rsplit("/", 1)[1] for r in trust["Resource"]] == ["pii-token-*-eraser"] * 2


def test_the_boundary_lets_a_role_delete_vault_entries():
    doc = policies_of(account_resources())[BOUNDARY_POLICY]
    (vault,) = [s for s in doc["Statement"] if s.get("Sid") == "Vault"]
    assert set(vault["Action"]) == {
        "dynamodb:PutItem",
        "dynamodb:GetItem",
        "dynamodb:BatchGetItem",
        "dynamodb:DeleteItem",
    }


def pipeline_conditional() -> list:
    doc = policies_of(account_resources())[PIPELINE_POLICY]
    return [st["Fn::If"] for st in doc["Statement"] if "Fn::If" in st]


def test_prod_account_pipeline_deletes_no_stack_and_changes_no_key_stack():
    found = {then["Sid"]: (cond, then, other) for cond, then, other in pipeline_conditional()}
    assert set(found) == {"ProdNoDeleteNoKeys", "ProdNoDelete"}
    for cond, then, other in found.values():
        assert cond == "Prod" and then["Effect"] == "Deny" and other == "AWS::NoValue"
    assert found["ProdNoDelete"][1]["Action"] == "cloudformation:DeleteStack"
    assert found["ProdNoDelete"][1]["Resource"] == "*"
    keys = found["ProdNoDeleteNoKeys"][1]
    assert "cloudformation:ExecuteChangeSet" in keys["Action"]
    assert "PiiToken-*-Keys" in json.dumps(keys["Resource"])
    assert "PiiToken-*-Backup" in json.dumps(keys["Resource"])


@pytest.mark.parametrize("template", [POLICIES_TEMPLATE, ACCOUNT_TEMPLATE])
def test_a_template_is_sent_without_its_comment_lines_within_the_request_limit(template, tmp_path):
    sent = Path(without_comment_lines(template, str(tmp_path)))
    kept = [s for s in template.read_text().splitlines() if not s.lstrip().startswith("#")]
    assert sent.read_text().splitlines() == kept
    # CloudFormation quotas, "Template body size in a request".
    assert len(sent.read_bytes()) <= 51_200


def test_the_tools_image_holds_every_program_the_bootstrap_runs():
    # make check runs in the tools image, the image make bootstrap and
    # make account-observability run in.
    assert shutil.which("aws") and shutil.which("cdk")
