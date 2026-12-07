from pathlib import Path

from aws_cdk import ArnFormat, CfnOutput, Duration, RemovalPolicy, Stack
from aws_cdk import aws_dynamodb as dynamodb
from aws_cdk import aws_iam as iam
from aws_cdk import aws_kms as kms
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_logs as logs
from constructs import Construct

from infra.naming import BOOTSTRAP_QUALIFIER, Names
from infra.stacks.encryption import (
    ADMIN,
    OPERATOR,
    USE,
    guardrail_key,
    kms_via,
    own_log_group_key,
)

ROOT = Path(__file__).resolve().parents[2]

LAMBDA_PACKAGES = {"piitoken", "lambdas"}


def lambda_code() -> lambda_.Code:
    """Only the two packages the functions import. A Code instance belongs to one stack, so
    each stack gets its own."""
    return lambda_.Code.from_asset(
        str(ROOT),
        exclude=[p.name for p in ROOT.iterdir() if p.name not in LAMBDA_PACKAGES]
        + ["**/__pycache__", "*.pyc"],
    )


class VaultStack(Stack):
    """Token vault and the two Lambda functions behind the gateway."""

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        n: Names,
        guardrail_arn: str,
        guardrail_id: str,
        guardrail_version: str,
        project_key: kms.IKey,
        operator_role: str,
        **kwargs,
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)
        self.code = lambda_code()
        self.project_key = project_key
        table_name = n.resource("vault")

        # HMAC key for the tokens. Deleting the stack only schedules its deletion: KMS keeps it
        # for PendingWindowInDays (7 is the minimum) and it can be used by no one meanwhile.
        self.key = kms.Key(
            self,
            "HmacKey",
            description=f"HMAC key of the {table_name} tokens",
            key_spec=kms.KeySpec.HMAC_256,
            key_usage=kms.KeyUsage.GENERATE_VERIFY_MAC,
            pending_window=Duration.days(7),
            removal_policy=RemovalPolicy.DESTROY,
        )
        CfnOutput(self, "KeyArn", value=self.key.key_arn)

        self.interceptor = self._function(
            "Interceptor",
            n.resource("interceptor"),
            "lambdas.interceptor.lambda_handler",
            timeout=Duration.seconds(15),
            environment={
                "KEY_ARN": self.key.key_arn,
                "VAULT_TABLE": table_name,
                "GUARDRAIL_ID": guardrail_id,
                "GUARDRAIL_VERSION": guardrail_version,
            },
        )
        role = self.interceptor.role
        self.vault_key = self._vault_key(role.role_arn, operator_role, table_name)
        self.table = dynamodb.TableV2(
            self,
            "Vault",
            table_name=table_name,
            partition_key=dynamodb.Attribute(name="token", type=dynamodb.AttributeType.STRING),
            billing=dynamodb.Billing.on_demand(),
            point_in_time_recovery_specification=dynamodb.PointInTimeRecoverySpecification(
                point_in_time_recovery_enabled=False
            ),
            deletion_protection=False,
            removal_policy=RemovalPolicy.DESTROY,
            encryption=dynamodb.TableEncryptionV2.customer_managed_key(self.vault_key),
        )

        role.add_to_policy(
            iam.PolicyStatement(actions=["kms:GenerateMac"], resources=[self.key.key_arn])
        )
        role.add_to_policy(
            iam.PolicyStatement(
                actions=["dynamodb:PutItem", "dynamodb:GetItem", "dynamodb:BatchGetItem"],
                resources=[self.table.table_arn],
            )
        )
        role.add_to_policy(
            iam.PolicyStatement(actions=["bedrock:ApplyGuardrail"], resources=[guardrail_arn])
        )
        role.add_to_policy(guardrail_key(self, project_key.key_arn, guardrail_id))

        self.tools = self._function(
            "Tools",
            n.resource("tools"),
            "lambdas.tools.lambda_handler",
            timeout=Duration.seconds(5),
        )

    def _vault_key(self, interceptor_role: str, operator_role: str, table_name: str):
        """The token table's key. Its policy does not delegate to the account: only the
        interceptor uses it, through DynamoDB; the CDK execution role creates the table with it
        and manages it; the operator reads its metadata and can revoke grants (DynamoDB guide,
        "Key policy for a customer managed key"). L1, so CDK adds no account statement."""
        execution_role = (
            f"arn:{self.partition}:iam::{self.account}:role/"
            f"cdk-{BOOTSTRAP_QUALIFIER}-cfn-exec-role-{self.account}-{self.region}"
        )
        dynamodb_use = USE + ["kms:CreateGrant"]
        via = {"StringEquals": {"kms:ViaService": kms_via("dynamodb", self.region)}}

        def allow(sid: str, principal: str, actions: list[str], condition=None) -> dict:
            statement = {"Sid": sid, "Effect": "Allow", "Principal": {"AWS": principal},
                         "Action": actions, "Resource": "*"}  # fmt: skip
            if condition:
                statement["Condition"] = condition
            return statement

        key = kms.CfnKey(
            self,
            "VaultKey",
            description=f"Encryption of the {table_name} table",
            enable_key_rotation=True,
            pending_window_in_days=7,
            key_policy={
                "Version": "2012-10-17",
                "Statement": [
                    allow("InterceptorThroughDynamoDB", interceptor_role, dynamodb_use, via),
                    allow("ExecutionRoleThroughDynamoDB", execution_role, dynamodb_use, via),
                    allow("ExecutionRoleAdmin", execution_role, ADMIN),
                    allow("OperatorReadAndRevoke", operator_role, OPERATOR),
                ],
            },
        )
        key.apply_removal_policy(RemovalPolicy.DESTROY)
        CfnOutput(self, "VaultKeyArn", value=key.attr_arn)
        return kms.Key.from_cfn_key(key)

    def _function(
        self,
        construct_id: str,
        name: str,
        handler: str,
        *,
        timeout: Duration,
        environment: dict[str, str] | None = None,
    ) -> lambda_.Function:
        # Own role and log group: no managed policy with Resource "*", and the group is
        # part of the stack, so it goes away with it.
        group = logs.LogGroup(
            self,
            f"{construct_id}Logs",
            log_group_name=f"/aws/lambda/{name}",
            retention=logs.RetentionDays.ONE_DAY,
            encryption_key=self.project_key,
            removal_policy=RemovalPolicy.DESTROY,
        )
        role = iam.Role(
            self,
            f"{construct_id}Role",
            role_name=name,
            assumed_by=iam.ServicePrincipal("lambda.amazonaws.com"),
        )
        role.add_to_policy(
            iam.PolicyStatement(
                actions=["logs:CreateLogStream", "logs:PutLogEvents"],
                resources=[
                    self.format_arn(
                        service="logs",
                        resource="log-group",
                        resource_name=f"/aws/lambda/{name}:log-stream:*",
                        arn_format=ArnFormat.COLON_RESOURCE_NAME,
                    )
                ],
            )
        )
        role.add_to_policy(own_log_group_key(self, self.project_key.key_arn, f"/aws/lambda/{name}"))
        return lambda_.Function(
            self,
            construct_id,
            function_name=name,
            runtime=lambda_.Runtime.PYTHON_3_13,
            architecture=lambda_.Architecture.ARM_64,
            handler=handler,
            code=self.code,
            role=role,
            log_group=group,
            timeout=timeout,
            memory_size=256,
            environment=environment,
        )
