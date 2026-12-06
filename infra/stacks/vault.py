from pathlib import Path

from aws_cdk import ArnFormat, CfnOutput, Duration, RemovalPolicy, Stack
from aws_cdk import aws_dynamodb as dynamodb
from aws_cdk import aws_iam as iam
from aws_cdk import aws_kms as kms
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_logs as logs
from constructs import Construct

from infra.naming import Names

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
        **kwargs,
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)
        self.code = lambda_code()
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
        )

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

        self.tools = self._function(
            "Tools",
            n.resource("tools"),
            "lambdas.tools.lambda_handler",
            timeout=Duration.seconds(5),
        )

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
