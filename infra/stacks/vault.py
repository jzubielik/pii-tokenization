from pathlib import Path
from typing import Any

from aws_cdk import ArnFormat, Duration, RemovalPolicy, Stack
from aws_cdk import aws_cloudwatch as cloudwatch
from aws_cdk import aws_codedeploy as codedeploy
from aws_cdk import aws_dynamodb as dynamodb
from aws_cdk import aws_iam as iam
from aws_cdk import aws_kms as kms
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_logs as logs
from aws_cdk import aws_sns as sns
from constructs import Construct

from infra.config import REQUIRED_GROUP, SCRIPTED_MODEL_SETTING
from infra.naming import ROLE_PATH, Names
from infra.retention import DAY, DEFAULTS, Retention
from infra.stacks.alerts import FAILED, OUTCOMES, filter_pattern, metric_namespace, notify
from infra.stacks.encryption import own_log_group_key
from infra.stacks.keys import retention
from infra.stacks.l1 import l1
from infra.stacks.masking import data_protection_policy
from infra.stacks.nag import CHECKS_HAS_NO_RESOURCE, acknowledge, acknowledge_wildcard
from piitoken.vault import EXPIRES_AT, INDEX

# Requests one function serves at the same time (reserved concurrency).
CONCURRENCY = 10

ROOT = Path(__file__).resolve().parents[2]

LAMBDA_PACKAGES = {"piitoken", "lambdas"}
# The two packages the functions import with the SDK of lambdas/requirements.txt (make package):
# the Lambda runtime's own boto3 may lack InvokeGuardrailChecks.
LAMBDA_PACKAGE = ROOT / "build/lambda"


def lambda_code() -> lambda_.Code:
    """A Code instance belongs to one stack, so each stack gets its own."""
    if not (LAMBDA_PACKAGE / "lambdas/interceptor.py").exists():
        raise FileNotFoundError("build/lambda is missing: run make package first")
    return lambda_.Code.from_asset(str(LAMBDA_PACKAGE))


class VaultStack(Stack):
    """Token vault, the two interceptor functions and the tools function."""

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        n: Names,
        project_key: kms.IKey,
        vault_key_arn: str,
        hmac_key_arn: str,
        alerts: sns.ITopic,
        periods: Retention = DEFAULTS,
        scripted_model: bool = False,
        **kwargs: Any,
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)
        self.n = n
        self.periods = periods
        self.code = lambda_code()
        self.project_key = project_key
        self.alerts = alerts
        self.log_groups: dict[str, logs.LogGroup] = {}
        table_name = n.resource("vault")

        # The HMAC key, the vault key and the tokenizer, restorer and eraser roles belong to
        # KeysStack: the key policies name the roles. The keys are referenced by ARN, so nothing
        # here changes a key policy; this stack attaches the roles' permissions.
        # The two functions of lambdas/interceptor.py, one direction each: the tokenizer computes
        # MACs and writes, the restorer reads values. Neither role can do the other's part.
        self.tokenizer_role = self._keys_role("TokenizerRole", "tokenizer")
        self.restorer_role = self._keys_role("RestorerRole", "restorer")
        self.tokenizer = self._function(
            "Tokenizer",
            n.resource("tokenizer"),
            "lambdas.interceptor.tokenizer_handler",
            role=self.tokenizer_role,
            timeout=Duration.seconds(15),
            environment={
                "KEY_ARN": hmac_key_arn,
                "VAULT_TABLE": table_name,
                "REQUIRED_GROUP": REQUIRED_GROUP,
                "VAULT_RETENTION_SECONDS": str(periods.vault_retention_days * DAY),
                "REISSUE_WINDOW_SECONDS": str(periods.reissue_window_seconds),
                **({SCRIPTED_MODEL_SETTING: "1"} if scripted_model else {}),
            },
        )
        self.restorer = self._function(
            "Restorer",
            n.resource("restorer"),
            "lambdas.interceptor.restorer_handler",
            role=self.restorer_role,
            timeout=Duration.seconds(15),
            environment={"VAULT_TABLE": table_name, "REQUIRED_GROUP": REQUIRED_GROUP},
        )
        self.vault_key = kms.Key.from_key_arn(self, "VaultKey", vault_key_arn)
        self.table = dynamodb.TableV2(
            self,
            "Vault",
            table_name=table_name,
            partition_key=dynamodb.Attribute(name="token", type=dynamodb.AttributeType.STRING),
            billing=dynamodb.Billing.on_demand(),
            # Each entry expires vaultRetentionDays after it is written (ADR 0004).
            time_to_live_attribute=EXPIRES_AT,
            # Data: retained on stack deletion or replacement (make destroy PURGE=1 deletes it),
            # protected against deletion and recoverable to any second of the last 35 days. A
            # pull request's environment (n.ephemeral) deletes it with the stack, and has no
            # point-in-time recovery: DynamoDB keeps a system backup of a deleted table that
            # had it for 35 days.
            point_in_time_recovery_specification=dynamodb.PointInTimeRecoverySpecification(
                point_in_time_recovery_enabled=not n.ephemeral
            ),
            deletion_protection=not n.ephemeral,
            removal_policy=retention(n),
            encryption=dynamodb.TableEncryptionV2.customer_managed_key(self.vault_key),
        )

        # Index entries have the key mac:<MAC>, tokens <KIND>_<random> (piitoken/vault.py).
        # dynamodb:LeadingKeys holds the key of every item of a request, ForAllValues is
        # required with it and holds for a request without keys, which the Null condition
        # refuses (DynamoDB guide, "Specifying conditions").
        present = {"Null": {"dynamodb:LeadingKeys": "false"}}
        index = {"dynamodb:LeadingKeys": f"{INDEX}*"}
        tokenizer, restorer = self.tokenizer_role, self.restorer_role
        # One transaction writes a token and its index entry; DynamoDB authorizes each item as
        # a PutItem (same section), so the write cannot be narrowed to one kind of key. No put
        # that returns an item (ReturnValues, or ReturnValuesOnConditionCheckFailure in a
        # transaction): it would hand the tokenizer the entry of any token it names.
        tokenizer.add_to_principal_policy(
            iam.PolicyStatement(
                actions=["dynamodb:PutItem"],
                resources=[self.table.table_arn],
                conditions={"StringEqualsIfExists": {"dynamodb:ReturnValues": "NONE"}},
            )
        )
        tokenizer.add_to_principal_policy(
            iam.PolicyStatement(
                actions=["dynamodb:GetItem"],
                resources=[self.table.table_arn],
                conditions={"ForAllValues:StringLike": index, **present},
            )
        )
        # InvokeGuardrailChecks has no resource to name (ADR 0010); the probe role of the
        # checks holds it as well (infra/stacks/masking.py).
        tokenizer.add_to_principal_policy(
            iam.PolicyStatement(actions=["bedrock:InvokeGuardrailChecks"], resources=["*"])
        )
        acknowledge(tokenizer, "AwsSolutions-IAM5[Resource::*]", CHECKS_HAS_NO_RESOURCE)
        restorer.add_to_principal_policy(
            iam.PolicyStatement(
                actions=["dynamodb:BatchGetItem"],
                resources=[self.table.table_arn],
                conditions={"ForAllValues:StringNotLike": index, **present},
            )
        )
        # make erase: the index entry of a value, then one transaction deletes it and every
        # token it lists; each Delete is authorized as a DeleteItem. No read of a token entry,
        # and no delete that returns the item (ReturnValues, or
        # ReturnValuesOnConditionCheckFailure in a transaction), so the eraser never sees a
        # value (DynamoDB Developer Guide, "Using IAM with DynamoDB transactions", example 4).
        eraser = self._keys_role("EraserRole", "eraser")
        eraser.add_to_principal_policy(
            iam.PolicyStatement(
                actions=["dynamodb:GetItem"],
                resources=[self.table.table_arn],
                conditions={"ForAllValues:StringLike": index, **present},
            )
        )
        eraser.add_to_principal_policy(
            iam.PolicyStatement(
                actions=["dynamodb:DeleteItem"],
                resources=[self.table.table_arn],
                conditions={"StringEqualsIfExists": {"dynamodb:ReturnValues": "NONE"}},
            )
        )

        # The register of erasures: the index key of every erased value, without the value, so
        # that make erase-replay deletes the entries a restore of the vault brings back. It is
        # a table of its own because a restore of the vault would return the vault's items to
        # the restored time and lose the later erasures. Not in the backup plan, which names the
        # vault table (BackupStack); its point-in-time recovery returns it after a deletion.
        self.erasures = dynamodb.TableV2(
            self,
            "Erasures",
            table_name=n.resource("erasures"),
            partition_key=dynamodb.Attribute(name="index", type=dynamodb.AttributeType.STRING),
            billing=dynamodb.Billing.on_demand(),
            time_to_live_attribute=EXPIRES_AT,
            point_in_time_recovery_specification=dynamodb.PointInTimeRecoverySpecification(
                point_in_time_recovery_enabled=not n.ephemeral
            ),
            deletion_protection=not n.ephemeral,
            removal_policy=retention(n),
            encryption=dynamodb.TableEncryptionV2.customer_managed_key(self.vault_key),
        )
        # The eraser records an erasure and reads the register back; no other role reaches it,
        # and no one deletes from it: entries leave by TTL.
        eraser.add_to_principal_policy(
            iam.PolicyStatement(
                actions=["dynamodb:PutItem", "dynamodb:Scan"],
                resources=[self.erasures.table_arn],
            )
        )

        self.tools = self._function(
            "Tools",
            n.resource("tools"),
            "lambdas.tools.lambda_handler",
            timeout=Duration.seconds(5),
        )

        # The gateways call the alias "live" of each function. A deploy publishes a new version
        # and CodeDeploy shifts the alias to it all at once, rolling back when the deployment
        # fails or the function's error alarm fires (Well-Architected Serverless Lens, "Lambda
        # version control"). A canary needs traffic during the shift to mean anything.
        config = codedeploy.LambdaDeploymentConfig.ALL_AT_ONCE
        application = codedeploy.LambdaApplication(
            self, "Deployments", application_name=n.resource("functions")
        )
        deploy_role = self._deploy_role()
        outcome_alarms = self._outcome_alarms()
        self.tokenizer_live, self.restorer_live, self.tools_live = (
            self._live(name, function, application, deploy_role, config,
                       [a for a in [outcome_alarms.get(FAILED.get(name.lower(), ""))] if a])
            for name, function in self.functions().items()
        )  # fmt: skip

    def functions(self) -> dict[str, lambda_.Function]:
        return {"Tokenizer": self.tokenizer, "Restorer": self.restorer, "Tools": self.tools}

    def _keys_role(self, construct_id: str, component: str) -> iam.IRole:
        return iam.Role.from_role_arn(
            self,
            construct_id,
            self.format_arn(
                service="iam",
                region="",
                resource="role",
                resource_name=f"{ROLE_PATH.strip('/')}/{self.n.resource(component)}",
            ),
        )

    def _outcome_alarms(self) -> dict[str, cloudwatch.Alarm]:
        """A metric and an alarm per outcome of the interceptor functions, the filter on the log
        group of the function that logs it (infra/stacks/alerts.py); the alarms by the
        component of their names."""
        alarms = {}
        for outcome in OUTCOMES:
            metric_filter = logs.MetricFilter(
                self,
                f"{outcome.metric}Filter",
                log_group=self.log_groups[outcome.function.capitalize()],
                filter_name=self.n.resource(outcome.alarm),
                filter_pattern=filter_pattern(outcome),
                metric_namespace=metric_namespace(self.n),
                metric_name=outcome.metric,
                metric_value="1",
            )
            alarm = cloudwatch.Alarm(
                self,
                outcome.metric,
                alarm_name=self.n.resource(outcome.alarm),
                alarm_description=outcome.reason,
                metric=metric_filter.metric(statistic="Sum", period=Duration.minutes(5)),
                threshold=outcome.threshold,
                evaluation_periods=1,
                comparison_operator=(
                    cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD
                ),
                treat_missing_data=cloudwatch.TreatMissingData.NOT_BREACHING,
            )
            notify(alarm, self.alerts)
            alarms[outcome.alarm] = alarm
        return alarms

    def _deploy_role(self) -> iam.Role:
        """CodeDeploy's role, the parts of AWSCodeDeployRoleForLambdaLimited this needs (no S3
        AppSpec: CloudFormation passes it; no hook functions): the alias actions on this
        environment's functions only, DescribeAlarms on every alarm of the account."""
        role = iam.Role(
            self,
            "DeployRole",
            role_name=self.n.resource("codedeploy"),
            assumed_by=iam.ServicePrincipal("codedeploy.amazonaws.com"),
        )
        role.add_to_policy(
            iam.PolicyStatement(
                actions=["lambda:GetAlias", "lambda:UpdateAlias",
                         "lambda:GetProvisionedConcurrencyConfig"],
                # The functions and their versions and aliases: a name prefix would also match
                # the functions of an environment whose name extends this one.
                resources=[arn for f in self.functions().values()
                           for arn in (f.function_arn, f"{f.function_arn}:*")],
            )
        )  # fmt: skip
        for f in self.functions().values():
            acknowledge_wildcard(role, f"{f.function_arn}:*", "CodeDeploy reads and moves the "
                                 "alias of this one function; the wildcard covers its versions "
                                 "and aliases only.")  # fmt: skip
        alarms = self.format_arn(service="cloudwatch", resource="alarm", resource_name="*",
                                 arn_format=ArnFormat.COLON_RESOURCE_NAME)  # fmt: skip
        # CodeDeploy calls DescribeAlarms without alarm names, authorized on alarm:* (CloudTrail
        # 2026-12-08: AccessDenied on alarm:* with a name-prefixed resource).
        acknowledge_wildcard(role, alarms, "CodeDeploy calls DescribeAlarms without alarm "
                             "names, which IAM authorizes on alarm:* only (measured in "
                             "CloudTrail); the action reads alarm definitions.")  # fmt: skip
        role.add_to_policy(
            iam.PolicyStatement(
                actions=["cloudwatch:DescribeAlarms"],
                resources=[alarms],
            )
        )  # fmt: skip
        return role

    def _live(
        self, name: str, function: lambda_.Function, application: Any, role: Any, config: Any,
        failed: list[cloudwatch.Alarm],
    ) -> lambda_.Alias:  # fmt: skip
        alias = lambda_.Alias(
            self, f"{name}Live", alias_name="live", version=function.current_version
        )
        alarm = cloudwatch.Alarm(
            self,
            f"{name}Errors",
            alarm_name=self.n.resource(f"{name.lower()}-errors"),
            metric=alias.metric_errors(period=Duration.minutes(1)),
            threshold=1,
            evaluation_periods=1,
            treat_missing_data=cloudwatch.TreatMissingData.NOT_BREACHING,
        )
        notify(alarm, self.alerts)
        codedeploy.LambdaDeploymentGroup(
            self,
            f"{name}Deployment",
            application=application,
            deployment_group_name=function.function_name,
            alias=alias,
            deployment_config=config,
            role=role,
            # An interceptor function answers with a refusal when it fails, which the metric
            # Errors does not count: the alarm of that outcome rolls back as well.
            alarms=[alarm, *failed],
            auto_rollback=codedeploy.AutoRollbackConfig(
                failed_deployment=True, stopped_deployment=True, deployment_in_alarm=True
            ),
        )
        # The construct attaches AWSCodeDeployRoleForLambdaLimited to the role it is given; the
        # role's own policy above replaces it (no AWS managed policies in this project).
        role.node.default_child.add_property_deletion_override("ManagedPolicyArns")
        acknowledge(role, "AwsSolutions-IAM4[Policy::arn:<AWS::Partition>:iam::aws:policy/"
                    "service-role/AWSCodeDeployRoleForLambdaLimited]",
                    "Removed from the template by the deletion override above; the role has "
                    "only its own policy.")  # fmt: skip
        return alias

    def _function(
        self,
        construct_id: str,
        name: str,
        handler: str,
        *,
        timeout: Duration,
        environment: dict[str, str] | None = None,
        role: iam.IRole | None = None,
    ) -> lambda_.Function:
        # Own role and log group: no managed policy with Resource "*", and the group is
        # part of the stack, so it goes away with it. The functions log no values; the data
        # protection policy masks an identifier that reaches the group anyway.
        group = logs.LogGroup(
            self,
            f"{construct_id}Logs",
            log_group_name=f"/aws/lambda/{name}",
            retention=self.periods.log_retention,
            encryption_key=self.project_key,
            data_protection_policy=data_protection_policy(),
            removal_policy=RemovalPolicy.DESTROY,
        )
        self.log_groups[construct_id] = group
        role = role or iam.Role(
            self,
            f"{construct_id}Role",
            role_name=name,
            assumed_by=iam.ServicePrincipal("lambda.amazonaws.com"),
        )
        streams = self.format_arn(service="logs", resource="log-group",
                                  resource_name=f"/aws/lambda/{name}:log-stream:*",
                                  arn_format=ArnFormat.COLON_RESOURCE_NAME)  # fmt: skip
        role.add_to_principal_policy(
            iam.PolicyStatement(
                actions=["logs:CreateLogStream", "logs:PutLogEvents"], resources=[streams]
            )
        )
        acknowledge_wildcard(role, streams, "Lambda names a log stream per execution "
                             "environment at run time; the wildcard covers only the streams of "
                             "the function's own log group.")  # fmt: skip
        role.add_to_principal_policy(
            own_log_group_key(self, self.project_key.key_arn, f"/aws/lambda/{name}")
        )
        function = lambda_.Function(
            self,
            construct_id,
            function_name=name,
            runtime=lambda_.Runtime.PYTHON_3_14,
            architecture=lambda_.Architecture.ARM_64,
            handler=handler,
            code=self.code,
            role=role,
            log_group=group,
            timeout=timeout,
            memory_size=256,
            environment=environment,
            # Lambda decrypts the variables with its own grant on the key
            # (lambda/latest/dg/configuration-envvars-encryption.html).
            environment_encryption=self.project_key,
            # Caps the calls one function serves at a time, so a flood of requests cannot use
            # the account's concurrency, and keeps that capacity for the function.
            reserved_concurrent_executions=CONCURRENCY,
        )
        l1(function, lambda_.CfnFunction).add_metadata("checkov", {"skip": [
            {"id": "CKV_AWS_116", "comment": "Invoked synchronously by a gateway; a dead-letter "
             "queue applies only to asynchronous invocations, and errors return to the caller."},
            {"id": "CKV_AWS_117", "comment": "The function reaches only AWS APIs over IAM-signed "
             "HTTPS; a VPC without NAT and its interface endpoints are not part of this "
             "project (docs/threat-model.md, section 10)."},
        ]})  # fmt: skip
        acknowledge(function, "AwsSolutions-L1",
                    "Python 3.14 is the newest version AgentCore Runtime offers, and the agent's "
                    "Runtime shares the Python version with the functions and the tests "
                    "(Dockerfile); they move together. Lambda python3.15 is in public "
                    "preview.")  # fmt: skip
        return function
