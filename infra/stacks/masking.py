from typing import Any

from aws_cdk import ArnFormat, CfnOutput, Duration, RemovalPolicy, Stack
from aws_cdk import aws_events as events
from aws_cdk import aws_iam as iam
from aws_cdk import aws_kms as kms
from aws_cdk import aws_logs as logs
from aws_cdk import aws_sns as sns
from constructs import Construct

from infra.config import (
    PROBE_STREAM,
    cloudwatch_identifiers,
    cloudwatch_managed_identifiers,
)
from infra.naming import PREFIX, Names
from infra.retention import DEFAULTS, Retention
from infra.stacks.alerts import KEY_EVENTS, alarm_arns
from infra.stacks.encryption import kms_via, log_group_arns
from infra.stacks.nag import CHECKS_HAS_NO_RESOURCE, acknowledge


def data_protection_policy() -> logs.DataProtectionPolicy:
    return logs.DataProtectionPolicy(
        name="pii-token",
        identifiers=[
            *(logs.DataIdentifier(name) for name in cloudwatch_managed_identifiers()),
            *(logs.CustomDataIdentifier(r["name"], r["regex"]) for r in cloudwatch_identifiers()),
        ],
    )


class MaskingStack(Stack):
    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        n: Names,
        watched_keys: list[str],
        probe_principals: list[str] | None,
        periods: Retention = DEFAULTS,
        **kwargs: Any,
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)
        self.key = self._project_key(n)
        self.alerts = self._alerts(n, watched_keys)

        # None in the prod release stage, which has no roles of the checks (Names.checks).
        self.probe_role: iam.Role | None = (
            self._probe(n, probe_principals, periods) if probe_principals else None
        )
        for name, value in {
            "ProjectKeyArn": self.key.key_arn,
            "AlertsTopic": self.alerts.topic_arn,
        }.items():
            CfnOutput(self, name, value=value)

    def _probe(self, n: Names, probe_principals: list[str], periods: Retention) -> iam.Role:
        """The regex probe log group and the role of the checks and the evaluations."""
        probe_group = n.probe_group
        self.probe_group = logs.LogGroup(
            self,
            "RegexProbe",
            log_group_name=probe_group,
            retention=periods.log_retention,
            removal_policy=RemovalPolicy.DESTROY,
            data_protection_policy=data_protection_policy(),
            encryption_key=self.key,
        )
        # Created here so the probe role needs PutLogEvents only, not CreateLogStream.
        self.probe_stream = logs.LogStream(
            self,
            "RegexProbeStream",
            log_group=self.probe_group,
            log_stream_name=PROBE_STREAM,
            removal_policy=RemovalPolicy.DESTROY,
        )

        self.probe_role = iam.Role(
            self,
            "ProbeRole",
            role_name=n.resource("probe"),
            # Only the principals of TESTER_PRINCIPALS: a permission to assume roles in the
            # account is not enough.
            assumed_by=iam.AccountRootPrincipal().with_conditions(
                {"ArnLike": {"aws:PrincipalArn": probe_principals}}
            ),
            description="Tests and evaluations: the detector, the regex probe log group, the model",
        )
        # make eval-detector calls the detector as the tokenizer does; the action has no
        # resource (ADR 0010).
        self.probe_role.add_to_policy(
            iam.PolicyStatement(actions=["bedrock:InvokeGuardrailChecks"], resources=["*"])
        )
        acknowledge(self.probe_role, "AwsSolutions-IAM5[Resource::*]", CHECKS_HAS_NO_RESOURCE)
        self.probe_role.add_to_policy(
            iam.PolicyStatement(
                actions=["logs:PutLogEvents"],
                resources=[
                    self.format_arn(
                        service="logs",
                        resource="log-group",
                        resource_name=f"{probe_group}:log-stream:{PROBE_STREAM}",
                        arn_format=ArnFormat.COLON_RESOURCE_NAME,
                    )
                ],
            )
        )
        return self.probe_role

    def _alerts(self, n: Names, watched_keys: list[str]) -> sns.Topic:
        """The alerts topic and the rule on changes of the data keys (infra/stacks/alerts.py).

        The rule is here, in a stack the pipeline deploys, and not in KeysStack: in the prod
        release stage the key administrator deploys KeysStack and is the principal whose key
        changes the rule reports, so a rule there could be changed or removed by the principal
        it watches. In the test release stage the execution role manages both, as it manages
        the keys themselves (docs/threat-model.md, section 10)."""
        topic = sns.Topic(
            self,
            "Alerts",
            topic_name=n.resource("alerts"),
            master_key=self.key,
            enforce_ssl=True,
        )
        # A CfnRule: the SnsTopic target of aws_events_targets grants events.amazonaws.com
        # publishing without a condition on the rule.
        rule = events.CfnRule(
            self,
            "KeyChanges",
            name=n.resource("key-changes"),
            description=f"Policy changes, disabling and deletion of the {n.env} data keys",
            state="ENABLED",
            event_pattern={
                "source": ["aws.kms"],
                "detail-type": ["AWS API Call via CloudTrail"],
                "detail": {
                    "eventSource": ["kms.amazonaws.com"],
                    "eventName": list(KEY_EVENTS),
                    # The key ARN as CloudTrail records it, whichever key id the caller gave.
                    "resources": {"ARN": watched_keys},
                },
            },
            targets=[events.CfnRule.TargetProperty(id="Alerts", arn=topic.topic_arn)],
        )
        topic.add_to_resource_policy(
            iam.PolicyStatement(
                sid="KeyChangesRule",
                principals=[iam.ServicePrincipal("events.amazonaws.com")],
                actions=["sns:Publish"],
                resources=[topic.topic_arn],
                conditions={"ArnEquals": {"aws:SourceArn": rule.attr_arn}},
            )
        )
        topic.add_to_resource_policy(
            iam.PolicyStatement(
                sid="EnvironmentAlarms",
                principals=[iam.ServicePrincipal("cloudwatch.amazonaws.com")],
                actions=["sns:Publish"],
                resources=[topic.topic_arn],
                conditions={
                    "StringEquals": {"aws:SourceAccount": self.account},
                    "ArnEquals": {"aws:SourceArn": alarm_arns(self, n)},
                },
            )
        )
        return topic

    def _project_key(self, n: Names) -> kms.Key:
        """The project key; the default key policy delegates to the account (IAM decides), plus
        the services that are not principals of this account: the two log services, and the
        alarms and the key-change rule that publish to the alerts topic."""
        key = kms.Key(
            self,
            "ProjectKey",
            description=(
                f"{PREFIX}-{n.env}: secret, gateways, log groups, alerts topic, function settings"
            ),
            enable_key_rotation=True,
            pending_window=Duration.days(7),
            removal_policy=RemovalPolicy.DESTROY,
        )
        snake = n.env.replace("-", "_")
        groups = log_group_arns(self, [
            f"/{PREFIX}/{n.env}/*",
            f"/aws/lambda/{PREFIX}-{n.env}-*",
            f"/aws/bedrock-agentcore/runtimes/pii_token_{snake}_agent-*",
            f"/aws/vendedlogs/bedrock-agentcore/gateway/APPLICATION_LOGS/{PREFIX}-{n.env}-*",
        ])  # fmt: skip
        # CloudWatch Logs encrypts and decrypts with its own principal, bound to a log group by
        # the encryption context (CloudWatch Logs guide, "Step 2: Set permissions on the KMS key").
        key.add_to_resource_policy(
            iam.PolicyStatement(
                sid="LogsProjectGroups",
                principals=[iam.ServicePrincipal(f"logs.{self.region}.amazonaws.com")],
                actions=[
                    "kms:Encrypt",
                    "kms:Decrypt",
                    "kms:ReEncrypt*",
                    "kms:GenerateDataKey*",
                    "kms:Describe*",
                ],
                resources=["*"],
                conditions={"ArnLike": {"kms:EncryptionContext:aws:logs:arn": groups}},
            )  # fmt: skip
        )
        # Vended log delivery of the gateways (AgentCore guide, "Encrypt your AgentCore gateway
        # with a customer-managed KMS key", statement AllowKMSDecryptionLogging).
        account_logs = f"arn:{self.partition}:logs:{self.region}:{self.account}:*"
        key.add_to_resource_policy(
            iam.PolicyStatement(
                sid="LogDelivery",
                principals=[iam.ServicePrincipal("delivery.logs.amazonaws.com")],
                actions=["kms:GenerateDataKey", "kms:Decrypt"],
                resources=["*"],
                conditions={"StringEquals": {"kms:EncryptionContext:SourceArn": account_logs}},
            )  # fmt: skip
        )
        # Publishing to the encrypted alerts topic: SNS uses the key on behalf of the service
        # that publishes (SNS guide, "Managing Amazon SNS encryption keys and costs",
        # compatibility with event sources). The alarms are bound by their source; source
        # conditions are not supported for EventBridge to an encrypted topic (same page), so
        # the rule's use is bound to SNS by kms:ViaService.
        publish = ["kms:GenerateDataKey*", "kms:Decrypt"]
        key.add_to_resource_policy(
            iam.PolicyStatement(
                sid="AlarmsPublishAlerts",
                principals=[iam.ServicePrincipal("cloudwatch.amazonaws.com")],
                actions=publish,
                resources=["*"],
                conditions={
                    "StringEquals": {"aws:SourceAccount": self.account},
                    "ArnEquals": {"aws:SourceArn": alarm_arns(self, n)},
                },
            )
        )
        key.add_to_resource_policy(
            iam.PolicyStatement(
                sid="RulePublishesAlerts",
                principals=[iam.ServicePrincipal("events.amazonaws.com")],
                actions=publish,
                resources=["*"],
                conditions={"StringEquals": {"kms:ViaService": kms_via("sns", self.region)}},
            )
        )
        return key
