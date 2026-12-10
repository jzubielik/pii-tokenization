import hashlib
import json

from aws_cdk import ArnFormat, CfnOutput, Duration, RemovalPolicy, Stack
from aws_cdk import aws_bedrock as bedrock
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
    guardrail_types,
)
from infra.naming import PREFIX, Names
from infra.retention import DEFAULTS, Retention
from infra.stacks.alerts import KEY_EVENTS, alarm_arns
from infra.stacks.encryption import guardrail_key, kms_via, log_group_arns

PII_TYPES = guardrail_types()
# Set explicitly for both directions: with only Action set, the deployed guardrail returned no
# assessment for source INPUT, not even for the regex (verify-free-text, 2026-12-05).
# inputEnabled and inputAction are separate fields (GuardrailPiiEntityConfig, GuardrailRegexConfig).
DIRECTIONS = {
    "action": "ANONYMIZE",
    "input_action": "ANONYMIZE",
    "input_enabled": True,
    "output_action": "ANONYMIZE",
    "output_enabled": True,
}
# Instructions written into a question or a tool's free text. Detection only (inputAction NONE):
# the interceptor reads detected and refuses the question or withholds the whole tool result
# (docs/threat-model.md). The filter has no output direction. With action NONE it blocks nothing
# in the agent's own model calls either, where tool results are not assessed for prompt attacks
# at all (Amazon Bedrock User Guide, "Detect prompt attacks with Amazon Bedrock Guardrails").
PROMPT_ATTACK = {
    "type": "PROMPT_ATTACK",
    "input_strength": "HIGH",
    "input_action": "NONE",
    "input_enabled": True,
    "input_modalities": ["TEXT"],
    "output_strength": "NONE",
    "output_enabled": False,
}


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
        periods: Retention = DEFAULTS,
        **kwargs,
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)
        probe_group = n.probe_group
        self.key = self._project_key(n)
        self.alerts = self._alerts(n, watched_keys)

        # Built-in types only. An identifier that fails its check digit is masked as
        # {INVALID_NATIONAL_ID} by the interceptor, exactly on the digit run; a guardrail regex
        # cannot express the boundary without lookaround and missed the second of two IDs joined
        # by a comma (make probe-patterns, 2026-12-06).
        self.guardrail, self.version = self._guardrail(
            "Guardrail",
            n.guardrail,
            {"pii": [{"type": t, **DIRECTIONS} for t in PII_TYPES], "content": [PROMPT_ATTACK]},
        )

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
            assumed_by=iam.AccountRootPrincipal(),
            description="Test scripts: ApplyGuardrail and writes to the regex probe log group",
        )
        self.probe_role.add_to_policy(
            iam.PolicyStatement(
                actions=["bedrock:ApplyGuardrail"],
                resources=[self.guardrail.attr_guardrail_arn],
            )
        )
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
        self.probe_role.add_to_policy(guardrail_key(self, self.key.key_arn, None))
        for name, value in {
            "ProjectKeyArn": self.key.key_arn,
            "GuardrailIdentifier": self.guardrail.attr_guardrail_id,
            "GuardrailVersionNumber": self.version.attr_version,
            "AlertsTopic": self.alerts.topic_arn,
        }.items():
            CfnOutput(self, name, value=value)

    def _alerts(self, n: Names, watched_keys: list[str]) -> sns.Topic:
        """The alerts topic and the rule on changes of the data keys (infra/stacks/alerts.py).

        The rule is here, in a stack the pipeline deploys, and not in KeysStack: in the prod
        release stage the key administrator deploys KeysStack and is the principal whose key
        changes the rule reports, so a rule there could be changed or removed by the principal
        it watches. In the test release stage the execution role manages both, as it manages
        the keys themselves (runbook, limitations)."""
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
            description=f"{PREFIX}-{n.env}: guardrail, secret, gateway, log groups",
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
        # Vended log delivery of the gateway (AgentCore guide, "Encrypt your AgentCore gateway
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

    def _guardrail(self, construct_id: str, name: str, policy: dict):
        message = f"Blocked by the {name} guardrail."
        guardrail = bedrock.CfnGuardrail(
            self,
            construct_id,
            name=name,
            blocked_input_messaging=message,
            blocked_outputs_messaging=message,
            kms_key_arn=self.key.key_arn,
            sensitive_information_policy_config=bedrock.CfnGuardrail.SensitiveInformationPolicyConfigProperty(
                pii_entities_config=[
                    bedrock.CfnGuardrail.PiiEntityConfigProperty(**e) for e in policy.get("pii", [])
                ]
                or None,
                regexes_config=[
                    bedrock.CfnGuardrail.RegexConfigProperty(**r) for r in policy.get("regexes", [])
                ]
                or None,
            ),
            content_policy_config=bedrock.CfnGuardrail.ContentPolicyConfigProperty(
                filters_config=[
                    bedrock.CfnGuardrail.ContentFilterConfigProperty(**f) for f in policy["content"]
                ]
            )
            if policy.get("content")
            else None,
        )
        # A version is a snapshot of the guardrail; Description is create-only, so a hash of the
        # policy in it makes every policy change publish a new version.
        digest = hashlib.sha256(json.dumps(policy, sort_keys=True).encode()).hexdigest()[:12]
        version = bedrock.CfnGuardrailVersion(
            self,
            f"{construct_id}Version",
            guardrail_identifier=guardrail.attr_guardrail_id,
            description=f"policy {digest}",
        )
        # A new version replaces this one; the old one stays, so instances that still use it keep
        # working. Deleting the guardrail deletes all of its versions (DeleteGuardrail).
        version.apply_removal_policy(RemovalPolicy.RETAIN)
        return guardrail, version
