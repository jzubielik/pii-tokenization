import hashlib
import json

from aws_cdk import ArnFormat, CfnOutput, Duration, RemovalPolicy, Stack
from aws_cdk import aws_bedrock as bedrock
from aws_cdk import aws_iam as iam
from aws_cdk import aws_kms as kms
from aws_cdk import aws_logs as logs
from constructs import Construct

from infra.config import (
    PROBE_STREAM,
    cloudwatch_identifiers,
    cloudwatch_managed_identifiers,
    guardrail_types,
)
from infra.naming import PREFIX, Names
from infra.stacks.encryption import guardrail_key, log_group_arns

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


def data_protection_policy() -> logs.DataProtectionPolicy:
    return logs.DataProtectionPolicy(
        name="pii-token",
        identifiers=[
            *(logs.DataIdentifier(name) for name in cloudwatch_managed_identifiers()),
            *(logs.CustomDataIdentifier(r["name"], r["regex"]) for r in cloudwatch_identifiers()),
        ],
    )


class MaskingStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, *, n: Names, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        probe_group = n.probe_group
        self.key = self._project_key(n)

        # Built-in types only. An identifier that fails its check digit is masked as
        # {INVALID_NATIONAL_ID} by the interceptor, exactly on the digit run; a guardrail regex
        # cannot express the boundary without lookaround and missed the second of two IDs joined
        # by a comma (make probe-patterns, 2026-12-06).
        self.guardrail, self.version = self._guardrail(
            "Guardrail",
            n.guardrail,
            {"pii": [{"type": t, **DIRECTIONS} for t in PII_TYPES]},
        )

        self.probe_group = logs.LogGroup(
            self,
            "RegexProbe",
            log_group_name=probe_group,
            retention=logs.RetentionDays.ONE_DAY,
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
        }.items():
            CfnOutput(self, name, value=value)

    def _project_key(self, n: Names) -> kms.Key:
        """The project key; the default key policy delegates to the account (IAM decides), plus
        the two log services, which are not principals of this account."""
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
