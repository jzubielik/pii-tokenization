from aws_cdk import ArnFormat, RemovalPolicy, Stack
from aws_cdk import aws_bedrock as bedrock
from aws_cdk import aws_iam as iam
from aws_cdk import aws_logs as logs
from constructs import Construct

from infra.config import PROBE_GROUP, PROBE_STREAM, identifier_patterns

PII_TYPES = ["PHONE", "EMAIL", "NAME", "ADDRESS"]


def data_protection_policy() -> logs.DataProtectionPolicy:
    return logs.DataProtectionPolicy(
        name="pii-token",
        identifiers=[
            logs.CustomDataIdentifier(p["name"], p["regex"]) for p in identifier_patterns()
        ],
    )


class MaskingStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        message = "Blocked by the pii-token guardrail."
        self.guardrail = bedrock.CfnGuardrail(
            self,
            "Guardrail",
            name="pii-token",
            blocked_input_messaging=message,
            blocked_outputs_messaging=message,
            sensitive_information_policy_config=bedrock.CfnGuardrail.SensitiveInformationPolicyConfigProperty(
                pii_entities_config=[
                    bedrock.CfnGuardrail.PiiEntityConfigProperty(type=t, action="ANONYMIZE")
                    for t in PII_TYPES
                ],
                regexes_config=[
                    bedrock.CfnGuardrail.RegexConfigProperty(
                        name=p["name"], pattern=p["regex"], action="ANONYMIZE"
                    )
                    for p in identifier_patterns()
                ],
            ),
        )
        self.version = bedrock.CfnGuardrailVersion(
            self, "GuardrailVersion", guardrail_identifier=self.guardrail.attr_guardrail_id
        )

        self.probe_group = logs.LogGroup(
            self,
            "RegexProbe",
            log_group_name=PROBE_GROUP,
            retention=logs.RetentionDays.ONE_DAY,
            removal_policy=RemovalPolicy.DESTROY,
            data_protection_policy=data_protection_policy(),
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
            role_name="pii-token-probe",
            assumed_by=iam.AccountRootPrincipal(),
            description="T3/T5 scripts: ApplyGuardrail and writes to the regex probe log group",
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
                        resource_name=f"{PROBE_GROUP}:log-stream:{PROBE_STREAM}",
                        arn_format=ArnFormat.COLON_RESOURCE_NAME,
                    )
                ],
            )
        )
