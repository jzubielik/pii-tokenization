from aws_cdk import ArnFormat, RemovalPolicy, Stack
from aws_cdk import aws_bedrock as bedrock
from aws_cdk import aws_iam as iam
from aws_cdk import aws_logs as logs
from constructs import Construct

from infra.config import PROBE_STREAM, identifier_patterns
from infra.naming import Names

PII_TYPES = ["PHONE", "EMAIL", "NAME", "ADDRESS"]


def data_protection_policy() -> logs.DataProtectionPolicy:
    return logs.DataProtectionPolicy(
        name="pii-token",
        identifiers=[
            logs.CustomDataIdentifier(p["name"], p["regex"]) for p in identifier_patterns()
        ],
    )


class MaskingStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, *, n: Names, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        probe_group = n.probe_group

        message = f"Blocked by the {n.guardrail} guardrail."
        self.guardrail = bedrock.CfnGuardrail(
            self,
            "Guardrail",
            name=n.guardrail,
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
            log_group_name=probe_group,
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
            role_name=n.resource("probe"),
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
                        resource_name=f"{probe_group}:log-stream:{PROBE_STREAM}",
                        arn_format=ArnFormat.COLON_RESOURCE_NAME,
                    )
                ],
            )
        )
