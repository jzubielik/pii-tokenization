import hashlib
import json

from aws_cdk import ArnFormat, CfnOutput, RemovalPolicy, Stack
from aws_cdk import aws_bedrock as bedrock
from aws_cdk import aws_iam as iam
from aws_cdk import aws_logs as logs
from constructs import Construct

from infra.config import PROBE_STREAM, identifier_patterns
from infra.naming import Names

PII_TYPES = ["PHONE", "EMAIL", "NAME", "ADDRESS"]
# Set explicitly for both directions: with only Action set, the deployed guardrail returned no
# assessment for source INPUT, not even for the regex (T5, 2026-12-05). inputEnabled and
# inputAction are separate fields (GuardrailPiiEntityConfig, GuardrailRegexConfig).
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
            logs.CustomDataIdentifier(p["name"], p["regex"]) for p in identifier_patterns()
        ],
    )


class MaskingStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, *, n: Names, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        probe_group = n.probe_group

        # Both rules on purpose. piitoken tokenizes only identifiers that pass the checksum;
        # the guardrail's pattern has none and masks any 11 digits, so a mistyped identifier
        # that piitoken left as text is still masked. An 11-digit phone gets both markers,
        # {PHONE}{NATIONAL_ID}: over-masking, the safe direction (T5, 2026-12-05).
        self.guardrail, self.version = self._guardrail(
            "Guardrail",
            n.guardrail,
            {
                "pii": [{"type": t, **DIRECTIONS} for t in PII_TYPES],
                "regexes": [{"name": p["name"], "pattern": p["regex"], **DIRECTIONS}
                            for p in identifier_patterns()],
            },
        )  # fmt: skip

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
        for name, value in {
            "GuardrailIdentifier": self.guardrail.attr_guardrail_id,
            "GuardrailVersionNumber": self.version.attr_version,
        }.items():
            CfnOutput(self, name, value=value)

    def _guardrail(self, construct_id: str, name: str, policy: dict):
        message = f"Blocked by the {name} guardrail."
        guardrail = bedrock.CfnGuardrail(
            self,
            construct_id,
            name=name,
            blocked_input_messaging=message,
            blocked_outputs_messaging=message,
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
        return guardrail, version
