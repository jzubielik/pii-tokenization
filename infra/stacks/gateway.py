from dataclasses import dataclass
from typing import Any

from aws_cdk import ArnFormat, CfnOutput, Fn, RemovalPolicy, Stack
from aws_cdk import aws_bedrockagentcore as agentcore
from aws_cdk import aws_iam as iam
from aws_cdk import aws_kms as kms
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_logs as logs
from constructs import Construct

from infra.config import MCP_PROTOCOL_VERSION, REQUIRED_GROUP
from infra.naming import Names
from infra.retention import DEFAULTS, Retention
from infra.stacks.encryption import kms_via
from infra.stacks.l1 import l1
from infra.stacks.masking import data_protection_policy
from infra.stacks.nag import acknowledge_wildcard
from lambdas.tools import TOOL_SCHEMAS

# final: the rules of the project. p1, p2: make verify-policy-order. client-login: the
# client_id condition names the login client instead of the exchange client, everything else
# as final; with the same exchanged token, allowed under final and denied here means Cedar
# reads client_id as a tag (make verify-client-id).
VARIANTS = ("final", "p1", "p2", "client-login")
TOOLS = [f"{target}___{tool['name']}" for target, tools in TOOL_SCHEMAS.items() for tool in tools]


def tool_policy(
    action: str,
    gateway_arn: str,
    exchange_client_id: str,
    audience_internal: str,
    variant: str = "final",
) -> str:
    """Cedar rule for a tool: the token after the exchange, from an adjuster.

    p1 and p2 add a condition on the national ID argument to find out whether Policy sees
    the token or the value (verify-policy-order).
    """
    conditions = [
        'principal.hasTag("cognito:groups")',
        f'principal.getTag("cognito:groups") like "*\\"{REQUIRED_GROUP}\\"*"',
        'principal.hasTag("aud")',
        f'principal.getTag("aud") == "{audience_internal}"',
        'principal.hasTag("client_id")',
        f'principal.getTag("client_id") == "{exchange_client_id}"',
    ]
    if action == "Policies___find_by_national_id" and variant != "final":
        condition = 'context.input.nationalId like "NATIONAL_ID_*"'
        conditions.append(condition if variant == "p1" else f"!({condition})")
    return (
        "permit(principal is AgentCore::OAuthUser, "
        f'action == AgentCore::Action::"{action}", '
        f'resource == AgentCore::Gateway::"{gateway_arn}") '
        f"when {{ {' && '.join(conditions)} }};"
    )


@dataclass(frozen=True)
class Gateway:
    resource: agentcore.CfnGateway
    role: iam.Role
    url: str
    # The export of its application log group's name: the gw-operator and auditor roles (Agent
    # stack).
    log_group_export: str


class GatewayStack(Stack):
    """The two gateways and the policy engine that decides for both. The entry gateway has no
    protocol type (Runtime target); the tools gateway accepts MCP 2026-07-28 only.

    - Entry gateway: the user's only way in, in front of the Agent target and its rule
      (AgentStack). It accepts the user's token only.
    - Tools gateway: the agent's way to the tools, with the tool targets and their rules. It
      accepts the exchanged token only.

    Each interception point calls the function of its direction (lambdas/interceptor.py,
    served_by): toward the agent the tokenizer, away from it the restorer. The role that
    restores values computes no MAC, and the role that computes MACs reads no value.
    """

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        n: Names,
        discovery_url: str,
        login_client_id: str,
        exchange_client_id: str,
        tokenizer: lambda_.IFunction,
        restorer: lambda_.IFunction,
        tools: lambda_.IFunction,
        key: kms.IKey,
        periods: Retention = DEFAULTS,
        **kwargs: Any,
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)
        self.n = n
        self.key = key
        self.periods = periods
        variant = self.node.try_get_context("policyVariant") or "final"
        if variant not in VARIANTS:
            raise ValueError(f"policyVariant must be one of {VARIANTS}")
        if variant != "final" and not n.checks:
            raise ValueError("policyVariant: only final in the prod release stage")

        # One engine for both gateways: a policy engine may be associated with several
        # gateways, and each rule names the gateway it is for (AgentCore guide, Policy).
        self.engine = agentcore.CfnPolicyEngine(self, "PolicyEngine", name=n.policy_engine)
        self.engine.apply_removal_policy(RemovalPolicy.DESTROY)
        self.discovery_url = discovery_url
        self.entry = self._gateway(
            "Entry",
            n.entry_gateway,
            client_id=login_client_id,
            audience=n.audience_external,
            request=tokenizer,
            response=restorer,
            invokes=[tokenizer, restorer],
        )
        self.tools = self._gateway(
            "Tools",
            n.tools_gateway,
            client_id=exchange_client_id,
            audience=n.audience_internal,
            request=restorer,
            response=tokenizer,
            invokes=[tokenizer, restorer, tools],
            mcp_versions=[MCP_PROTOCOL_VERSION],
        )
        tools_gateway = self.tools.resource

        T = agentcore.CfnGatewayTarget
        targets = []
        for target_name, tool_specs in TOOL_SCHEMAS.items():
            target = T(
                self,
                f"{target_name}Target",
                name=target_name,
                gateway_identifier=tools_gateway.attr_gateway_identifier,
                target_configuration=T.TargetConfigurationProperty(
                    mcp=T.McpTargetConfigurationProperty(
                        lambda_=T.McpLambdaTargetConfigurationProperty(
                            lambda_arn=tools.function_arn,
                            tool_schema=T.ToolSchemaProperty(
                                inline_payload=[_tool(T, spec) for spec in tool_specs]
                            ),
                        )
                    )
                ),
                credential_provider_configurations=[
                    T.CredentialProviderConfigurationProperty(
                        credential_provider_type="GATEWAY_IAM_ROLE"
                    )
                ],
            )
            target.apply_removal_policy(RemovalPolicy.DESTROY)
            target.node.add_dependency(self.tools.role)
            targets.append(target)

        # The engine checks a rule's action against the gateway's targets: rules after targets.
        for action in TOOLS:
            policy = agentcore.CfnPolicy(
                self,
                f"Allow{action.replace('___', '')}",
                # One tool per target: the target names the rule (the full action is too long).
                name=self.n.policy(f"allow_{action.split('___')[0].lower()}"),
                policy_engine_id=self.engine.attr_policy_engine_id,
                definition=agentcore.CfnPolicy.PolicyDefinitionProperty(
                    cedar=agentcore.CfnPolicy.CedarPolicyProperty(
                        statement=tool_policy(
                            action,
                            tools_gateway.attr_gateway_arn,
                            login_client_id if variant == "client-login" else exchange_client_id,
                            n.audience_internal,
                            "final" if variant == "client-login" else variant,
                        )
                    )
                ),
            )
            policy.apply_removal_policy(RemovalPolicy.DESTROY)
            for target in targets:
                policy.node.add_dependency(target)

        outputs = {}
        for kind, gateway in (("Entry", self.entry), ("Tools", self.tools)):
            outputs[f"{kind}GatewayArn"] = gateway.resource.attr_gateway_arn
            outputs[f"{kind}GatewayUrl"] = gateway.url
        outputs["PolicyEngineArn"] = self.engine.attr_policy_engine_arn
        outputs["PolicyVariant"] = variant
        for name, value in outputs.items():
            CfnOutput(self, name, value=value)

    def _gateway(
        self,
        kind: str,
        name: str,
        *,
        client_id: str,
        audience: str,
        request: lambda_.IFunction,
        response: lambda_.IFunction,
        invokes: list[lambda_.IFunction],
        mcp_versions: list[str] | None = None,
    ) -> Gateway:
        """A gateway with its own role, authorizer and interceptor functions; kind is Entry or
        Tools. mcp_versions: the MCP protocol versions it accepts; None for a gateway with a
        Runtime target, which must have no protocol type."""
        arns = self.format_arn(
            service="bedrock-agentcore",
            resource=f"gateway/{name}-*",
            arn_format=ArnFormat.NO_RESOURCE_NAME,
        )
        role = iam.Role(
            self,
            f"{kind}GatewayRole",
            role_name=name,
            assumed_by=iam.ServicePrincipal(
                "bedrock-agentcore.amazonaws.com",
                conditions={
                    "StringEquals": {"aws:SourceAccount": self.account},
                    "ArnLike": {"aws:SourceArn": arns},
                },
            ),
        )
        role.add_to_policy(
            iam.PolicyStatement(
                actions=["lambda:InvokeFunction"], resources=[f.function_arn for f in invokes]
            )
        )
        # The gateway checks GetPolicyEngine with its role when it is created, so it
        # waits for this policy.
        engine_access = iam.Policy(
            self,
            f"{kind}EngineAccess",
            roles=[role],
            statements=[
                iam.PolicyStatement(
                    actions=["bedrock-agentcore:GetPolicyEngine"],
                    resources=[self.engine.attr_policy_engine_arn],
                ),
                iam.PolicyStatement(
                    actions=[
                        "bedrock-agentcore:AuthorizeAction",
                        "bedrock-agentcore:PartiallyAuthorizeActions",
                    ],
                    resources=[self.engine.attr_policy_engine_arn, arns],
                ),
            ],
        )
        acknowledge_wildcard(engine_access, arns, "The gateway's ARN is known only after it is "
                             "created, and it is created after this policy; the prefix matches "
                             "only this gateway.")  # fmt: skip
        key_access = self._key_access(kind, name, role, arns)

        G = agentcore.CfnGateway

        def interceptor(
            function: lambda_.IFunction,
        ) -> agentcore.CfnGateway.InterceptorConfigurationProperty:
            return G.InterceptorConfigurationProperty(
                lambda_=G.LambdaInterceptorConfigurationProperty(arn=function.function_arn)
            )

        # L1: the Gateway construct always sets the MCP protocol with semantic search, and a
        # gateway with a Runtime target must have no protocol type.
        protocol = (
            G.GatewayProtocolConfigurationProperty(
                mcp=G.MCPGatewayConfigurationProperty(supported_versions=mcp_versions)
            )
            if mcp_versions
            else None
        )
        gateway = G(
            self,
            f"{kind}Gateway",
            name=name,
            role_arn=role.role_arn,
            kms_key_arn=self.key.key_arn,
            authorizer_type="CUSTOM_JWT",
            authorizer_configuration=G.AuthorizerConfigurationProperty(
                custom_jwt_authorizer=G.CustomJWTAuthorizerConfigurationProperty(
                    discovery_url=self.discovery_url,
                    allowed_clients=[client_id],
                    allowed_audience=[audience],
                )
            ),
            interceptor_configurations=[
                G.GatewayInterceptorConfigurationProperty(
                    interception_points=["REQUEST"],
                    interceptor=interceptor(request),
                    # The function reads the caller's groups from the Authorization header and
                    # refuses a caller outside the group before any transformation. It returns
                    # a body only, so the header is not forwarded to a target.
                    input_configuration=G.InterceptorInputConfigurationProperty(
                        pass_request_headers=True
                    ),
                ),
                # The function reads the headers too. Before it restores the tokens of an
                # answer it refuses a caller outside the group or without a subject, and its
                # record names the caller: of the tokens restored in an answer, or of the
                # records and tokens of a tool result.
                G.GatewayInterceptorConfigurationProperty(
                    interception_points=["RESPONSE"],
                    interceptor=interceptor(response),
                    input_configuration=G.InterceptorInputConfigurationProperty(
                        pass_request_headers=True
                    ),
                ),
            ],
            policy_engine_configuration=G.GatewayPolicyEngineConfigurationProperty(
                arn=self.engine.attr_policy_engine_arn, mode="ENFORCE"
            ),
            protocol_type="MCP" if protocol else None,
            protocol_configuration=protocol,
        )
        gateway.apply_removal_policy(RemovalPolicy.DESTROY)
        gateway.node.add_dependency(engine_access)
        gateway.node.add_dependency(key_access)
        gateway.node.add_dependency(role)
        url = Fn.join(
            "",
            [
                "https://",
                gateway.attr_gateway_identifier,
                f".gateway.bedrock-agentcore.{self.region}.amazonaws.com",
            ],
        )
        return Gateway(gateway, role, url, self._application_logs(kind, gateway))

    def _key_access(self, kind: str, name: str, role: iam.IRole, arns: str) -> iam.Policy:
        """The gateway role's use of the project key, as in "Encrypt your AgentCore gateway with
        a customer-managed KMS key" (AgentCore guide): DescribeKey and grants through AgentCore
        only; data keys bound by the encryption context to this gateway, to its targets or to
        the account's log delivery."""
        via = {"kms:ViaService": kms_via("bedrock-agentcore", self.region)}
        context = {"kms:EncryptionContext:aws:bedrock-agentcore-gateway:arn": arns}
        return iam.Policy(
            self,
            f"{kind}GatewayKeyAccess",
            roles=[role],
            statements=[
                iam.PolicyStatement(
                    sid="DescribeKey", actions=["kms:DescribeKey"], resources=[self.key.key_arn],
                    conditions={"StringEquals": via},
                ),
                # No kms:ViaService: AgentCore calls KMS with this role's session
                # (GenesisEndpointEncryption), so the guide's ViaService condition never holds;
                # Decrypt was AccessDenied once the account-only statement was gone
                # (CloudTrail, 2026-12-07 08:41).
                iam.PolicyStatement(
                    sid="DataKeys", actions=["kms:Decrypt", "kms:GenerateDataKey"],
                    resources=[self.key.key_arn],
                    conditions={"StringLike": context},
                ),
                # Targets: session GenesisMCPTargetTargetEncryption, context gatewayId (the id,
                # not the ARN), accountId, uniqueRequestId and sometimes targetId; no
                # aws:bedrock-agentcore-gateway:arn (CloudTrail, 2026-12-07).
                iam.PolicyStatement(
                    sid="TargetDataKeys", actions=["kms:Decrypt", "kms:GenerateDataKey"],
                    resources=[self.key.key_arn],
                    conditions={
                        "StringEquals": {"kms:EncryptionContext:accountId": self.account},
                        "StringLike": {"kms:EncryptionContext:gatewayId": f"{name}-*"},
                    },
                ),
                # Session gateway-ih, GenerateDataKey with context SourceArn (the account's
                # logs, with a wildcard) and SourceAccount (CloudTrail, 2026-12-07).
                iam.PolicyStatement(
                    sid="LogDeliveryDataKey", actions=["kms:GenerateDataKey"],
                    resources=[self.key.key_arn],
                    conditions={
                        "StringEquals": {
                            "kms:EncryptionContext:SourceAccount": self.account,
                            "kms:EncryptionContext:SourceArn":
                                f"arn:{self.partition}:logs:{self.region}:{self.account}:*",
                        },
                    },
                ),
                iam.PolicyStatement(
                    sid="Grants", actions=["kms:CreateGrant"], resources=[self.key.key_arn],
                    conditions={
                        "StringEquals": {
                            **via,
                            "kms:GrantConstraintType": "EncryptionContextSubset",
                        },
                        "ForAllValues:StringEquals": {
                            "kms:GrantOperations": ["Decrypt", "GenerateDataKey"]
                        },
                        "StringLike": context,
                    },
                ),
            ],
        )  # fmt: skip

    def _application_logs(self, kind: str, gateway: agentcore.CfnGateway) -> str:
        """APPLICATION_LOGS without the body field (GATEWAY_LOG_FIELDS) to a group with the
        stack's lifetime, the environment's log retention and the data protection policy.
        Returns the export of its name."""
        group_name = Fn.join(
            "",
            [
                "/aws/vendedlogs/bedrock-agentcore/gateway/APPLICATION_LOGS/",
                gateway.attr_gateway_identifier,
            ],
        )
        group = logs.LogGroup(
            self,
            f"{kind}GatewayLogs",
            log_group_name=group_name,
            retention=self.periods.log_retention,
            removal_policy=RemovalPolicy.DESTROY,
            data_protection_policy=data_protection_policy(),
            encryption_key=self.key,
        )
        # The log delivery service writes to this group only. With the policy in the template,
        # creating the delivery needs logs:CreateLogDelivery alone; otherwise AWS writes it and
        # the deployer needs PutResourcePolicy on every log group of the account
        # (CloudWatch Logs guide, "Logs sent to CloudWatch Logs"). The ARN is built from the
        # name: the group's own Arn would be a circular reference.
        streams = Fn.join(
            "",
            [f"arn:{self.partition}:logs:{self.region}:{self.account}:log-group:", group_name,
             ":log-stream:*"],
        )  # fmt: skip
        account_logs = f"arn:{self.partition}:logs:{self.region}:{self.account}:*"
        l1(group, logs.CfnLogGroup).add_property_override(
            "ResourcePolicyDocument",
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "AWSLogDeliveryWrite",
                        "Effect": "Allow",
                        "Principal": {"Service": "delivery.logs.amazonaws.com"},
                        "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                        "Resource": streams,
                        "Condition": {
                            "StringEquals": {"aws:SourceAccount": self.account},
                            "ArnLike": {"aws:SourceArn": account_logs},
                        },
                    }
                ],
            },
        )
        # A named export: the Agent stack imports it for the gw-operator and auditor roles, and
        # cdk-nag prints a wildcard on it by this name, so it can be acknowledged exactly.
        export = f"{self.stack_name}-{kind}GatewayLogGroup"
        self.export_value(group.log_group_name, name=export)
        delivery_name = self.n.resource(f"gateway-logs-{kind.lower()}")
        source = logs.CfnDeliverySource(
            self,
            f"{kind}GatewayLogSource",
            name=delivery_name,
            log_type="APPLICATION_LOGS",
            resource_arn=gateway.attr_gateway_arn,
        )
        destination = logs.CfnDeliveryDestination(
            self,
            f"{kind}GatewayLogDestination",
            name=delivery_name,
            destination_resource_arn=group.log_group_arn,
        )
        delivery = logs.CfnDelivery(
            self,
            f"{kind}GatewayLogDelivery",
            delivery_source_name=source.name,
            delivery_destination_arn=destination.attr_arn,
            record_fields=list(GATEWAY_LOG_FIELDS),
        )
        delivery.node.add_dependency(source)
        return export


# Every field the gateway's APPLICATION_LOGS template offers (logs describe-configuration-
# templates, 2026-12-06) except body: body holds requestBody and responseBody, which carry plain
# values on the tool side of the interceptor functions (acceptance/test_logs.py). OWASP Logging
# Cheat Sheet, "Data to exclude": government identifiers and personal data are removed, not logged.
GATEWAY_LOG_FIELDS = (
    "timestamp", "resource_arn", "gateway_id", "event_timestamp", "account_id", "request_id",
    "trace_id", "span_id", "resource", "attributes", "timeUnixNano", "severityNumber",
    "severityText", "traceId", "spanId",
)  # fmt: skip


def _schema(T: Any, schema: dict[str, Any]) -> Any:
    properties = schema.get("properties")
    return T.SchemaDefinitionProperty(
        type=schema["type"],
        description=schema.get("description"),
        properties=properties and {name: _schema(T, nested) for name, nested in properties.items()},
        items=_schema(T, schema["items"]) if "items" in schema else None,
        required=schema.get("required"),
    )


def _tool(T: Any, spec: dict[str, Any]) -> Any:
    return T.ToolDefinitionProperty(
        name=spec["name"],
        description=spec["description"],
        input_schema=_schema(T, spec["inputSchema"]),
        output_schema=_schema(T, spec["outputSchema"]),
    )
