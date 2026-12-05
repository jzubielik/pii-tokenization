from pathlib import Path

from aws_cdk import ArnFormat, CfnOutput, Duration, Fn, RemovalPolicy, Stack
from aws_cdk import aws_bedrockagentcore as agentcore
from aws_cdk import aws_cloudwatch as cloudwatch
from aws_cdk import aws_cognito as cognito
from aws_cdk import aws_iam as iam
from aws_cdk import aws_logs as logs
from aws_cdk import aws_secretsmanager as secretsmanager
from constructs import Construct

from infra.config import REQUIRED_GROUP
from infra.naming import Names
from infra.stacks.masking import data_protection_policy

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = ROOT / "build" / "agent"
TARGET_NAME = "Agent"


def agent_policy(gateway_arn: str, login_client_id: str, audience_external: str) -> str:
    """Cedar rule for the Agent target: an adjuster with the login token."""
    conditions = [
        'principal.hasTag("cognito:groups")',
        f'principal.getTag("cognito:groups") like "*\\"{REQUIRED_GROUP}\\"*"',
        'principal.hasTag("aud")',
        f'principal.getTag("aud") == "{audience_external}"',
        'principal.hasTag("client_id")',
        f'principal.getTag("client_id") == "{login_client_id}"',
    ]
    return (
        "permit(principal is AgentCore::OAuthUser, "
        f'action == AgentCore::Action::"{TARGET_NAME}___POST:/invocations", '
        f'resource == AgentCore::Gateway::"{gateway_arn}") '
        f"when {{ {' && '.join(conditions)} }};"
    )


INVOKE = ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"]


def model_statements(model_route: dict) -> list[iam.PolicyStatement]:
    """Model access for the route scripts/model_route.py found in the Region: the model itself,
    or the geographic profile plus the model in every destination Region, only through that
    profile (Bedrock guide, geographic cross-Region inference)."""
    profile = model_route.get("profileArn")
    if not profile:
        return [iam.PolicyStatement(actions=INVOKE, resources=model_route["modelArns"])]
    return [
        iam.PolicyStatement(actions=INVOKE, resources=[profile]),
        iam.PolicyStatement(
            actions=INVOKE,
            resources=model_route["modelArns"],
            conditions={"StringEquals": {"bedrock:InferenceProfileArn": profile}},
        ),
    ]


class AgentStack(Stack):
    """Memory, the Runtime reachable only through the gateway, the Agent target with token
    exchange and its Policy rule, the model invocation log and the reader roles."""

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        n: Names,
        user_pool: cognito.IUserPool,
        login_client_id: str,
        exchange_client: cognito.IUserPoolClient,
        exchange_secret: secretsmanager.ISecret,
        discovery_url: str,
        gateway: agentcore.CfnGateway,
        gateway_role: iam.IRole,
        gateway_url: str,
        gateway_log_group_name: str,
        policy_engine_id: str,
        guardrail_arn: str,
        guardrail_id: str,
        guardrail_version: str,
        model_route: dict,
        **kwargs,
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)
        if not (PACKAGE / "main.py").exists():
            raise FileNotFoundError("build/agent is missing: run make agent-package first")
        self.n = n
        self.model_route = model_route

        self.memory = agentcore.Memory(
            self,
            "Memory",
            memory_name=n.memory,
            expiration_duration=Duration.days(7),
        )

        self.runtime = agentcore.Runtime(
            self,
            "Runtime",
            runtime_name=self.n.runtime,
            agent_runtime_artifact=agentcore.AgentRuntimeArtifact.from_code_asset(
                path=str(PACKAGE),
                runtime=agentcore.AgentCoreRuntime.PYTHON_3_13,
                entrypoint=["opentelemetry-instrument", "main.py"],
                exclude=["**/__pycache__", "*.pyc"],
            ),
            # Only the token the gateway obtained by the exchange is accepted.
            authorizer_configuration=agentcore.RuntimeAuthorizerConfiguration.using_cognito(
                user_pool, [exchange_client], allowed_audience=[self.n.audience_internal]
            ),
            request_header_configuration=agentcore.RequestHeaderConfiguration(
                allowlisted_headers=["Authorization"]
            ),
            environment_variables={
                "GATEWAY_URL": gateway_url,
                "MEMORY_ID": self.memory.memory_id,
                "MODEL_ID": model_route["modelId"],
                "GUARDRAIL_ID": guardrail_id,
                "GUARDRAIL_VERSION": guardrail_version,
                "UNIFIED_TRACES_DESTINATION_ENABLED": "true",
            },
            # A session cannot be stopped through the gateway (spike V4).
            lifecycle_configuration=agentcore.LifecycleConfiguration(
                idle_runtime_session_timeout=Duration.minutes(5)
            ),
        )
        # Only requests relayed by this gateway; the construct has no parameter for it.
        self.runtime.node.default_child.add_property_override(
            "AuthorizerConfiguration.CustomJWTAuthorizer.AllowedWorkloadConfiguration",
            {"HostingEnvironments": [{"Arn": gateway.attr_gateway_arn}]},
        )
        self._grant_agent(guardrail_arn)

        provider = self._exchange_provider(discovery_url, exchange_client, exchange_secret)
        target = self._agent_target(gateway, provider)
        self._grant_gateway(gateway_role, exchange_secret, provider)

        rule = agentcore.CfnPolicy(
            self,
            "AllowAgent",
            name="allow_agent_invocations",
            policy_engine_id=policy_engine_id,
            definition=agentcore.CfnPolicy.PolicyDefinitionProperty(
                cedar=agentcore.CfnPolicy.CedarPolicyProperty(
                    statement=agent_policy(
                        gateway.attr_gateway_arn, login_client_id, n.audience_external
                    )
                )
            ),
        )
        rule.apply_removal_policy(RemovalPolicy.DESTROY)
        rule.node.add_dependency(target)

        agent_log_group = Fn.join(
            "", ["/aws/bedrock-agentcore/runtimes/", self.runtime.agent_runtime_id, "-DEFAULT"]
        )
        invocation_logs = self._invocation_log()
        self._alarm(agent_log_group)
        self._readers(agent_log_group, gateway_log_group_name, invocation_logs)

        for name, value in {
            "RuntimeArn": self.runtime.agent_runtime_arn,
            "AgentLogGroup": agent_log_group,
            "MemoryId": self.memory.memory_id,
            "InvocationLogRoleArn": self.invocation_role.role_arn,
        }.items():
            CfnOutput(self, name, value=value)

    def _grant_agent(self, guardrail_arn: str) -> None:
        self.memory.grant_write(self.runtime)
        for statement in model_statements(self.model_route):
            self.runtime.add_to_role_policy(statement)
        self.runtime.add_to_role_policy(
            iam.PolicyStatement(actions=["bedrock:ApplyGuardrail"], resources=[guardrail_arn])
        )
        # AgentCore lets X-Ray deliver spans to the agent's log group with this (obs-config).
        # A prefix, because the runtime id is not known before the Runtime exists.
        self.runtime.add_to_role_policy(
            iam.PolicyStatement(
                actions=["logs:PutResourcePolicy"],
                resources=[
                    self.format_arn(
                        service="logs",
                        resource="log-group",
                        resource_name=f"/aws/bedrock-agentcore/runtimes/{self.n.runtime}-*",
                        arn_format=ArnFormat.COLON_RESOURCE_NAME,
                    )
                ],
            )
        )

    def _exchange_provider(self, discovery_url, exchange_client, exchange_secret):
        P = agentcore.CfnOAuth2CredentialProvider
        provider = P(
            self,
            "ExchangeProvider",
            name=self.n.resource("exchange"),
            credential_provider_vendor="CustomOauth2",
            oauth2_provider_config_input=P.Oauth2ProviderConfigInputProperty(
                custom_oauth2_provider_config=P.CustomOauth2ProviderConfigInputProperty(
                    oauth_discovery=P.Oauth2DiscoveryProperty(discovery_url=discovery_url),
                    client_id=exchange_client.user_pool_client_id,
                    client_authentication_method="CLIENT_SECRET_POST",
                    client_secret_source="EXTERNAL",
                    client_secret_config=P.SecretReferenceProperty(
                        secret_id=exchange_secret.secret_arn, json_key="client_secret"
                    ),
                    on_behalf_of_token_exchange_config=P.OnBehalfOfTokenExchangeConfigProperty(
                        grant_type="TOKEN_EXCHANGE",
                        token_exchange_grant_type_config=P.TokenExchangeGrantTypeConfigProperty(
                            actor_token_content="NONE"
                        ),
                    ),
                )
            ),
        )
        provider.apply_removal_policy(RemovalPolicy.DESTROY)
        return provider

    def _agent_target(self, gateway, provider):
        T = agentcore.CfnGatewayTarget
        target = T(
            self,
            "AgentTarget",
            name=TARGET_NAME,
            gateway_identifier=gateway.attr_gateway_identifier,
            target_configuration=T.TargetConfigurationProperty(
                http=T.HttpTargetConfigurationProperty(
                    agentcore_runtime=T.RuntimeTargetConfigurationProperty(
                        arn=self.runtime.agent_runtime_arn
                    )
                )
            ),
            credential_provider_configurations=[
                T.CredentialProviderConfigurationProperty(
                    credential_provider_type="OAUTH",
                    credential_provider=T.CredentialProviderProperty(
                        oauth_credential_provider=T.OAuthCredentialProviderProperty(
                            provider_arn=provider.attr_credential_provider_arn,
                            grant_type="TOKEN_EXCHANGE",
                            scopes=["openid"],
                            custom_parameters={
                                # Cognito refuses the type AgentCore sends by default.
                                "subject_token_type": (
                                    "urn:ietf:params:oauth:token-type:access_token"
                                ),
                                "audience": self.n.audience_internal,
                            },
                        )
                    ),
                )
            ],
        )
        target.apply_removal_policy(RemovalPolicy.DESTROY)
        self.target = target
        return target

    def _grant_gateway(self, gateway_role, exchange_secret, provider) -> None:
        """What the gateway's role needs for the Agent target; the target waits for it."""

        def arn(resource: str) -> str:
            return self.format_arn(
                service="bedrock-agentcore",
                resource=resource,
                arn_format=ArnFormat.NO_RESOURCE_NAME,
            )

        runtime_arn = self.runtime.agent_runtime_arn
        policy = iam.Policy(
            self,
            "GatewayAgentAccess",
            roles=[gateway_role],
            statements=[
                iam.PolicyStatement(
                    actions=["bedrock-agentcore:InvokeAgentRuntime"],
                    resources=[runtime_arn, f"{runtime_arn}/runtime-endpoint/*"],
                ),
                iam.PolicyStatement(
                    actions=[
                        "bedrock-agentcore:GetWorkloadAccessToken",
                        "bedrock-agentcore:GetWorkloadAccessTokenForJWT",
                        "bedrock-agentcore:GetResourceOauth2Token",
                    ],
                    resources=[
                        arn("token-vault/default"),
                        provider.attr_credential_provider_arn,
                        arn("workload-identity-directory/default"),
                        arn(
                            f"workload-identity-directory/default/workload-identity/{self.n.gateway}-*"
                        ),
                    ],
                ),
                iam.PolicyStatement(
                    actions=["secretsmanager:GetSecretValue"],
                    resources=[exchange_secret.secret_arn],
                ),
            ],
        )
        self.target.node.add_dependency(policy)

    def _invocation_log(self) -> logs.LogGroup:
        """Destination of the model invocation log; the account setting itself is
        made by make account-observability, which records and restores the previous state."""
        group = logs.LogGroup(
            self,
            "InvocationLogs",
            log_group_name=self.n.invocation_log_group,
            retention=logs.RetentionDays.ONE_DAY,
            removal_policy=RemovalPolicy.DESTROY,
            data_protection_policy=data_protection_policy(),
        )
        self.invocation_role = iam.Role(
            self,
            "InvocationLogRole",
            role_name=self.n.resource("bedrock-logging"),
            assumed_by=iam.ServicePrincipal(
                "bedrock.amazonaws.com",
                conditions={
                    "StringEquals": {"aws:SourceAccount": self.account},
                    "ArnLike": {
                        "aws:SourceArn": self.format_arn(
                            service="bedrock", resource="*", arn_format=ArnFormat.NO_RESOURCE_NAME
                        )
                    },
                },
            ),
        )
        self.invocation_role.add_to_policy(
            iam.PolicyStatement(
                actions=["logs:CreateLogStream", "logs:PutLogEvents"],
                resources=[
                    self.format_arn(
                        service="logs",
                        resource="log-group",
                        resource_name=f"{self.n.invocation_log_group}:log-stream:*",
                        arn_format=ArnFormat.COLON_RESOURCE_NAME,
                    )
                ],
            )
        )
        return group

    def _alarm(self, agent_log_group: str) -> None:
        cloudwatch.Alarm(
            self,
            "FindingsInAgentLogs",
            alarm_name=self.n.resource("agent-log-findings"),
            alarm_description="Sensitive data found in the agent's log group (no action)",
            metric=cloudwatch.Metric(
                namespace="AWS/Logs",
                metric_name="LogEventsWithFindings",
                dimensions_map={"LogGroupName": agent_log_group},
                statistic="Sum",
                period=Duration.minutes(5),
            ),
            threshold=1,
            evaluation_periods=1,
            comparison_operator=cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
            treat_missing_data=cloudwatch.TreatMissingData.NOT_BREACHING,
        )

    def _readers(self, agent_log_group: str, gateway_log_group: str, _invocation_logs) -> None:
        """People's roles for T7: who reads which log group, and who may unmask."""

        def group_arn(name: str) -> str:
            return self.format_arn(
                service="logs",
                resource="log-group",
                resource_name=f"{name}:*",
                arn_format=ArnFormat.COLON_RESOURCE_NAME,
            )

        read = ["logs:GetLogEvents", "logs:FilterLogEvents", "logs:DescribeLogStreams"]
        agent, gateway_group = group_arn(agent_log_group), group_arn(gateway_log_group)
        probe, invocations = group_arn(self.n.probe_group), group_arn(self.n.invocation_log_group)
        roles = {
            "developer": ([agent, probe], False),
            "gw-operator": ([gateway_group], False),
            "auditor": ([agent, gateway_group, invocations, probe], True),
        }
        for name, (groups, unmask) in roles.items():
            role = iam.Role(
                self,
                f"Reader{name.title().replace('-', '')}",
                role_name=self.n.resource(name),
                assumed_by=iam.AccountRootPrincipal(),
            )
            role.add_to_policy(iam.PolicyStatement(actions=read, resources=groups))
            if unmask:
                role.add_to_policy(iam.PolicyStatement(actions=["logs:Unmask"], resources=groups))
            if name == "developer":
                self.memory.grant_read_short_term_memory(role)
