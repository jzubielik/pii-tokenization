from pathlib import Path
from typing import Any

from aws_cdk import ArnFormat, CfnOutput, Duration, Fn, RemovalPolicy, Stack
from aws_cdk import aws_bedrock as bedrock
from aws_cdk import aws_bedrockagentcore as agentcore
from aws_cdk import aws_cloudwatch as cloudwatch
from aws_cdk import aws_cognito as cognito
from aws_cdk import aws_iam as iam
from aws_cdk import aws_kms as kms
from aws_cdk import aws_secretsmanager as secretsmanager
from aws_cdk import aws_sns as sns
from constructs import Construct

from infra.config import REQUIRED_GROUP, SCRIPTED_MODEL_SETTING
from infra.naming import AUDITED_FUNCTIONS, BOOTSTRAP_QUALIFIER, PROJECT, Names
from infra.retention import DEFAULTS, Retention
from infra.stacks.alerts import notify
from infra.stacks.encryption import (
    READ,
    memory_key,
    own_log_group_key,
    use_statement,
)
from infra.stacks.keys import retention
from infra.stacks.l1 import l1
from infra.stacks.nag import acknowledge, acknowledge_wildcard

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


def model_statements(model_route: dict[str, Any], application: str) -> list[iam.PolicyStatement]:
    """Model access through the environment's application inference profile, which copies the
    route scripts/model_route.py found in the Region: the in-Region model, or the geographic
    profile with the model in every destination Region. The model is reached only through a
    profile (Bedrock User Guide, "Prerequisites for inference profiles"). The geographic
    profile itself stays granted until a deployment shows whether a call through the
    application profile needs it."""
    routed = model_route.get("profileArn")
    profiles = [application, *([routed] if routed else [])]
    return [
        iam.PolicyStatement(actions=INVOKE, resources=profiles),
        iam.PolicyStatement(
            actions=INVOKE,
            resources=model_route["modelArns"],
            conditions={"StringEquals": {"bedrock:InferenceProfileArn": profiles}},
        ),
    ]


class AgentStack(Stack):
    """Memory, the Runtime reachable only through the entry gateway and calling tools through
    the tools gateway, the Agent target on the entry gateway with token exchange and its Policy
    rule, and the reader roles. The model invocation
    log is an account setting (scripts/account_observability.py); the auditor reads it."""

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
        entry_gateway: agentcore.CfnGateway,
        entry_gateway_role: iam.IRole,
        tools_gateway_url: str,
        gateway_log_group_names: list[str],
        policy_engine_id: str,
        model_route: dict[str, Any],
        probe_role: iam.IRole | None,
        reader_principals: dict[str, list[str]],
        key: kms.IKey,
        memory_key_arn: str,
        alerts: sns.ITopic,
        periods: Retention = DEFAULTS,
        scripted_model: bool = False,
        **kwargs: Any,
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)
        self.key = key
        self.alerts = alerts
        if not (PACKAGE / "main.py").exists():
            raise FileNotFoundError("build/agent is missing: run make package first")
        self.n = n
        self.model_route = model_route
        # The model's calls carry the environment's tags in the bill through this profile
        # (Bedrock User Guide, "Application inference profiles"); a system-defined profile or a
        # model id carries none.
        self.model_profile = bedrock.CfnApplicationInferenceProfile(
            self,
            "ModelProfile",
            inference_profile_name=n.resource("model"),
            description=f"Model calls of the agent of the environment {n.env}",
            model_source=bedrock.CfnApplicationInferenceProfile.InferenceProfileModelSourceProperty(
                copy_from=model_route.get("profileArn") or model_route["modelArns"][0]
            ),
        )
        self.model_profile_arn = self.model_profile.attr_inference_profile_arn

        # Session history. Its key is in KeysStack, so it outlives this stack like the Memory
        # itself: retained on stack deletion or replacement (make destroy PURGE=1 deletes the
        # Memory, not the key), deleted with a pull request's environment. No service role: it
        # serves memory strategies only, and there are none (CreateMemory:
        # memoryExecutionRoleArn is optional).
        self.memory_key_arn = memory_key_arn
        self.memory = agentcore.CfnMemory(
            self,
            "Memory",
            name=n.memory,
            event_expiry_duration=periods.memory_expiry_days,
            encryption_key_arn=self.memory_key_arn,
        )
        self.memory.apply_removal_policy(retention(n))
        self.memory_id = self.memory.attr_memory_id
        self.memory_arn = self.memory.attr_memory_arn

        self.role = self._agent_role()
        self.runtime = agentcore.Runtime(
            self,
            "Runtime",
            runtime_name=self.n.runtime,
            # Read-only for the construct: its own grants cover the log groups of every Runtime
            # in the account, the default workload identity directory and the whole asset
            # bucket; _agent_role states the narrower set.
            execution_role=self.role.without_policy_updates(),
            agent_runtime_artifact=agentcore.AgentRuntimeArtifact.from_code_asset(
                path=str(PACKAGE),
                runtime=agentcore.AgentCoreRuntime.PYTHON_3_14,
                entrypoint=["opentelemetry-instrument", "main.py"],
                exclude=["**/__pycache__", "*.pyc"],
            ),
            # Only the token the entry gateway obtained by the exchange is accepted.
            authorizer_configuration=agentcore.RuntimeAuthorizerConfiguration.using_cognito(
                user_pool, [exchange_client], allowed_audience=[self.n.audience_internal]
            ),
            request_header_configuration=agentcore.RequestHeaderConfiguration(
                allowlisted_headers=["Authorization"]
            ),
            environment_variables={
                # The agent's tool calls go through the tools gateway.
                "GATEWAY_URL": tools_gateway_url,
                "MEMORY_ID": self.memory_id,
                "MODEL_ID": self.model_profile_arn,
                "UNIFIED_TRACES_DESTINATION_ENABLED": "true",
                # The telemetry package exports metrics unless this is set, with the id of
                # each turn and each tool call as a dimension: every question added about
                # ten custom metrics to the account (measured). Traces and logs stay.
                "OTEL_METRICS_EXPORTER": "none",
                **({SCRIPTED_MODEL_SETTING: "1"} if scripted_model else {}),
            },
            # A session cannot be stopped through the entry gateway.
            lifecycle_configuration=agentcore.LifecycleConfiguration(
                idle_runtime_session_timeout=Duration.seconds(periods.runtime_idle_seconds),
                max_lifetime=Duration.seconds(periods.runtime_max_lifetime_seconds),
            ),
        )
        # AgentCore creates the agent's log group and lets X-Ray deliver spans into it
        # (UNIFIED_TRACES_DESTINATION_ENABLED) while it creates the Runtime, with these
        # permissions; created before them, it skips both and spans go to aws/spans.
        self.runtime.node.add_dependency(self.agent_policy)
        # Only requests relayed by the entry gateway; the construct has no parameter for it.
        l1(self.runtime, agentcore.CfnRuntime).add_property_override(
            "AuthorizerConfiguration.CustomJWTAuthorizer.AllowedWorkloadConfiguration",
            {"HostingEnvironments": [{"Arn": entry_gateway.attr_gateway_arn}]},
        )

        provider = self._exchange_provider(discovery_url, exchange_client, exchange_secret)
        target = self._agent_target(entry_gateway, provider)
        self._grant_gateway(entry_gateway_role, exchange_secret, provider)

        rule = agentcore.CfnPolicy(
            self,
            "AllowAgent",
            name=n.policy("allow_agent"),
            policy_engine_id=policy_engine_id,
            definition=agentcore.CfnPolicy.PolicyDefinitionProperty(
                cedar=agentcore.CfnPolicy.CedarPolicyProperty(
                    statement=agent_policy(
                        entry_gateway.attr_gateway_arn, login_client_id, n.audience_external
                    )
                )
            ),
        )
        rule.apply_removal_policy(RemovalPolicy.DESTROY)
        rule.node.add_dependency(target)

        agent_log_group = Fn.join(
            "", ["/aws/bedrock-agentcore/runtimes/", self.runtime.agent_runtime_id, "-DEFAULT"]
        )
        self._alarm(agent_log_group)
        self._readers(agent_log_group, gateway_log_group_names, reader_principals)

        # The local variants of the agent evaluation call the agent's model with the probe role
        # (docs/evaluation-method.md, section 4.3); nothing that holds data. None in the prod
        # release stage (Names.checks).
        if probe_role:
            iam.Policy(
                self,
                "ProbeModelPolicy",
                roles=[probe_role],
                statements=model_statements(model_route, self.model_profile_arn),
            )

        for name, value in {
            "RuntimeArn": self.runtime.agent_runtime_arn,
            "AgentLogGroup": agent_log_group,
            "MemoryId": self.memory_id,
            "ModelId": model_route["modelId"],
            "ModelProfileArn": self.model_profile_arn,
        }.items():
            CfnOutput(self, name, value=value)

    def _agent_role(self) -> iam.Role:
        """The Runtime's role: the model, the events of its Memory, its own log
        group and spans, its workload identity and its code package; nothing that holds data.
        Trust: AgentCore in this account, for this Runtime only (runtime-permissions.html)."""
        runtime = self.n.runtime
        role = iam.Role(
            self,
            "AgentRole",
            assumed_by=iam.ServicePrincipal(
                "bedrock-agentcore.amazonaws.com",
                conditions={
                    "StringEquals": {"aws:SourceAccount": self.account},
                    "ArnLike": {
                        "aws:SourceArn": self.format_arn(
                            service="bedrock-agentcore", resource="runtime",
                            resource_name=f"{runtime}*",
                        )
                    },
                },
            ),
        )  # fmt: skip

        def logs(name: str) -> str:
            return self.format_arn(service="logs", resource="log-group", resource_name=name,
                                   arn_format=ArnFormat.COLON_RESOURCE_NAME)  # fmt: skip

        groups = logs(f"/aws/bedrock-agentcore/runtimes/{runtime}-*")
        streams = logs(f"/aws/bedrock-agentcore/runtimes/{runtime}-*:log-stream:*")
        directory = self.format_arn(
            service="bedrock-agentcore",
            resource="workload-identity-directory",
            resource_name="default",
        )
        identities = f"{directory}/workload-identity/{runtime}-*"
        assets = (f"arn:{self.partition}:s3:::cdk-{BOOTSTRAP_QUALIFIER}-assets-"
                  f"{self.account}-{self.region}/*")  # fmt: skip
        statements = [
            # The calls of the session manager for a conversation (agent/memory.py): ListEvents
            # when the agent starts, CreateEvent for each message.
            iam.PolicyStatement(
                actions=["bedrock-agentcore:CreateEvent", "bedrock-agentcore:ListEvents"],
                resources=[self.memory_arn]),
            *model_statements(self.model_route, self.model_profile_arn),
            memory_key(self, self.memory_key_arn, self.memory_id),
            own_log_group_key(self, self.key.key_arn,
                              f"/aws/bedrock-agentcore/runtimes/{runtime}-*"),
            iam.PolicyStatement(actions=["logs:CreateLogGroup", "logs:DescribeLogStreams"],
                                resources=[groups]),
            iam.PolicyStatement(actions=["logs:CreateLogStream", "logs:PutLogEvents"],
                                resources=[streams]),
            # Lets X-Ray deliver spans into the agent's log group
            # (UNIFIED_TRACES_DESTINATION_ENABLED).
            iam.PolicyStatement(actions=["logs:PutResourcePolicy"], resources=[groups]),
            iam.PolicyStatement(
                actions=["xray:PutTraceSegments", "xray:PutTelemetryRecords",
                         "xray:GetSamplingRules", "xray:GetSamplingTargets"],
                resources=["*"],
            ),
            iam.PolicyStatement(
                actions=["bedrock-agentcore:GetWorkloadAccessToken",
                         "bedrock-agentcore:GetWorkloadAccessTokenForJWT"],
                resources=[directory, identities],
            ),
            iam.PolicyStatement(actions=["s3:GetObject"], resources=[assets]),
        ]  # fmt: skip
        policy = iam.Policy(self, "AgentPolicy", roles=[role], statements=statements)
        self.agent_policy = policy
        at_run_time = ("AgentCore names these after the Runtime id, known only after the Runtime "
                       "is created; the prefix matches only this Runtime.")  # fmt: skip
        for arn in (groups, streams, identities):
            acknowledge_wildcard(policy, arn, at_run_time)
        acknowledge_wildcard(policy, assets, "The Runtime reads its code package from the "
                             "project's CDK asset bucket, by a name known at deploy.")  # fmt: skip
        acknowledge(policy, "AwsSolutions-IAM5[Resource::*]",
                    "The X-Ray actions support no resource-level permissions.")  # fmt: skip
        return role

    def _exchange_provider(
        self, discovery_url: Any, exchange_client: Any, exchange_secret: Any
    ) -> agentcore.CfnOAuth2CredentialProvider:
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
                    client_secret_source="EXTERNAL",  # noqa: S106 - a source, no secret
                    client_secret_config=P.SecretReferenceProperty(
                        secret_id=exchange_secret.secret_arn, json_key="client_secret"
                    ),
                    on_behalf_of_token_exchange_config=P.OnBehalfOfTokenExchangeConfigProperty(
                        grant_type="TOKEN_EXCHANGE",
                        token_exchange_grant_type_config=P.TokenExchangeGrantTypeConfigProperty(
                            actor_token_content="NONE"  # noqa: S106 - no actor token
                        ),
                    ),
                )
            ),
        )
        provider.apply_removal_policy(RemovalPolicy.DESTROY)
        return provider

    def _agent_target(self, gateway: Any, provider: Any) -> agentcore.CfnGatewayTarget:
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

    def _grant_gateway(self, gateway_role: Any, exchange_secret: Any, provider: Any) -> None:
        """What the entry gateway's role needs for the Agent target; the target waits for it."""

        def arn(resource: str) -> str:
            return self.format_arn(
                service="bedrock-agentcore",
                resource=resource,
                arn_format=ArnFormat.NO_RESOURCE_NAME,
            )

        runtime_arn = self.runtime.agent_runtime_arn
        identity = arn(
            f"workload-identity-directory/default/workload-identity/{self.n.entry_gateway}-*"
        )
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
                        identity,
                    ],
                ),
                iam.PolicyStatement(
                    actions=["secretsmanager:GetSecretValue"],
                    resources=[exchange_secret.secret_arn],
                ),
                use_statement(
                    self, self.key.key_arn, ["kms:Decrypt"], "secretsmanager", "SecretKey"
                ),
            ],
        )
        acknowledge_wildcard(policy, f"{runtime_arn}/runtime-endpoint/*", "The entry gateway "
                             "invokes this Runtime through its endpoints; the wildcard covers only "
                             "the endpoints of this Runtime.")  # fmt: skip
        acknowledge_wildcard(policy, identity, "AgentCore names the entry gateway's workload "
                             "identity after the gateway id, known only after it is created; the "
                             "prefix matches only this gateway.")  # fmt: skip
        self.target.node.add_dependency(policy)

    def _alarm(self, agent_log_group: str) -> None:
        alarm = cloudwatch.Alarm(
            self,
            "FindingsInAgentLogs",
            alarm_name=self.n.resource("agent-log-findings"),
            alarm_description="Sensitive data found in the agent's log group",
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
        notify(alarm, self.alerts)

    def _readers(
        self,
        agent_log_group: str,
        gateway_log_groups: list[str],
        principals: dict[str, list[str]],
    ) -> None:
        """People's roles (the access matrix, acceptance/test_access.py): who reads which log
        group, who unmasks, and who may assume each. The trust names the account and narrows it
        to the role's own principals, so a permission to assume roles is not enough to read the
        logs."""

        def group_arn(name: str) -> str:
            return self.format_arn(
                service="logs",
                resource="log-group",
                resource_name=f"{name}:*",
                arn_format=ArnFormat.COLON_RESOURCE_NAME,
            )

        read = ["logs:GetLogEvents", "logs:FilterLogEvents", "logs:DescribeLogStreams"]
        agent = group_arn(agent_log_group)
        gateway_groups = [group_arn(g) for g in gateway_log_groups]
        invocations = group_arn(self.n.invocation_log_group)
        # The regex probe log group exists in the test release stage only (Names.checks).
        probe = [group_arn(self.n.probe_group)] if self.n.checks else []
        # The audit record (runbook, Find who received a record): the entries of the two
        # interceptor functions.
        functions = [
            group_arn(f"/aws/lambda/{self.n.resource(function)}") for function in AUDITED_FUNCTIONS
        ]
        roles = {
            "developer": ([agent, *probe], False),
            "gw-operator": (gateway_groups, False),
            "auditor": ([agent, *gateway_groups, *functions, invocations, *probe], True),
        }
        for name, (groups, unmask) in roles.items():
            role = iam.Role(
                self,
                f"Reader{name.title().replace('-', '')}",
                role_name=self.n.resource(name),
                assumed_by=iam.AccountRootPrincipal().with_conditions(
                    {"ArnLike": {"aws:PrincipalArn": principals[name]}}
                ),
            )
            role.add_to_policy(iam.PolicyStatement(actions=read, resources=groups))
            role.add_to_policy(use_statement(self, self.key.key_arn, READ, "logs", "LogsKey"))
            if invocations in groups:
                # The invocation log has the account layer's key (account_observability.py).
                role.add_to_policy(
                    iam.PolicyStatement(
                        sid="InvocationLogKey", actions=READ,
                        resources=[self.format_arn(service="kms", resource="key",
                                                   resource_name="*")],
                        conditions={"StringEquals": {
                            "kms:ViaService": f"logs.{self.region}.amazonaws.com",
                            "aws:ResourceTag/project": PROJECT,
                            "aws:ResourceTag/layer": "account"}},
                    )
                )  # fmt: skip
            if unmask:
                role.add_to_policy(iam.PolicyStatement(actions=["logs:Unmask"], resources=groups))
            for group in groups:
                acknowledge_wildcard(
                    role,
                    group,
                    "Log streams are named at run time; the "
                    "wildcard covers only the streams of this one log group.",
                )
            if invocations in groups:
                acknowledge_wildcard(role, self.format_arn(service="kms", resource="key",
                                                           resource_name="*"),
                                     "The invocation log's key belongs to the account layer and "
                                     "its ARN is not known to the environment; the statement is "
                                     "limited to keys tagged project and layer=account, used "
                                     "through CloudWatch Logs.")  # fmt: skip
            if name == "developer":
                # The actions of Memory.grant_read_short_term_memory of the L2 construct.
                role.add_to_policy(iam.PolicyStatement(
                    actions=["bedrock-agentcore:GetEvent", "bedrock-agentcore:ListEvents",
                             "bedrock-agentcore:ListActors", "bedrock-agentcore:ListSessions"],
                    resources=[self.memory_arn]))  # fmt: skip
                role.add_to_policy(memory_key(self, self.memory_key_arn, self.memory_id))
