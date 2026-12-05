from aws_cdk import CfnOutput, RemovalPolicy, SecretValue, Stack
from aws_cdk import aws_cognito as cognito
from aws_cdk import aws_iam as iam
from aws_cdk import aws_secretsmanager as secretsmanager
from constructs import Construct

from infra.config import (
    AUDIENCE_EXTERNAL,
    AUDIENCE_INTERNAL,
    CALLBACK_URL,
    DOMAIN_PREFIX,
    EXCHANGE_SECRET,
    REQUIRED_GROUP,
)


class UsersStack(Stack):
    """User pool, the login client, the token exchange client and its secret."""

    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        self.pool = cognito.UserPool(
            self,
            "Pool",
            user_pool_name="pii-token-users",
            # Binding a token to an audience and token exchange need Essentials or Plus.
            feature_plan=cognito.FeaturePlan.ESSENTIALS,
            self_sign_up_enabled=False,
            sign_in_aliases=cognito.SignInAliases(username=True),
            # No e-mail or phone: nothing is sent, so no SES or SNS setup.
            account_recovery=cognito.AccountRecovery.NONE,
            deletion_protection=False,
            removal_policy=RemovalPolicy.DESTROY,
        )
        self.pool.add_domain(
            "LoginDomain",
            cognito_domain=cognito.CognitoDomainOptions(domain_prefix=DOMAIN_PREFIX),
            # Resource binding works only with managed login, not with the classic hosted UI.
            managed_login_version=cognito.ManagedLoginVersion.NEWER_MANAGED_LOGIN,
        )

        self.login_client = self.pool.add_client(
            "LoginClient",
            user_pool_client_name="pii-token-login",
            generate_secret=False,
            auth_flows=cognito.AuthFlow(),
            o_auth=cognito.OAuthSettings(
                flows=cognito.OAuthFlows(authorization_code_grant=True),
                scopes=[cognito.OAuthScope.OPENID],
                callback_urls=[CALLBACK_URL],
            ),
            supported_identity_providers=[cognito.UserPoolClientIdentityProvider.COGNITO],
            prevent_user_existence_errors=True,
        )
        # Refresh only: the login client may not exchange tokens, or a user could turn their
        # own token into one for the internal audience (spike, round 1).
        self.login_client.node.default_child.explicit_auth_flows = ["ALLOW_REFRESH_TOKEN_AUTH"]
        # Managed login pages of a client created by code answer 403 until it has a style.
        cognito.CfnManagedLoginBranding(
            self,
            "LoginStyle",
            user_pool_id=self.pool.user_pool_id,
            client_id=self.login_client.user_pool_client_id,
            use_cognito_provided_values=True,
        )

        self.exchange_client = self.pool.add_client(
            "ExchangeClient",
            user_pool_client_name="pii-token-exchange",
            generate_secret=True,
            auth_flows=cognito.AuthFlow(),
            prevent_user_existence_errors=True,
        )
        # Not yet in CDK's validation schema (a warning at synth); the API accepts it.
        self.exchange_client.node.default_child.explicit_auth_flows = [
            "ALLOW_TOKEN_EXCHANGE_IMPERSONATION"
        ]
        self.exchange_secret = secretsmanager.Secret(
            self,
            "ExchangeSecret",
            secret_name=EXCHANGE_SECRET,
            description="Client secret of the pii-token token exchange client",
            secret_object_value={"client_secret": self._client_secret()},
            removal_policy=RemovalPolicy.DESTROY,
        )

        # Resource servers without scopes; a name may not hold ":" or "/".
        for construct_id, identifier, name in [
            ("AudienceExternal", AUDIENCE_EXTERNAL, "pii-token-external"),
            ("AudienceInternal", AUDIENCE_INTERNAL, "pii-token-internal"),
        ]:
            self.pool.add_resource_server(
                construct_id, identifier=identifier, user_pool_resource_server_name=name
            )
        cognito.UserPoolGroup(self, "Adjusters", user_pool=self.pool, group_name=REQUIRED_GROUP)

        # T1 and T4 call the tools directly: the role exchanges a token as the gateway does.
        self.tester_role = iam.Role(
            self,
            "TesterRole",
            role_name="pii-token-tester",
            assumed_by=iam.AccountRootPrincipal(),
            description="Test scripts: read the exchange client secret to exchange a token",
        )
        self.exchange_secret.grant_read(self.tester_role)

        self.discovery_url = (
            f"https://cognito-idp.{self.region}.amazonaws.com/{self.pool.user_pool_id}"
            "/.well-known/openid-configuration"
        )
        for name, value in {
            "UserPoolId": self.pool.user_pool_id,
            "LoginClientId": self.login_client.user_pool_client_id,
            "ExchangeClientId": self.exchange_client.user_pool_client_id,
            "ExchangeSecretArn": self.exchange_secret.secret_arn,
            "LoginDomain": f"https://{DOMAIN_PREFIX}.auth.{self.region}.amazoncognito.com",
            "DiscoveryUrl": self.discovery_url,
        }.items():
            CfnOutput(self, name, value=value)

    def _client_secret(self) -> SecretValue:
        """The exchange client's secret as Fn::GetAtt ClientSecret.

        ClientSecret is a read-only property of AWS::Cognito::UserPoolClient (CloudFormation
        registry schema, read 2026-12-05), so it is an attribute; a secret of one's own cannot
        be set. user_pool_client_secret is not used: it reads the secret through a helper
        function whose role has AWSLambdaBasicExecutionRole (logs on "*") and whose log group
        outlives the stack (spike: two such groups were left).
        """
        client = self.exchange_client.node.default_child
        return SecretValue.resource_attribute(client.attr_client_secret)
