from typing import Any

from aws_cdk import Acknowledgment, CfnOutput, RemovalPolicy, SecretValue, Stack, Validations
from aws_cdk import aws_cognito as cognito
from aws_cdk import aws_iam as iam
from aws_cdk import aws_kms as kms
from aws_cdk import aws_secretsmanager as secretsmanager
from constructs import Construct

from infra.config import CALLBACK_URL, REQUIRED_GROUP
from infra.naming import Names
from infra.stacks.encryption import use_statement
from infra.stacks.keys import retention
from infra.stacks.l1 import l1
from infra.stacks.nag import acknowledge


class UsersStack(Stack):
    """User pool, the login client, the token exchange client and its secret."""

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        n: Names,
        key: kms.IKey,
        tester_principals: list[str] | None,
        **kwargs: Any,
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)

        self.pool = cognito.UserPool(
            self,
            "Pool",
            user_pool_name=n.resource("users"),
            # Binding a token to an audience and token exchange need Essentials or Plus.
            feature_plan=cognito.FeaturePlan.ESSENTIALS,
            self_sign_up_enabled=False,
            sign_in_aliases=cognito.SignInAliases(username=True),
            # No e-mail or phone: nothing is sent, so no SES or SNS setup.
            account_recovery=cognito.AccountRecovery.NONE,
            # make users sets 24 characters of all four classes (scripts/users.py).
            password_policy=cognito.PasswordPolicy(
                min_length=14,
                require_lowercase=True,
                require_uppercase=True,
                require_digits=True,
                require_symbols=True,
            ),
            # The users: retained on stack deletion or replacement and protected against deletion
            # (make destroy PURGE=1 deletes it); a pull request's environment deletes it.
            deletion_protection=not n.ephemeral,
            removal_policy=retention(n),
        )
        # Test users of a test environment (docs/threat-model.md, section 10): production users
        # sign in through the organisation's identity provider, which enforces MFA and sign-in
        # risk.
        acknowledge(self.pool, "AwsSolutions-COG2",
                    "Deliberately off for the test users: a second factor at every login slows "
                    "the checks; listed in the threat model's limitations.")  # fmt: skip
        acknowledge(self.pool, "AwsSolutions-COG8",
                    "Threat protection needs the Plus plan, which has no free tier; the test "
                    "users do not need it. Listed in the threat model's limitations.")  # fmt: skip
        self.pool.add_domain(
            "LoginDomain",
            cognito_domain=cognito.CognitoDomainOptions(domain_prefix=n.domain_prefix),
            # Resource binding works only with managed login, not with the classic hosted UI.
            managed_login_version=cognito.ManagedLoginVersion.NEWER_MANAGED_LOGIN,
        )

        self.login_client = self.pool.add_client(
            "LoginClient",
            user_pool_client_name=n.resource("login"),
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
        # own token into one for the internal audience.
        login = l1(self.login_client, cognito.CfnUserPoolClient)
        login.explicit_auth_flows = ["ALLOW_REFRESH_TOKEN_AUTH"]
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
            user_pool_client_name=n.resource("exchange"),
            generate_secret=True,
            auth_flows=cognito.AuthFlow(),
            prevent_user_existence_errors=True,
        )
        # CDK's validation schema does not list this value (a warning at synth); the API accepts it.
        exchange = l1(self.exchange_client, cognito.CfnUserPoolClient)
        exchange.explicit_auth_flows = ["ALLOW_TOKEN_EXCHANGE_IMPERSONATION"]
        Validations.of(self.exchange_client).acknowledge(
            Acknowledgment(id="CloudFormation-Validate::W3030",
                           reason="The schema in this CDK release predates the token exchange "
                           "flow; the Cognito API accepts the value.")
        )  # fmt: skip
        self.exchange_secret = secretsmanager.Secret(
            self,
            "ExchangeSecret",
            secret_name=n.exchange_secret,
            description=f"Client secret of the {n.resource('exchange')} token exchange client",
            secret_object_value={"client_secret": self._client_secret()},
            encryption_key=key,
            removal_policy=RemovalPolicy.DESTROY,
        )
        acknowledge(self.exchange_secret, "AwsSolutions-SMG4",
                    "The value is the Cognito client's own secret, which Secrets Manager cannot "
                    "change; rotation means replacing the exchange client.")  # fmt: skip

        # Resource servers without scopes; a name may not hold ":" or "/".
        for construct_id, identifier, name in [
            ("AudienceExternal", n.audience_external, n.resource("external")),
            ("AudienceInternal", n.audience_internal, n.resource("internal")),
        ]:
            self.pool.add_resource_server(
                construct_id, identifier=identifier, user_pool_resource_server_name=name
            )
        group = cognito.UserPoolGroup(
            self, "Adjusters", user_pool=self.pool, group_name=REQUIRED_GROUP
        )
        # Its members are data too (make users adds them): retained with the pool, so a
        # destroy without PURGE keeps who may use the agent.
        group.apply_removal_policy(retention(n))

        # None in the prod release stage, which has no roles of the checks (Names.checks).
        if tester_principals:
            # The access matrix and verify-policy-order call the tools directly: the role exchanges
            # a token as the entry gateway does.
            self.tester_role = iam.Role(
                self,
                "TesterRole",
                role_name=n.resource("tester"),
                # Only the principals of TESTER_PRINCIPALS: the role reads the exchange client's
                # secret, and a permission to assume roles in the account is not enough for that.
                assumed_by=iam.AccountRootPrincipal().with_conditions(
                    {"ArnLike": {"aws:PrincipalArn": tester_principals}}
                ),
                description="Test scripts: read the exchange client secret to exchange a token",
            )
            # Not grant_read: with a customer key it writes the role into the key policy of the
            # Masking stack, a reference back to this stack.
            self.tester_role.add_to_policy(
                iam.PolicyStatement(
                    actions=["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"],
                    resources=[self.exchange_secret.secret_arn],
                )
            )
            self.tester_role.add_to_policy(
                use_statement(self, key.key_arn, ["kms:Decrypt"], "secretsmanager", "SecretKey")
            )

        self.discovery_url = (
            f"https://cognito-idp.{self.region}.amazonaws.com/{self.pool.user_pool_id}"
            "/.well-known/openid-configuration"
        )
        for name, value in {
            "UserPoolId": self.pool.user_pool_id,
            "LoginClientId": self.login_client.user_pool_client_id,
            "ExchangeClientId": self.exchange_client.user_pool_client_id,
            "ExchangeSecretArn": self.exchange_secret.secret_arn,
            "LoginDomain": f"https://{n.domain_prefix}.auth.{self.region}.amazoncognito.com",
            "DiscoveryUrl": self.discovery_url,
        }.items():
            CfnOutput(self, name, value=value)

    def _client_secret(self) -> SecretValue:
        """The exchange client's secret as Fn::GetAtt ClientSecret.

        ClientSecret is a read-only property of AWS::Cognito::UserPoolClient (CloudFormation
        registry schema, read 2026-12-05), so it is an attribute; a secret of one's own cannot
        be set. user_pool_client_secret is not used: it reads the secret through a helper
        function whose role has AWSLambdaBasicExecutionRole (logs on "*") and whose log group
        outlives the stack.
        """
        client = l1(self.exchange_client, cognito.CfnUserPoolClient)
        return SecretValue.resource_attribute(client.attr_client_secret)
