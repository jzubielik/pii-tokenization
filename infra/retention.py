"""How long an environment keeps data. Each period is a setting of the environment in local.toml
(MEMORY_EXPIRY_DAYS in [env.<env>] and the others below), passed by make deploy as CDK context; the
defaults are the demo's values, not a recommendation for production.

The vault keeps a token for vault_retention_days from its creation (ADR 0004). A token must be
restorable while any Memory event can hold it, so a token is reissued when less than the reissue
window is left: the Memory expiry, plus the runtime lifetime for a question still being answered.
"""

from dataclasses import dataclass, fields
from typing import Any

from aws_cdk import aws_logs as logs

from piitoken.vault import MAX_PREVIOUS, listed_tokens

DAY = 86400
# PutRetentionPolicy accepts these periods only, in the order of logs.RetentionDays.
LOG_PERIODS = (
    1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922,
    3288, 3653,
)  # fmt: skip


@dataclass(frozen=True)
class Retention:
    # AWS::BedrockAgentCore::Memory EventExpiryDuration: 3 to 3650 days.
    memory_expiry_days: int = 7
    # CloudWatch Logs: one of LOG_PERIODS, for every log group of the environment.
    log_retention_days: int = 30
    # The vault's entries, from their creation; longer than the reissue window.
    vault_retention_days: int = 30
    # AgentCore Runtime on microVMs: 60 to 28800 seconds, idle not above the lifetime.
    runtime_idle_seconds: int = 60
    runtime_max_lifetime_seconds: int = 28800

    def __post_init__(self) -> None:
        if not 3 <= self.memory_expiry_days <= 3650:
            raise ValueError("memoryExpiryDays: 3 to 3650")
        if self.log_retention_days not in LOG_PERIODS:
            raise ValueError(f"logRetentionDays: one of {', '.join(map(str, LOG_PERIODS))}")
        for name in ("runtime_idle_seconds", "runtime_max_lifetime_seconds"):
            if not 60 <= getattr(self, name) <= 28800:
                raise ValueError(f"{CONTEXT[name]}: 60 to 28800")
        if self.runtime_idle_seconds > self.runtime_max_lifetime_seconds:
            raise ValueError("runtimeIdleSeconds above runtimeMaxLifetimeSeconds")
        if self.vault_retention_days * DAY <= self.reissue_window_seconds:
            raise ValueError(
                "vaultRetentionDays must exceed memoryExpiryDays and the runtime lifetime: a token "
                "must outlive every Memory event that can hold it"
            )
        retention = self.vault_retention_days * DAY
        if listed_tokens(retention, self.reissue_window_seconds) > MAX_PREVIOUS:
            raise ValueError(
                "vaultRetentionDays too close to memoryExpiryDays: a value would get more tokens "
                "than one erasure deletes"
            )

    @property
    def reissue_window_seconds(self) -> int:
        return self.memory_expiry_days * DAY + self.runtime_max_lifetime_seconds

    @property
    def log_retention(self) -> logs.RetentionDays:
        return list(logs.RetentionDays)[LOG_PERIODS.index(self.log_retention_days)]


DEFAULTS = Retention()
# The context key and the local.toml setting of each period.
CONTEXT = {
    "memory_expiry_days": "memoryExpiryDays",
    "log_retention_days": "logRetentionDays",
    "vault_retention_days": "vaultRetentionDays",
    "runtime_idle_seconds": "runtimeIdleSeconds",
    "runtime_max_lifetime_seconds": "runtimeMaxLifetimeSeconds",
}
SETTINGS = {
    "memory_expiry_days": "MEMORY_EXPIRY_DAYS",
    "log_retention_days": "LOG_RETENTION_DAYS",
    "vault_retention_days": "VAULT_RETENTION_DAYS",
    "runtime_idle_seconds": "RUNTIME_IDLE_SECONDS",
    "runtime_max_lifetime_seconds": "RUNTIME_MAX_LIFETIME_SECONDS",
}


def from_context(get: Any) -> Retention:
    """The periods given as context, the defaults for the others; ValueError on a value that is
    not a whole number or is outside its limits."""
    given = {}
    for field in fields(Retention):
        value = get(CONTEXT[field.name])
        if value in (None, ""):
            continue
        try:
            given[field.name] = int(value)
        except ValueError:
            raise ValueError(f"{CONTEXT[field.name]}: a whole number") from None
    return Retention(**given)


def from_environ(environ: Any) -> Retention:
    """The periods set for the environment in local.toml, for the scripts that act outside CDK."""
    setting = {CONTEXT[name]: SETTINGS[name] for name in CONTEXT}
    return from_context(lambda key: environ.get(setting[key]))


def retention_context(environ: Any) -> list[str]:
    """The context arguments for the periods set for the environment (make deploy)."""
    args = []
    for field in fields(Retention):
        value = environ.get(SETTINGS[field.name])
        if value:
            args += ["-c", f"{CONTEXT[field.name]}={value}"]
    return args
