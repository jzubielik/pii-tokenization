"""local.toml and the settings in effect for one target.

local.toml has one table per account, ``[account.<name>]``, and one per environment,
``[env.<env>]`` (local.toml.example). Account targets take ACCOUNT=<name> on the make command
line, environment targets take ENV=<env> and find the account through the environment's
ACCOUNT. A value given on the make command line overrides the file; a variable set only in the
shell environment is never read.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from infra.naming import validate_env

CONFIG_FILE = "local.toml"
EXAMPLE_FILE = "local.toml.example"

ACCOUNT_VARS = (
    "ACCOUNT_ID",
    "REGION",
    "ADMIN_PROFILE",
    "PIPELINE_PROFILE",
    "KEY_ADMIN_PROFILE",
    "BACKUP_ADMIN_PROFILE",
    "RESTORE_PROFILE",
    "BOOTSTRAP_RELEASE_STAGE",
    "KEY_ADMIN_PRINCIPALS",
    "PIPELINE_PRINCIPALS",
    "BACKUP_ADMIN_PRINCIPALS",
    "RESTORE_PRINCIPALS",
    "SEPARATION_PROFILES",
    "DEVELOPER_PRINCIPALS",
    "GW_OPERATOR_PRINCIPALS",
    "AUDITOR_PRINCIPALS",
    "ERASER_PRINCIPALS",
    "TESTER_PRINCIPALS",
    "INVOCATION_LOG_RETENTION_DAYS",
)
RETENTION_VARS = (
    "MEMORY_EXPIRY_DAYS",
    "LOG_RETENTION_DAYS",
    "VAULT_RETENTION_DAYS",
    "RUNTIME_IDLE_SECONDS",
    "RUNTIME_MAX_LIFETIME_SECONDS",
)
# SCRIPTED_MODEL = 1 deploys the environment with the scripted model, which answers without a
# model call; without it a request for that mode is refused. MODEL is the Bedrock model the
# agent calls; without it the default of infra/config.py.
ENV_VARS = ("ACCOUNT", "LOGIN_SUFFIX", *RETENTION_VARS, "SCRIPTED_MODEL", "MODEL")
# Variables a shell environment commonly sets for other tools: they must never pick the target
# account, so make reports them (by name only) and the guards refuse them.
GUARDED_SHELL_VARS = ("ENV", "ACCOUNT", "PROFILE")


class ConfigError(Exception):
    """A setting is missing or not allowed; the message is shown as is, without a traceback."""


def load(path: Path) -> dict[str, Any]:
    """The parsed local.toml; an empty configuration when the file does not exist."""
    try:
        text = path.read_text()
    except FileNotFoundError:
        return {}
    except OSError as error:
        raise ConfigError(f"{CONFIG_FILE}: {error.strerror}") from None
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise ConfigError(f"{CONFIG_FILE}: {error}") from None
    for kind in ("account", "env"):
        tables = data.get(kind, {})
        if not isinstance(tables, dict) or not all(isinstance(t, dict) for t in tables.values()):
            raise ConfigError(f"{CONFIG_FILE}: [{kind}] holds only [{kind}.<name>] tables")
    return data


def _text(value: object) -> str:
    if isinstance(value, bool) or not isinstance(value, str | int):
        raise ConfigError(f"{CONFIG_FILE}: only strings and integers are settings, not {value!r}")
    return str(value)


@dataclass(frozen=True)
class Request:
    """What make passes: the target, the variables of its command line with their values, and
    the names of the guarded variables that came from the shell environment."""

    target: str
    cli: dict[str, str]
    shell: frozenset[str] = frozenset()

    def get(self, name: str) -> str:
        return self.cli.get(name, "")


@dataclass(frozen=True)
class Settings:
    target: str
    env: str
    account: str
    profile: str
    values: dict[str, str]

    def __getitem__(self, name: str) -> str:
        return self.values.get(name, "")


def resolve(request: Request, data: dict[str, Any], profile_var: str) -> Settings:
    """The settings in effect, the way the Makefile resolved them: the command line first, then
    the environment's table, then the account's table. ``profile_var`` names the setting whose
    value is the target's profile unless PROFILE is on the command line."""
    cli = request.cli
    env = cli.get("ENV", "")
    values = {name: cli.get(name, "") for name in (*ACCOUNT_VARS, *ENV_VARS)}
    env_table = data.get("env", {}).get(env, {}) if env else {}
    for name in ENV_VARS:
        if name not in cli and name in env_table:
            values[name] = _text(env_table[name])
    account = values["ACCOUNT"]
    account_table = data.get("account", {}).get(account, {}) if account else {}
    for name in ACCOUNT_VARS:
        if name not in cli and name in account_table:
            values[name] = _text(account_table[name])
    profile = cli["PROFILE"] if "PROFILE" in cli else values.get(profile_var, "")
    values["PROFILE"] = profile
    return Settings(request.target, env, account, profile, values)


def _require_config(request: Request, data: dict[str, Any], s: Settings) -> None:
    shell = [v for v in ("ACCOUNT", "PROFILE") if v in request.shell]
    if shell:
        raise ConfigError(
            f"{' '.join(shell)} set only in your shell environment; '{s.target}' takes them "
            f"only from the make command line or {CONFIG_FILE}"
        )
    shared = [v for v in (*ACCOUNT_VARS, *ENV_VARS, "PROFILE") if v in data]
    if shared:
        raise ConfigError(
            f"{' '.join(shared)} in {CONFIG_FILE} outside an [account.<name>] or [env.<env>] "
            f"table: write them per account or environment ({EXAMPLE_FILE})"
        )
    for name in ("ACCOUNT_ID", "REGION", "PROFILE", "BOOTSTRAP_RELEASE_STAGE"):
        if not s[name]:
            raise ConfigError(
                f"{name} for account '{s.account}' is missing for '{s.target}': see {EXAMPLE_FILE}"
            )


def require_env(request: Request, data: dict[str, Any], s: Settings) -> None:
    t = s.target
    if "ENV" in request.shell:
        raise ConfigError(
            f"ENV comes from your shell environment; '{t}' accepts ENV only on the make "
            f"command line, e.g. make {t} ENV=dev"
        )
    if not s.env:
        raise ConfigError(f"ENV is required for '{t}', e.g. make {t} ENV=dev")
    try:
        validate_env(s.env)
    except ValueError as error:
        raise ConfigError(str(error)) from None
    if "ACCOUNT" in request.cli:
        raise ConfigError(
            f"'{t}' takes the account from ACCOUNT in [env.{s.env}] of {CONFIG_FILE}, "
            "not from the command line"
        )
    if not s.account:
        raise ConfigError(f"ACCOUNT (an account name) is missing in [env.{s.env}] of {CONFIG_FILE}")
    if not s["LOGIN_SUFFIX"]:
        raise ConfigError(f"LOGIN_SUFFIX is missing in [env.{s.env}] of {CONFIG_FILE}")
    _require_config(request, data, s)


def require_account(request: Request, data: dict[str, Any], s: Settings) -> None:
    t = s.target
    if s.env:
        raise ConfigError(f"'{t}' is an account target: ACCOUNT=<name>, not ENV")
    if "ACCOUNT" not in request.cli:
        raise ConfigError(
            f"'{t}' needs ACCOUNT=<name> on the command line (an [account.<name>] table in "
            f"{CONFIG_FILE}), e.g. make {t} ACCOUNT=sandbox"
        )
    _require_config(request, data, s)
