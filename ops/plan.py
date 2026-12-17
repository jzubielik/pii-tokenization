"""The ``docker run`` of each target, as a list of arguments.

make runs ``python -m ops plan`` in a container without network or credentials and with
the repository read-only except logs/; the plan validates the settings and prints the
arguments, separated by NUL, which make hands to ``docker`` through xargs. The container of
the target then runs ``python -m ops exec`` (ops/run.py) with the target's commands.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ops.config import (
    RETENTION_VARS,
    ConfigError,
    Request,
    Settings,
    require_account,
    require_env,
    resolve,
)

# The container the target runs in: CONTAINER_HOME is HOME there.
CONTAINER_HOME = "/tmp"  # noqa: S108 - inside the container, private to it
LOGIN_CACHE = ".config/pii-tokenization"
LOGIN_PORT = 8976
THEN = "--then"

ACCOUNT_TARGETS = frozenset(
    {
        "preflight",
        "bootstrap",
        "account-observability",
        "unbootstrap",
        "verify-unbootstrapped",
        "test-account",
    }
)
# Environment targets a person runs, with the admin profile: they create users, read Memory,
# logs, keys and roles, or search the whole account, none of which the pipeline may do. The
# pipeline profile is the default only for deploy, destroy, import and smoke-interceptor.
ADMIN_TARGETS = ACCOUNT_TARGETS | {
    "verify-destroyed",
    "import-plan",
    "users",
    "erase",
    "erase-replay",
    "login",
    "refresh-login",
    "run",
    "run-direct",
    "mcp",
    "verify-regex-engines",
    "verify-client-id",
    "verify-policy-order",
    "test-env",
    "test-erasure",
    "probe-patterns",
    "probe-mcp-protocol",
    "probe-guardrail-checks",
    "eval-detector",
    "eval-agent",
    "measure-latency",
    "measure-token-arguments",
    "observability",
    "whoami",
    "model-route",
    "status",
    "logs",
    "audit-record",
    "key-use",
}
KEY_ADMIN_TARGETS = frozenset({"keys", "keys-destroy"})
BACKUP_ADMIN_TARGETS = frozenset({"backup", "backup-now", "backup-destroy", "backups"})
# GROUP of make logs (scripts/report.py, GROUPS).
LOG_GROUPS = (
    "tokenizer",
    "restorer",
    "tools",
    "agent",
    "gateway-entry",
    "gateway-tools",
    "invocations",
)
# The variables of the command line each report reads (scripts/report.py).
REPORT_VARS = {
    "logs": ("GROUP", "PATTERN", "DIRECTION", "ERRORS", "SINCE"),
    "audit-record": ("RECORD",),
    "key-use": ("SINCE",),
}
RESTORE_TARGETS = frozenset({"restore"})


def profile_var(target: str) -> str:
    if target in ADMIN_TARGETS:
        return "ADMIN_PROFILE"
    if target in KEY_ADMIN_TARGETS:
        return "KEY_ADMIN_PROFILE"
    if target in BACKUP_ADMIN_TARGETS:
        return "BACKUP_ADMIN_PROFILE"
    if target in RESTORE_TARGETS:
        return "RESTORE_PROFILE"
    return "PIPELINE_PROFILE"


@dataclass(frozen=True)
class Host:
    """The host paths and identity make passes to the plan."""

    repo: str
    home: str
    uid: str
    gid: str
    image: str
    tty: bool


@dataclass
class Spec:
    """One container: docker options in the order the Makefile wrote them, then the commands
    ``ops exec`` runs one after the other, and what it does before them."""

    options: list[str] = field(default_factory=list)
    steps: list[list[str]] = field(default_factory=list)
    exec_options: list[str] = field(default_factory=list)


def docker_base(host: Host) -> list[str]:
    # A memory limit without swap: a check that runs away is stopped, not the workstation.
    return [
        "run",
        "--rm",
        "--memory",
        "4g",
        "--memory-swap",
        "4g",
        "--user",
        f"{host.uid}:{host.gid}",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "-e",
        f"HOME={CONTAINER_HOME}",
        "-e",
        "PYTHONDONTWRITEBYTECODE=1",
        "-e",
        "RUFF_CACHE_DIR=/tmp/ruff",
        "-e",
        "CDK_DISABLE_CLI_TELEMETRY=true",
    ]


def _tty(host: Host, reads_stdin: bool) -> list[str]:
    # Every target gets make's terminal when there is one: its commands then run under a
    # pseudo-terminal and colour their output. CI runs without, and docker -t fails there; a
    # target that reads standard input keeps make's (CONFIRM, a value piped to make erase).
    if host.tty:
        return ["-it"]
    return ["-i"] if reads_stdin else []


def _repo(host: Host, *writable: str) -> list[str]:
    mounts = ["-v", f"{host.repo}:/work:ro"]
    for path in writable:
        mounts += ["-v", f"{host.repo}/{path}:/work/{path}"]
    return mounts


def _tokens_ro(host: Host) -> list[str]:
    return ["-v", f"{host.home}/{LOGIN_CACHE}:/tokens:ro"]


def _tokens_rw(host: Host) -> list[str]:
    # scripts/auth.py keeps the logins under HOME; only its own steps write there.
    return ["-v", f"{host.home}/{LOGIN_CACHE}:{CONTAINER_HOME}/{LOGIN_CACHE}"]


def _module(name: str, *args: str) -> list[str]:
    return ["python", "-m", f"scripts.{name}", *args]


# The evaluation tasks run in their own environment of the tools image (evals.in, Dockerfile).
EVALS_PYTHON = "/opt/evals/bin/python"


def _eval_module(name: str) -> list[str]:
    return [EVALS_PYTHON, "-m", f"scripts.{name}"]


# ---- Local targets: no account, no settings ----------------------------------------------------

# `make synth` checks the templates without an account or a Region: placeholder values that
# only pass the naming rules; a deploy passes REGION and the route found there.
CHECK_ROUTE = (
    '{"modelId":"check-model","profileArn":null,'
    '"modelArns":["arn:aws:bedrock:check-region::foundation-model/check-model"]}'
)
CHECK_READER = '["arn:aws:iam::000000000000:role/check"]'
CHECK_READERS = (
    f'{{"developer":{CHECK_READER},"gw-operator":{CHECK_READER},'
    f'"auditor":{CHECK_READER},"eraser":{CHECK_READER},'
    f'"tester":{CHECK_READER},"probe":{CHECK_READER}}}'
)


def cdk_context(stage: str) -> list[str]:
    """Context of the CDK app (infra/app.py); the prod release stage has its own key policies,
    so both stages are checked."""
    pairs = (
        ("env", "check"),
        ("account", "000000000000"),
        ("region", "check-region"),
        ("loginSuffix", "00000000"),
        ("modelRoute", CHECK_ROUTE),
        ("releaseStage", stage),
        ("readerPrincipals", CHECK_READERS),
    )
    return [arg for key, value in pairs for arg in ("-c", f"{key}={value}")]


# The CDK CLI's report on the synthesized prod assembly; the flags of cdk.json are the same for
# both stages. On a flag left unset or set off its recommended value the report is printed and
# the synth fails.
FLAGS_RECOMMENDED = "All feature flags are already set to their recommended values."
FLAGS_CHECK = (
    "report=$(cdk flags --unstable=flags --app cdk.out/prod 2>&1); "
    f"printf '%s\\n' \"$report\" | grep -qF '{FLAGS_RECOMMENDED}' "
    "|| { printf '%s\\n' \"$report\"; exit 1; }"
)


# The Runtime package: dependencies for arm64 Linux, the agent package and main.py at the root.
# Runtime refuses Python cache files, and a direct code deployment may not exceed 250 MB.
PACKAGE_SCRIPT = (
    "set -e; rm -rf build/agent; "
    "pip install --quiet --no-cache-dir --no-compile --target build/agent "
    "--platform manylinux2014_aarch64 --implementation cp --python-version 3.14 "
    "--only-binary=:all: --require-hashes -r agent/requirements.txt; "
    "mkdir build/agent/agent; "
    "cp agent/__init__.py agent/app.py agent/logs.py agent/memory.py agent/scripted_model.py "
    "build/agent/agent/; "
    "cp agent/entry.py build/agent/main.py; "
    'find build/agent \\( -name __pycache__ -o -name "*.pyc" \\) -prune -exec rm -rf {} +; '
    'size=$(du -sm build/agent | cut -f1); echo "agent package: ${size} MB"; '
    "test $size -lt 250"
)

# The interceptor and tools functions: piitoken and lambdas with the SDK of
# lambdas/requirements.txt, which must know the tokenizer's detector call.
LAMBDA_PACKAGE_SCRIPT = (
    "set -e; rm -rf build/lambda; "
    "pip install --quiet --no-cache-dir --no-compile --target build/lambda "
    "--platform manylinux2014_aarch64 --implementation cp --python-version 3.14 "
    "--only-binary=:all: --require-hashes -r lambdas/requirements.txt; "
    "cp -r lambdas piitoken build/lambda/; "
    "python -I -c "
    "\"import sys; sys.path.insert(0, 'build/lambda'); import botocore.session; "
    "ops = botocore.session.get_session().get_service_model('bedrock-runtime').operation_names; "
    "assert 'InvokeGuardrailChecks' in ops, 'the packaged botocore lacks InvokeGuardrailChecks'\"; "
    'find build/lambda \\( -name __pycache__ -o -name "*.pyc" \\) -prune -exec rm -rf {} +; '
    'size=$(du -sm build/lambda | cut -f1); echo "functions package: ${size} MB"; '
    "test $size -lt 250"
)

# The files make lock writes for pip.
LOCKED = (
    "requirements-dev.txt",
    "agent/requirements.txt",
    "lambdas/requirements.txt",
    "checkov.txt",
    "evals.txt",
)

# The local targets, without AWS credentials: whether each runs without network, the paths of
# the repository it writes, and its commands.
CHECKOV = "checkov --compact --skip-download --framework cloudformation"
LOCAL = {
    "secrets": (
        True,
        (),
        [
            [
                "sh",
                "-c",
                "gitleaks git --no-banner --redact --config .gitleaks.toml . && "
                "gitleaks dir --no-banner --redact --config .gitleaks.toml .",
            ]
        ],
    ),
    "lint": (True, (), [["sh", "-c", "ruff check . && ruff format --check ."]]),
    # mypy in strict mode on every package but the tests (pyproject.toml).
    "types": (True, (), [["mypy", "--cache-dir", "/tmp/mypy"]]),  # noqa: S108 - in the container
    # With the branch coverage of the packages named in pyproject.toml.
    "test": (True, (), [["pytest", "-p", "no:cacheprovider", "-q", "--cov"]]),
    # Known vulnerabilities of every pinned dependency, from the advisory databases: needs
    # the network, so it is not part of make check.
    "audit": (
        False,
        (),
        [
            # One run per file: the files pin different versions of one package. The accepted
            # advisories of a file, each with its reason, are in audit-exceptions.txt.
            *(
                [
                    "sh",
                    "-c",
                    "pip-audit --disable-pip --require-hashes --progress-spinner off "
                    f"--cache-dir {CONTAINER_HOME}/pip-audit "
                    f'$(awk \'$1 == "{file}" {{ print "--ignore-vuln", $2 }}\' '
                    f"audit-exceptions.txt) -r {file}",
                ]
                for file in LOCKED
            ),
            ["npm", "audit", "--prefix", "cdk-cli", "--package-lock-only", "--no-update-notifier"],
        ],
    ),
    # Newer releases of every installed package and of the CDK CLI, from the package indexes:
    # needs the network, like audit. The accepted ones, each with what holds it back, are in
    # outdated-exceptions.txt.
    "outdated": (
        False,
        (),
        [
            ["python", "-m", "scripts.outdated", "tools"],
            [EVALS_PYTHON, "-m", "scripts.outdated", "evals"],
            ["/opt/checkov/bin/python", "-m", "scripts.outdated", "checkov"],
            ["npm", "outdated", "--prefix", "/opt/cdk-cli", "--no-update-notifier"],
        ],
    ),
    # The tests of the evaluation tasks, outside testpaths: they need the evals environment.
    "test-evals": (
        True,
        (),
        [[EVALS_PYTHON, "-m", "pytest", "-p", "no:cacheprovider", "-q", "evals/tests"]],
    ),
    "flow": (False, (), [_module("flow")]),
    "injection": (True, (), [_module("injection")]),
    # cdk.out is the only writable mount. cdk-nag (AwsSolutions, infra/app.py) fails the synth
    # on a finding not acknowledged on its resource; a feature flag of the pinned CDK not at its
    # recommended value in cdk.json fails it too.
    "synth": (
        True,
        ("cdk.out",),
        [
            ["cdk", "synth", "--quiet", "--no-notices", *cdk_context("test")],
            [
                "cdk",
                "synth",
                "--quiet",
                "--no-notices",
                "--output",
                "cdk.out/prod",
                *cdk_context("prod"),
            ],
            [
                "sh",
                "-c",
                "cfn-lint cdk.out/*.template.json cdk.out/prod/*.template.json "
                "infra/bootstrap/*.yaml",
            ],
            ["sh", "-c", FLAGS_CHECK],
        ],
    ),
    # A finding is skipped only on its resource, with a reason, never in a config file.
    "checkov": (
        True,
        (),
        [
            [
                "sh",
                "-c",
                # One run per directory: given two, checkov reports on the first one only.
                "test ! -e .checkov.yaml && test ! -e .checkov.yml && "
                f"{CHECKOV} -d cdk.out && {CHECKOV} -d infra/bootstrap",
            ]
        ],
    ),
    "package": (False, ("build",), [["sh", "-c", PACKAGE_SCRIPT]]),
    "package-lambda": (False, ("build",), [["sh", "-c", LAMBDA_PACKAGE_SCRIPT]]),
    "regex-ref": (False, ("tests/data",), [_module("regex_ref")]),
}


def local_spec(target: str, host: Host) -> Spec:
    offline, writable, steps = LOCAL[target]
    options = docker_base(host)
    if offline:
        options += ["--network", "none"]
    options += _repo(host, *writable)
    options += _tty(host, reads_stdin=False)
    return Spec(options, [list(s) for s in steps])


# ---- AWS targets ---------------------------------------------------------------------------


def aws_docker(host: Host, s: Settings, request: Request) -> list[str]:
    """The profile and region by name, ~/.aws read-only except the SSO token cache: botocore
    refreshes the token within 15 minutes of expiry and writes ~/.aws/sso/cache."""
    get = request.get
    env = [
        ("AWS_PROFILE", s.profile),
        ("AWS_REGION", s["REGION"]),
        ("ENV", s.env),
        ("ACCOUNT", s["ACCOUNT_ID"]),
        ("ACCOUNT_NAME", s.account),
        ("LOGIN_SUFFIX", s["LOGIN_SUFFIX"]),
        ("STACK", get("STACK")),
        ("VARIANT", get("VARIANT")),
        ("APPROVE", get("APPROVE")),
        ("PURGE", get("PURGE")),
        ("KEEP_KEYS", get("KEEP_KEYS")),
        *((name, s[name]) for name in RETENTION_VARS),
        ("SCRIPTED_MODEL", s["SCRIPTED_MODEL"]),
        ("MODEL", s["MODEL"]),
        ("CONFIRM", get("CONFIRM")),
        ("BOOTSTRAP_RELEASE_STAGE", s["BOOTSTRAP_RELEASE_STAGE"]),
        ("DAYS", get("DAYS")),
        ("RECOVERY_POINT", get("RECOVERY_POINT")),
        ("RESTORE_JOB", get("RESTORE_JOB")),
        ("POINT_IN_TIME", get("POINT_IN_TIME")),
        ("FROM_PITR", get("FROM_PITR")),
        ("RESTORE_EXECUTION", get("RESTORE_EXECUTION")),
        ("INVOCATION_LOG_RETENTION_DAYS", s["INVOCATION_LOG_RETENTION_DAYS"]),
        ("KEY_ADMIN_PRINCIPALS", s["KEY_ADMIN_PRINCIPALS"]),
        ("PIPELINE_PRINCIPALS", s["PIPELINE_PRINCIPALS"]),
        ("BACKUP_ADMIN_PRINCIPALS", s["BACKUP_ADMIN_PRINCIPALS"]),
        ("RESTORE_PRINCIPALS", s["RESTORE_PRINCIPALS"]),
        ("SEPARATION_PROFILES", s["SEPARATION_PROFILES"]),
        ("DEVELOPER_PRINCIPALS", s["DEVELOPER_PRINCIPALS"]),
        ("GW_OPERATOR_PRINCIPALS", s["GW_OPERATOR_PRINCIPALS"]),
        ("AUDITOR_PRINCIPALS", s["AUDITOR_PRINCIPALS"]),
        ("ERASER_PRINCIPALS", s["ERASER_PRINCIPALS"]),
        ("TESTER_PRINCIPALS", s["TESTER_PRINCIPALS"]),
        ("KIND", get("KIND")),
    ]
    options = docker_base(host)
    for name, value in env:
        options += ["-e", f"{name}={value}"]
    return options + [
        "-v",
        f"{host.home}/.aws:{CONTAINER_HOME}/.aws:ro",
        "-v",
        f"{host.home}/.aws/sso/cache:{CONTAINER_HOME}/.aws/sso/cache",
    ]


@dataclass(frozen=True)
class Aws:
    """An AWS target: its scope, its command, whether it reads standard input (a prompt, or a
    value piped to make without a terminal), the repository paths it writes, and the logins it
    refreshes first (USER means the USER of the command line)."""

    scope: str
    command: tuple[str, ...] = ()
    tty: bool = False
    writable: tuple[str, ...] = ()
    tokens: bool = False
    refresh: tuple[str, ...] = ()


# The record of an acceptance run is committed (docs/evidence); the JUnit report quotes the
# messages of failed assertions, which can hold an ARN with the account ID, and stays in results/.
ACCEPTANCE_WRITES = ("docs/evidence", "results")
# Target: the name of its record and the marker expression that selects its tests.
ACCEPTANCE = {
    "test-env": ("environment", "not erasure and not account"),
    "test-erasure": ("erasure", "erasure"),
    "test-account": ("account", "account"),
}


def acceptance_command(target: str, paid: bool) -> list[str]:
    name, markers = ACCEPTANCE[target]
    if not paid:
        markers += " and not paid"
    # The repository is mounted read-only: no cache, and no hypothesis plugin, which the
    # acceptance tests do not use and which warns that it cannot write its examples.
    return [
        "pytest",
        "-p",
        "no:cacheprovider",
        "-p",
        "no:hypothesispytest",
        "-v",
        "acceptance",
        "-m",
        markers,
        f"--evidence=docs/evidence/{name}-tests.json",
        f"--junitxml=results/{name}-tests.xml",
    ]


AWS = {
    # Commands built in aws_spec: whoami and the acceptance tests; mcp, run and run-direct get
    # their variables there.
    "whoami": Aws("env"),
    "model-route": Aws("env", tuple(_module("model_route"))),
    "preflight": Aws("account", tuple(_module("bootstrap", "preflight")), writable=("state",)),
    "bootstrap": Aws("account", tuple(_module("bootstrap", "bootstrap"))),
    "account-observability": Aws("account", tuple(_module("account_observability", "apply"))),
    "observability": Aws("env", tuple(_module("observability"))),
    "status": Aws("env", tuple(_module("report", "status"))),
    "logs": Aws("env", tuple(_module("report", "logs"))),
    "audit-record": Aws("env", tuple(_module("report", "audit-record"))),
    "backups": Aws("env", tuple(_module("report", "backups"))),
    "key-use": Aws("env", tuple(_module("report", "key-use"))),
    "unbootstrap": Aws("account", tuple(_module("bootstrap", "unbootstrap")), tty=True),
    "deploy": Aws("env", tuple(_module("deploy")), tty=True),
    "keys": Aws("env", tuple(_module("keys", "deploy")), tty=True),
    "keys-destroy": Aws("env", tuple(_module("keys", "destroy")), tty=True),
    "backup": Aws("env", tuple(_module("backup", "deploy")), tty=True),
    "backup-now": Aws("env", tuple(_module("backup", "now"))),
    "backup-destroy": Aws("env", tuple(_module("backup", "destroy")), tty=True),
    "restore": Aws("env", tuple(_module("restore"))),
    # The passwords go to a file under state/ (scripts/users.py), never to the screen or a log.
    "users": Aws("env", tuple(_module("users")), writable=("state",)),
    "erase": Aws("env", tuple(_module("erase")), tty=True),
    "erase-replay": Aws("env", tuple(_module("erase", "replay"))),
    "smoke-interceptor": Aws("env", tuple(_module("smoke_interceptor"))),
    "verify-regex-engines": Aws(
        "env", tuple(_module("verify_regex_engines")), writable=("results",)
    ),
    "destroy": Aws("env", tuple(_module("destroy")), tty=True),
    "import-plan": Aws("env", tuple(_module("adopt", "plan")), writable=("state",)),
    "import": Aws("env", tuple(_module("adopt", "apply")), tty=True),
    # The acceptance tests (acceptance/); their commands are built in aws_spec.
    "test-env": Aws("env", writable=ACCEPTANCE_WRITES, tokens=True, refresh=("adjuster", "intern")),
    "test-erasure": Aws("env", writable=ACCEPTANCE_WRITES),
    "test-account": Aws("account", writable=ACCEPTANCE_WRITES),
    "verify-destroyed": Aws("env", tuple(_module("verify_clean", "destroyed"))),
    "verify-unbootstrapped": Aws("account", tuple(_module("verify_clean", "unbootstrapped"))),
    "refresh-login": Aws("env", refresh=("USER",)),
    "probe-patterns": Aws("env", tuple(_module("probe_patterns")), writable=("docs/evidence",)),
    "probe-mcp-protocol": Aws(
        "env", tuple(_module("probe_mcp_protocol")), writable=("docs/evidence",)
    ),
    "probe-guardrail-checks": Aws(
        "env", tuple(_module("probe_guardrail_checks")), writable=("docs/evidence",)
    ),
    "eval-detector": Aws(
        "env", tuple(_eval_module("eval_detector")), writable=("docs/evidence", "results")
    ),
    "eval-agent": Aws(
        "env",
        tuple(_eval_module("eval_agent")),
        writable=("docs/evidence", "results"),
        tokens=True,
        refresh=("adjuster",),
    ),
    "measure-token-arguments": Aws(
        "env", tuple(_eval_module("measure_token_arguments")), writable=("docs/evidence",)
    ),
    "measure-latency": Aws(
        "env",
        tuple(_module("measure_latency")),
        writable=("docs/evidence",),
        tokens=True,
        refresh=("adjuster",),
    ),
    "verify-client-id": Aws(
        "env",
        tuple(_module("verify_client_id")),
        tty=True,
        writable=("results",),
        tokens=True,
        refresh=("adjuster",),
    ),
    "verify-policy-order": Aws(
        "env",
        tuple(_module("verify_policy_order")),
        tty=True,
        writable=("results",),
        tokens=True,
        refresh=("adjuster",),
    ),
    "mcp": Aws("env", tuple(_module("mcp_call"))),
    "run": Aws("env", tuple(_module("run")), writable=("results",), tokens=True),
    "run-direct": Aws("env", tuple(_module("run")), writable=("results",), tokens=True),
    # Waits for the browser's redirect to localhost:8976, published on the loopback address only.
    "login": Aws("env", tty=True),
}

TARGETS = frozenset(LOCAL) | frozenset(AWS)
# The targets that need the roles, the log group or the settings of the checks, which the prod
# release stage does not have (infra/naming.py, Names.checks): the tester role (the exchange
# client's secret), the probe role and its log group, the scripted model, the policy variants,
# resources created for a measurement, or the vault entries a scripted question creates.
TEST_TARGETS = frozenset(
    {
        "test-env",
        "test-erasure",
        "eval-agent",
        "eval-detector",
        "measure-token-arguments",
        "probe-patterns",
        "probe-mcp-protocol",
        "probe-guardrail-checks",
        "verify-regex-engines",
        "verify-client-id",
        "verify-policy-order",
        "mcp",
        "run",
        "run-direct",
    }
)


def _require_separate_principals(s: Settings, names: list[str]) -> None:
    """One pattern in the lists of two account roles gives one identity both duties. Compared
    as text: two different patterns that match the same identity are found by make
    test-account."""
    owner: dict[str, str] = {}
    for name in names:
        for pattern in {p.strip() for p in s[name].split(",") if p.strip()}:
            if pattern in owner:
                raise ConfigError(
                    f"{owner[pattern]} and {name} in [account.{s.account}] of local.toml both "
                    f"name {pattern}: on an account in the prod release stage each account "
                    "role has its own principals"
                )
            owner[pattern] = name


def _require_minutes(request: Request) -> None:
    since = request.get("SINCE")
    if since and (not since.isdigit() or int(since) < 1):
        raise ConfigError("SINCE must be a positive number of minutes, e.g. SINCE=60")


def _validate(target: str, request: Request, data: dict[str, Any], s: Settings) -> None:
    """The checks of the target beyond its scope's, in the Makefile's order."""
    user = request.get("USER")
    if s["BOOTSTRAP_RELEASE_STAGE"] == "prod":
        if target in TEST_TARGETS:
            raise ConfigError(
                f"'{target}' needs the test release stage: [account.{s.account}] of local.toml "
                "is prod, which has no roles of the checks (docs/operations.md, Release stage)"
            )
        if target == "deploy" and s["SCRIPTED_MODEL"] not in ("", "0"):
            raise ConfigError(
                f"SCRIPTED_MODEL: no scripted model in the prod release stage "
                f"([account.{s.account}] of local.toml)"
            )
    if target == "bootstrap":
        if s["BOOTSTRAP_RELEASE_STAGE"] not in ("test", "prod"):
            raise ConfigError(
                f"BOOTSTRAP_RELEASE_STAGE in [account.{s.account}] of local.toml must be test "
                "or prod"
            )
        names = [
            "KEY_ADMIN_PRINCIPALS",
            "PIPELINE_PRINCIPALS",
            "BACKUP_ADMIN_PRINCIPALS",
            "RESTORE_PRINCIPALS",
        ]
        for name in names:
            if not s[name]:
                raise ConfigError(
                    f"{name} is missing in [account.{s.account}] of local.toml: the principals "
                    "the role trusts (local.toml.example)"
                )
        if s["BOOTSTRAP_RELEASE_STAGE"] == "prod":
            _require_separate_principals(s, names)
    elif target == "logs":
        if request.get("GROUP") not in LOG_GROUPS:
            raise ConfigError(f"GROUP must be one of {', '.join(LOG_GROUPS)}")
        filters = [v for v in ("PATTERN", "DIRECTION", "ERRORS") if request.get(v)]
        if len(filters) > 1:
            raise ConfigError(f"give one of PATTERN, DIRECTION and ERRORS, not {len(filters)}")
        _require_minutes(request)
    elif target == "audit-record":
        record = request.get("RECORD")
        if not record or not all(c.isascii() and (c.isalnum() or c == "-") for c in record):
            raise ConfigError(
                "RECORD is required for 'audit-record': a record identifier of letters, digits "
                f"and hyphens, e.g. make audit-record ENV={s.env} RECORD=CLM-1001"
            )
    elif target == "key-use":
        _require_minutes(request)
    elif target == "login" and not user:
        raise ConfigError(
            f"USER is required for 'login', e.g. make login ENV={s.env} USER=adjuster"
        )
    elif target == "mcp":
        if not user:
            raise ConfigError(
                f"USER is required for 'mcp', e.g. make mcp ENV={s.env} USER=adjuster "
                "TOKEN=exchanged TOOL=Claims___get_claim"
            )
        if request.get("TOKEN") not in ("exchanged", "login", "none"):
            raise ConfigError("TOKEN must be exchanged, login or none")
        if not request.get("TOOL"):
            raise ConfigError("TOOL is required for 'mcp', e.g. TOOL=Claims___get_claim")
    elif target == "run":
        if not user:
            raise ConfigError(
                f"USER is required for 'run', e.g. make run ENV={s.env} USER=adjuster MODE=scripted"
            )
        if request.get("MODE") not in ("scripted", "model"):
            raise ConfigError("MODE must be scripted or model")
    elif target == "eval-agent" and "PILOT" in request.cli:
        if not request.get("PILOT").isdigit() or int(request.get("PILOT")) < 1:
            raise ConfigError("PILOT must be a positive number of samples, e.g. PILOT=20")
    elif target == "test-env" and "PAID" in request.cli and request.get("PAID") not in ("0", "1"):
        raise ConfigError("PAID must be 0 (no call to the model) or 1")
    elif target in ("run-direct", "refresh-login") and not user:
        # refresh-login took an empty USER before and failed in scripts/auth.py.
        raise ConfigError(
            f"USER is required for '{target}', e.g. make {target} ENV={s.env} USER=adjuster"
        )


def aws_spec(
    target: str, host: Host, request: Request, data: dict[str, Any]
) -> tuple[Spec, Settings]:
    t = AWS[target]
    s = resolve(request, data, profile_var(target))
    (require_account if t.scope == "account" else require_env)(request, data, s)
    _validate(target, request, data, s)
    user = request.get("USER")
    refresh = [user if u == "USER" else u for u in t.refresh]
    extra_env: list[str] = []
    tokens = t.tokens
    command = list(t.command)
    if target == "whoami":
        # The settings in effect, and a check that the profile is in the environment's account.
        command = [
            "python",
            "-c",
            "import sys, boto3\n"
            "expected, account, profile = sys.argv[1:]\n"
            "if boto3.client('sts').get_caller_identity()['Account'] != expected:\n"
            "    sys.exit(f'error: profile {profile} is not in {account}; nothing done')\n"
            "print(f'account check: the profile is in {account}')",
            s["ACCOUNT_ID"],
            s.account,
            s.profile,
        ]
    elif target == "mcp":
        extra_env = [
            f"MCP_USER={user}",
            f"TOKEN={request.get('TOKEN')}",
            f"TOOL={request.get('TOOL')}",
            f"ARGS={request.get('ARGS')}",
        ]
        tokens = True
        if request.get("TOKEN") != "none":
            refresh = [user]
    elif target in ("run", "run-direct"):
        mode, direct = (request.get("MODE"), "0") if target == "run" else ("scripted", "1")
        extra_env = [f"RUN_USER={user}", f"MODE={mode}", f"DIRECT={direct}"]
        for name in ("PROMPT", "SESSION"):
            if name in request.cli:
                extra_env.append(f"{name}={request.get(name)}")
        refresh = [user]
    elif target == "eval-agent" and "PILOT" in request.cli:
        extra_env = [f"PILOT={request.get('PILOT')}"]
    elif target in REPORT_VARS:
        extra_env = [
            f"{name}={request.get(name)}" for name in REPORT_VARS[target] if name in request.cli
        ]
    elif target in ACCEPTANCE:
        command = acceptance_command(target, paid=request.get("PAID") != "0")
        if target == "test-env":
            # The test of the rule on key changes repeats a key's policy as its administrator.
            extra_env = [f"KEY_ADMIN_PROFILE={s['KEY_ADMIN_PROFILE']}"]
    options = aws_docker(host, s, request)
    options += _tty(host, reads_stdin=t.tty)
    if target == "login":
        options += ["-p", f"127.0.0.1:{LOGIN_PORT}:{LOGIN_PORT}"]
    for value in extra_env:
        options += ["-e", value]
    if tokens:
        options += _tokens_ro(host)
    if refresh or target == "login":
        options += _tokens_rw(host)
    options += _repo(host, *t.writable)
    exec_options = []
    if target == "whoami":
        exec_options += [
            "--say",
            f"ENV={s.env} ACCOUNT={s.account} PROFILE={s.profile} REGION={s['REGION']} "
            "LOGIN_SUFFIX=<set>",
        ]
    exec_options.append("--session")
    for name in refresh:
        exec_options += ["--refresh", name]
    if target == "login":
        exec_options += ["--login", user]
    return Spec(options, [command] if command else [], exec_options), s


def exec_command(target: str, spec: Spec) -> list[str]:
    command = ["python", "-m", "ops", "exec", target, *spec.exec_options]
    for index, step in enumerate(spec.steps):
        command += ["--" if index == 0 else THEN, *step]
    return command


def plan(
    target: str, host: Host, request: Request, data: dict[str, Any]
) -> tuple[list[str], Settings]:
    """The arguments of ``docker`` for the target, and the settings (empty for local targets)."""
    if target in LOCAL:
        spec = local_spec(target, host)
        settings = Settings(target, "", "", "", {})
    elif target in AWS:
        spec, settings = aws_spec(target, host, request, data)
    else:
        raise ConfigError(f"unknown target '{target}'")
    # Every target writes its log under logs/ (ops/run.py), the only mount added to its own.
    options = [*spec.options, "-v", f"{host.repo}/logs:/work/logs"]
    return [*options, host.image, *exec_command(target, spec)], settings
