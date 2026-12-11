import os
import subprocess

import pytest

from infra.app import build, feature_flags
from ops.plan import FLAGS_CHECK, FLAGS_RECOMMENDED


def test_cdk_json_sets_the_feature_flags():
    assert feature_flags()["@aws-cdk/aws-iam:minimizePolicies"] is True


def test_an_app_built_in_a_test_carries_every_flag_of_cdk_json(test_context):
    app = build(test_context)
    for flag, value in feature_flags().items():
        assert app.node.try_get_context(flag) == value


def test_the_command_line_context_overrides_cdk_json(test_context):
    flag = "@aws-cdk/aws-iam:minimizePolicies"
    assert build({**test_context, flag: False}).node.try_get_context(flag) is False


def _check(tmp_path, report: str) -> subprocess.CompletedProcess:
    cdk = tmp_path / "cdk"
    cdk.write_text(f"#!/bin/sh\ncat <<'EOF'\n{report}\nEOF\n")
    cdk.chmod(0o755)
    env = {**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"}
    # The command is the plan's own constant; only cdk is replaced, by the stub above.
    return subprocess.run(  # noqa: S603
        ["/bin/sh", "-c", FLAGS_CHECK], env=env, capture_output=True, text=True, timeout=10
    )


def test_the_flags_check_passes_when_every_flag_is_at_its_recommended_value(tmp_path):
    result = _check(tmp_path, f"Unconfigured feature flags\n\n✅ {FLAGS_RECOMMENDED}")
    assert result.returncode == 0
    assert result.stdout == ""


@pytest.mark.parametrize(
    "report",
    [
        "Unconfigured feature flags\n│ @aws-cdk/aws-iam:minimizePolicies │ true │ <unset> │",
        "",
    ],
)
def test_the_flags_check_fails_and_prints_the_report_otherwise(tmp_path, report):
    result = _check(tmp_path, report)
    assert result.returncode == 1
    assert result.stdout.strip() == report.strip()
