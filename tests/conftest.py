import json
import shutil
import tempfile
from pathlib import Path

import pytest

# A test environment: the values only have to pass the naming rules. The model route has the
# geographic-profile shape, the stricter of the two (scripts/model_route.py).
PROFILE_ARN = "arn:aws:bedrock:us-east-2:123456789012:inference-profile/us.test-model"
TEST_CONTEXT = {
    "env": "test",
    "account": "123456789012",
    "region": "us-east-2",
    "loginSuffix": "0a1b2c3d",
    "releaseStage": "test",
    "readerPrincipals": json.dumps(
        {
            "developer": ["arn:aws:iam::123456789012:role/team/developers-*"],
            "gw-operator": ["arn:aws:iam::123456789012:role/team/operators"],
            "auditor": [
                "arn:aws:iam::123456789012:role/team/auditor",
                "arn:aws:iam::123456789012:user/audit",
            ],
            "eraser": ["arn:aws:iam::123456789012:role/team/privacy"],
            "tester": ["arn:aws:iam::123456789012:role/team/testers"],
            "probe": ["arn:aws:iam::123456789012:role/team/testers"],
        }
    ),
    "modelRoute": json.dumps(
        {
            "modelId": "us.test-model",
            "profileArn": PROFILE_ARN,
            "modelArns": [
                f"arn:aws:bedrock:{region}::foundation-model/test-model"
                for region in ("us-east-1", "us-east-2", "us-west-2")
            ],
        }
    ),
}


@pytest.fixture(scope="session")
def test_context() -> dict:
    return dict(TEST_CONTEXT)


@pytest.fixture(scope="module", autouse=True)
def remove_synthesized_assemblies():
    """An App without outdir synthesizes into a new temporary directory and leaves it, with a copy
    of every asset; the directories a module adds are removed when it ends. The variable CDK_OUTDIR
    cannot be used: the jsii kernel reads the environment once, when it starts."""
    tmp = Path(tempfile.gettempdir())
    before = set(tmp.glob("cdk.out*"))
    yield
    for path in set(tmp.glob("cdk.out*")) - before:
        shutil.rmtree(path, ignore_errors=True)
