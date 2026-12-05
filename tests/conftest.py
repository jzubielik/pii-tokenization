import pytest

# A test environment: the values only have to pass the naming rules.
TEST_CONTEXT = {
    "env": "test",
    "account": "123456789012",
    "region": "us-east-1",
    "loginSuffix": "0a1b2c3d",
}


@pytest.fixture(scope="session")
def test_context() -> dict:
    return dict(TEST_CONTEXT)
