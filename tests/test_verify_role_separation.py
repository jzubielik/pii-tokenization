from scripts.verify_role_separation import evaluate, identity_arn, trusted_by

BASE = "arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/us-east-2/AWSReservedSSO_"
KEYS = BASE + "PiiKeyAdmin_0123456789abcdef"
DEPLOY = BASE + "PiiDeploy_0123456789abcdef"
ADMIN = BASE + "AdministratorAccess_0123456789abcdef"
TRUSTED = {
    "pii-token-key-admin": [
        "arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/*/"
        "AWSReservedSSO_PiiKeyAdmin_????????????????"
    ],
    "pii-token-pipeline-sso": [
        "arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/*/"
        "AWSReservedSSO_PiiDeploy_????????????????"
    ],
}
IDENTITIES = {"keys": KEYS, "deploy": DEPLOY, "admin": ADMIN}


def as_trusted(profile: str, role: str) -> str:
    return "allowed" if trusted_by(IDENTITIES[profile], TRUSTED[role]) else "denied"


def test_a_pattern_trusts_the_permission_set_in_any_region_and_no_other():
    [pattern] = TRUSTED["pii-token-key-admin"]
    assert trusted_by(KEYS, [pattern])
    assert not trusted_by(DEPLOY, [pattern])
    assert not trusted_by(KEYS.replace("PiiKeyAdmin", "PiiKeyAdminX"), [pattern])


def test_the_identity_of_an_assumed_role_is_the_role_with_its_path():
    caller = "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_PiiDeploy_0123456789abcdef/me"
    assert identity_arn(caller, {"AWSReservedSSO_PiiDeploy_0123456789abcdef": DEPLOY}.get) == DEPLOY
    user = "arn:aws:iam::123456789012:user/ops"
    assert identity_arn(user, lambda role: "unused") == user


def test_separated_duties_have_no_problem():
    rows, problems = evaluate(IDENTITIES, TRUSTED, as_trusted)
    assert problems == []
    assert len(rows) == 6
    assert [r["actual"] for r in rows if r["profile"] == "admin"] == ["denied", "denied"]


def test_an_identity_let_in_where_its_list_does_not_name_it_is_a_problem():
    _, problems = evaluate(IDENTITIES, TRUSTED, lambda profile, role: "allowed")
    assert "deploy on pii-token-key-admin: allowed, expected denied" in problems
    assert "admin on pii-token-pipeline-sso: allowed, expected denied" in problems


def test_one_identity_on_every_list_is_reported_as_no_separation():
    same = {role: [ADMIN] for role in TRUSTED}
    _, problems = evaluate({"admin": ADMIN}, same, lambda profile, role: "allowed")
    assert problems == [
        "admin is let into pii-token-key-admin, pii-token-pipeline-sso: "
        "the duties are not separated"
    ]


def test_a_listed_identity_without_the_permission_and_a_role_nobody_enters_are_problems():
    _, problems = evaluate(IDENTITIES, TRUSTED, lambda profile, role: "denied")
    assert "keys on pii-token-key-admin: denied, expected allowed" in problems
    assert "pii-token-key-admin lets in none of the identities tried" in problems
