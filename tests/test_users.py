import string

from scripts.users import CLASSES, LENGTH, USERS, ensure_user, password


class Exists(Exception):
    pass


class FakeCognito:
    class exceptions:
        UsernameExistsException = Exists

    def __init__(self, existing=()):
        self.existing = set(existing)
        self.calls = []

    def admin_create_user(self, **kw):
        if kw["Username"] in self.existing:
            raise Exists
        self.calls.append(("create", kw))

    def admin_set_user_password(self, **kw):
        self.calls.append(("password", kw))

    def admin_add_user_to_group(self, **kw):
        self.calls.append(("group", kw))


def test_password_meets_the_default_policy():
    for _ in range(50):
        p = password()
        assert len(p) == LENGTH
        assert all(any(ch in c for ch in p) for c in CLASSES)
        assert not any(ch in string.whitespace for ch in p)


def test_new_user_gets_a_permanent_password_and_no_message():
    cognito = FakeCognito()
    state, secret = ensure_user(cognito, "pool", "adjuster", USERS["adjuster"])
    assert state == "created"
    create, pw, group = cognito.calls
    assert create[1]["MessageAction"] == "SUPPRESS"
    assert pw[1]["Permanent"] is True and pw[1]["Password"] == secret
    assert group[1]["GroupName"] == USERS["adjuster"]


def test_existing_user_gets_a_new_password_and_intern_no_group():
    cognito = FakeCognito(existing={"intern"})
    state, _ = ensure_user(cognito, "pool", "intern", USERS["intern"])
    assert state == "password reset"
    assert [c[0] for c in cognito.calls] == ["password"]
