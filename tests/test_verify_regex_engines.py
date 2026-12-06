from scripts.verify_regex_engines import MARK, split_probe


def test_split_probe_with_plain_separator():
    message = f"{MARK} nonce acct 12-34 x"
    assert split_probe(message, "nonce", {"acct"}) == ("acct", "12-34 x")


def test_split_probe_with_masked_separator():
    message = f"{MARK} nonce valid************ ok"
    assert split_probe(message, "nonce", {"valid"}) == ("valid", "*********** ok")


def test_split_probe_prefers_longest_id():
    message = f"{MARK} nonce valid_long text"
    assert split_probe(message, "nonce", {"valid", "valid_long"}) == ("valid_long", "text")
