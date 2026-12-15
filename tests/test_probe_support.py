import json
from pathlib import Path

import pytest

from infra.naming import PROBE_COMPONENTS, Names
from scripts import probe_support
from scripts.probe_support import Cleanup, write_evidence


def test_cleanup_deletes_in_reverse_order_of_creation():
    deleted = []
    with Cleanup() as cleanup:
        for what in ("role", "gateway", "target"):
            cleanup.add(what, lambda what=what: deleted.append(what))
    assert deleted == ["target", "gateway", "role"]


def test_a_failed_deletion_does_not_stop_the_others_and_fails_the_probe(capsys):
    deleted = []

    def refuse():
        raise RuntimeError("conflict")

    with pytest.raises(SystemExit) as raised, Cleanup() as cleanup:
        cleanup.add("role", lambda: deleted.append("role"))
        cleanup.add("gateway", refuse)
        cleanup.add("target", lambda: deleted.append("target"))
    assert raised.value.code == 1
    assert deleted == ["target", "role"]
    err = capsys.readouterr().err
    assert "not deleted: gateway: conflict" in err
    assert "make verify-destroyed" in err


def test_the_probe_error_is_raised_after_every_deletion_was_tried():
    deleted = []
    with pytest.raises(ValueError, match="step failed"), Cleanup() as cleanup:
        cleanup.add("role", lambda: deleted.append("role"))
        cleanup.add("gateway", lambda: (_ for _ in ()).throw(RuntimeError("conflict")))
        raise ValueError("step failed")
    assert deleted == ["role"]


def test_evidence_names_the_probe_time_and_region_and_hides_the_account(monkeypatch, tmp_path):
    monkeypatch.setattr(probe_support, "EVIDENCE", tmp_path / "evidence")
    record = {"role": "arn:aws:iam::123456789012:role/pii-token/x", "text": "Zoë"}
    path = write_evidence("mcp-protocol-probe", record, "123456789012", "us-east-2")
    assert path == tmp_path / "evidence" / "mcp-protocol-probe.json"
    text = path.read_text()
    assert "123456789012" not in text and "Zoë" in text
    document = json.loads(text)
    assert document["probe"] == "mcp-protocol-probe" and document["region"] == "us-east-2"
    assert document["time"].endswith("+00:00")
    assert document["role"] == "arn:aws:iam::<account>:role/pii-token/x"


@pytest.mark.parametrize("component", PROBE_COMPONENTS)
def test_a_probe_resource_belongs_to_its_environment_only(component):
    dev, prod = Names("dev", "", "", ""), Names("prod", "", "", "")
    assert dev.owns(f"pii-token-dev-{component}")
    assert not prod.owns(f"pii-token-dev-{component}")


def test_the_probes_name_their_resources_with_the_probe_components():
    from scripts import probe_mcp_protocol, probe_patterns

    mcp = (probe_mcp_protocol.__doc__ or "") + Path(probe_mcp_protocol.__file__).read_text()
    patterns = Path(probe_patterns.__file__).read_text()
    assert 'f"{PREFIX}-{env}-mcp-probe"' in mcp and "mcp-probe" in PROBE_COMPONENTS
    assert 'f"{PREFIX}-{env}-pattern-probe"' in patterns
    assert {"pattern-probe-candidate", "pattern-probe-control"} <= set(PROBE_COMPONENTS)
    assert "Path=ROLE_PATH" in mcp


def test_the_pattern_probe_compares_with_the_national_id_pattern_among_several():
    from scripts.probe_patterns import python_matches

    assert python_matches("id 12345678903, phone 22 100 20 34") == ["12345678903"]
