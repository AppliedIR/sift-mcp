"""record_finding names a finding-level audit_id that no audit log of the case
holds, and an untyped prefetch file name is typed file:name, not domain-name.

Through CaseManager.record_finding on a synthetic case in tmp_path (the path
the record_finding MCP tool calls). Failing-first rows are named test_red_*;
controls test_ctl_*.
"""

import json

import pytest
import yaml as _yaml
from forensic_mcp.audit import AuditWriter
from forensic_mcp.case.manager import CaseManager, _detect_ioc_type

UNKNOWN_ID = "sift-tester-20991231-999"  # well-formed, in no audit log
KNOWN_ID = "sift-tester-20260225-001"


@pytest.fixture
def manager(tmp_path, monkeypatch):
    monkeypatch.setenv("VHIR_CASES_DIR", str(tmp_path))
    monkeypatch.setenv("VHIR_EXAMINER", "tester")
    monkeypatch.delenv("VHIR_CASE_DIR", raising=False)
    monkeypatch.delenv("VHIR_AUDIT_DIR", raising=False)
    monkeypatch.setattr("pathlib.Path.home", staticmethod(lambda: tmp_path))
    import forensic_mcp.case.manager as _mgr

    monkeypatch.setattr(_mgr, "_ACTIVE_CASE_FILE", tmp_path / ".vhir" / "active_case")
    return CaseManager()


@pytest.fixture
def case(manager, tmp_path, monkeypatch):
    case_id = "INC-2026-1202000000"
    d = tmp_path / case_id
    d.mkdir()
    for sub in ("evidence", "extractions", "reports", "audit"):
        (d / sub).mkdir()
    (d / "CASE.yaml").write_text(
        _yaml.dump({"case_id": case_id, "name": "T", "status": "open",
                    "examiner": "tester", "created": "2026-12-02T00:00:00+00:00"})
    )  # fmt: skip
    for f, body in (("findings.json", "[]"), ("timeline.json", "[]"),
                    ("todos.json", "[]"), ("evidence.json", '{"files": []}')):  # fmt: skip
        (d / f).write_text(body)
    (d / "audit" / "sift-mcp.jsonl").write_text(
        json.dumps({"audit_id": KNOWN_ID, "tool": "run_command"}) + "\n"
    )
    manager._active_case_id = case_id
    manager._active_case_path = d
    monkeypatch.setenv("VHIR_CASE_DIR", str(d))
    monkeypatch.setenv("VHIR_ACTIVE_CASE", case_id)
    return d


@pytest.fixture
def audit(monkeypatch):
    monkeypatch.setenv("VHIR_EXAMINER", "tester")
    return AuditWriter(mcp_name="forensic-mcp")


def _finding(**kw):
    base = {
        "title": "t", "observation": "o", "interpretation": "i",
        "confidence": "MEDIUM", "confidence_justification": "j", "type": "finding",
        "challenged": {"outcome": "not_challenged", "reason": "probe"},
    }  # fmt: skip
    base.update(kw)
    return base


CMDS = [{"command": "strings x", "output_excerpt": "abc", "purpose": "probe"}]


# --- an unresolved finding-level audit_id is named --------------------------


def test_red_c14_5_unknown_finding_level_id_is_named(manager, case, audit):
    """A finding-level audit_id in no audit log, beside one that resolves."""
    r = manager.record_finding(
        _finding(audit_ids=[UNKNOWN_ID]), supporting_commands=CMDS, audit=audit
    )
    assert r["status"] == "STAGED", r
    stored = json.loads((case / "findings.json").read_text())[0]["audit_ids"]
    assert UNKNOWN_ID in stored  # stored with the finding
    assert UNKNOWN_ID in r.get("warning", ""), f"no warning names it: {r!r}"


def test_red_c14_5_unknown_beside_mcp_id_is_named(manager, case):
    r = manager.record_finding(_finding(audit_ids=[KNOWN_ID, UNKNOWN_ID]))
    assert r["status"] == "STAGED", r
    assert UNKNOWN_ID in r.get("warning", ""), f"no warning names it: {r!r}"


def test_ctl_c14_5_resolving_ids_get_no_such_warning(manager, case):
    r = manager.record_finding(_finding(audit_ids=[KNOWN_ID]))
    assert r["status"] == "STAGED", r
    assert KNOWN_ID not in r.get("warning", "")


def test_ctl_c14_5_all_unknown_still_rejected(manager, case):
    r = manager.record_finding(_finding(audit_ids=[UNKNOWN_ID]))
    assert r["status"] == "REJECTED"


# --- a prefetch file name is a file name ------------------------------------

PREFETCH = [
    "EVIL.EXE-1A2B3C4D.pf",
    "CMD.EXE-0BD30981.pf",
    "svchost.exe-3530f672.pf",
    # Windows cuts the exe's name at 29 characters, here losing its .EXE (a
    # real name, from Eric Zimmerman's prefetch test corpus): exactly 29
    "DCODEDCODEDCODEDCODEDCODEDCOD-9054DA3F.pf",
    # libscca's own examples: a boot trace with no extension, and an
    # Op- (application launch) name with a second hex field
    "NTOSBOOT-B00DFAAD.pf",
    "Op-EXPLORER.EXE-A80E4F97-000000F5.pf",
]


@pytest.mark.parametrize("value", PREFETCH)
def test_red_c14_7_prefetch_name_is_file_name(value):
    assert _detect_ioc_type(value) == ("file:name", "host")


def test_red_c14_7_prefetch_through_record_finding(manager, case):
    r = manager.record_finding(
        _finding(audit_ids=[KNOWN_ID], iocs=["EVIL.EXE-1A2B3C4D.pf"])
    )
    assert r["status"] == "STAGED", r
    iocs = json.loads((case / "iocs.json").read_text())
    recs = iocs if isinstance(iocs, list) else iocs.get("iocs", [])
    got = {x["value"]: x["type"] for x in recs}
    assert got.get("EVIL.EXE-1A2B3C4D.pf") == "file:name", got


@pytest.mark.parametrize(
    "value,want",
    [
        ("evil.exe", ("file:name", "host")),
        ("x.bin", ("file:name", "host")),
        ("tahiti-news.pf", ("domain-name", "network")),  # a .pf domain stays one
        ("x.com", ("domain-name", "network")),
        ("update.evil-cdn.net", ("domain-name", "network")),
        # a command line naming a prefetch file stays one (as at base)
        ("tool.exe EVIL.EXE-1A2B3C4D.pf", ("process:command-line", "system")),
        # a spaced name is a file name, as at base (the generic file-name rule)
        ("MY APP.EXE-1A2B3C4D.pf", ("file:name", "host")),
        ("evil-1a2b3c4d.com", ("domain-name", "network")),  # not .pf: a domain
        # not Windows' form, so not the prefetch class (the domain rule takes
        # them): a 30-character name (the 29 one is in PREFETCH), and a hash of
        # 7 hex digits, or with a non-hex one
        ("DCODEDCODEDCODEDCODEDCODEDCODE-9054DA3F.pf", ("domain-name", "network")),
        ("EVIL.EXE-1A2B3C4.pf", ("domain-name", "network")),
        ("EVIL.EXE-1A2B3C4G.pf", ("domain-name", "network")),
    ],
)
def test_ctl_c14_7_neighbours_unchanged(value, want):
    assert _detect_ioc_type(value) == want
