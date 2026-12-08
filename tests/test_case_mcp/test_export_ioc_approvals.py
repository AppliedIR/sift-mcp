"""case-mcp's export_bundle marks an exported APPROVED IOC record as it does a
finding or an event: `approval_verification` is vhir's own verdict, an IOC
altered after approval is named in the warning, and the audit summary counts
the IOCs exported."""

from __future__ import annotations

import json

import case_mcp.server as cms
import pytest
from sift_common.approvals import mark_approvals
from vhir_signing import sign_approved

ALTERED = "ALTERED_AFTER_APPROVAL"


def _finding(fid):
    return {
        "id": fid,
        "title": f"title {fid}",
        "observation": "seen in 4688",
        "interpretation": "lateral movement",
        "confidence": "HIGH",
        "status": "APPROVED",
        "iocs": ["10.0.0.1", "10.0.0.2"],
    }


def _ioc(n, value, status="APPROVED"):
    return {
        "id": f"IOC-tester-00{n}",
        "value": value,
        "type": "ipv4-addr",
        "status": status,
        "source_findings": ["F-tester-001"],
    }


@pytest.fixture
def case(tmp_path, monkeypatch):
    """F1 and IOC1-IOC2 approved and signed, IOC2 then altered by hand; IOC3 a
    draft."""
    d = tmp_path / "cases" / "INC-IOC"
    (d / "audit").mkdir(parents=True)
    (d / "CASE.yaml").write_text("case_id: INC-IOC\n")
    (d / "timeline.json").write_text("[]")
    (d / "findings.json").write_text(json.dumps([_finding("F-tester-001")]))
    records = [_ioc(1, "10.0.0.1"), _ioc(2, "10.0.0.2"), _ioc(3, "10.0.0.3", "DRAFT")]
    (d / "iocs.json").write_text(json.dumps(records))
    pointer = tmp_path / "active_case"
    pointer.write_text(str(d))
    monkeypatch.setenv("VHIR_CASE_DIR", str(d))
    monkeypatch.setattr(cms, "_ACTIVE_CASE_FILE", pointer)
    sign_approved(d)
    records = json.loads((d / "iocs.json").read_text())
    records[1]["value"] = "10.0.0.99"
    (d / "iocs.json").chmod(0o644)
    (d / "iocs.json").write_text(json.dumps(records))
    return d


def _by_id(items):
    return {i["id"]: i for i in items}


def test_mark_approvals_marks_an_iocs_approval_and_warns(case):
    records = json.loads((case / "iocs.json").read_text())
    verified = {}
    warning = mark_approvals(case, [], iocs=records, verified=verified)
    got = _by_id(records)
    assert got["IOC-tester-001"]["approval_verification"] == "VALID"
    assert got["IOC-tester-002"]["approval_verification"] == ALTERED
    assert "approval_verification" not in got["IOC-tester-003"]  # a draft isn't judged
    assert f"IOC-tester-002 {ALTERED}" in warning
    assert "IOC-tester-001" not in warning
    assert verified == {"ioc": 1}


def test_an_ioc_that_isnt_the_record_verified_is_never_valid(case):
    """As for a finding: VALID holds only for the IOC record the check
    verified, by its content hash and by who approved it and when."""
    stored = _by_id(json.loads((case / "iocs.json").read_text()))["IOC-tester-001"]
    flipped = dict(stored, value="10.0.0.42")
    by = dict(stored, approved_by="someone-else")
    at = dict(stored, approved_at="2020-01-01T00:00:00+00:00")
    items = [dict(stored), flipped, by, at]
    warning = mark_approvals(case, [], iocs=items)
    marks = [i["approval_verification"] for i in items]
    assert marks == ["VALID", "UNVERIFIED", "UNVERIFIED", "UNVERIFIED"]
    assert warning.count("IOC-tester-001 UNVERIFIED") == 3


def test_export_bundle_marks_the_exported_iocs_and_counts_them(case):
    """The bundle carries the case's IOC records (vhir's export, from vhir
    428396dd), so each APPROVED one is marked, and the audit summary counts
    them. Against a vhir whose export has no `iocs` key this row skips: the
    release's assembly gate requires it to pass."""
    if "iocs" not in cms._export_bundle(case):
        pytest.skip("vhir's export_bundle has no iocs key: needs vhir 428396dd")
    out = cms.create_server()._tool_manager._tools["export_bundle"].fn()
    got = _by_id(out["iocs"])
    assert got["IOC-tester-001"]["approval_verification"] == "VALID"
    assert got["IOC-tester-002"]["approval_verification"] == ALTERED
    assert "approval_verification" not in got["IOC-tester-003"]
    assert f"IOC-tester-002 {ALTERED}" in out["warning"]
    assert _by_id(out["findings"])["F-tester-001"]["approval_verification"] == "VALID"
    lines = (case / "audit" / "case-mcp.jsonl").read_text().splitlines()
    (entry,) = [e for e in map(json.loads, lines) if e["tool"] == "export_bundle"]
    assert entry["result_summary"] == {"findings": 1, "timeline": 0, "iocs": 3}


def test_the_ioc_marker_is_never_written_back(case):
    before = (case / "iocs.json").read_bytes()
    records = json.loads(before)
    mark_approvals(case, [], iocs=records)
    assert any("approval_verification" in r for r in records)
    assert (case / "iocs.json").read_bytes() == before
