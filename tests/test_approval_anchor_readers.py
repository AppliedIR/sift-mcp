"""Every reader takes UNANCHORED from vhir's verdict, never as approved.

An approval signed by a key this box doesn't hold, and that no pin covers,
is UNANCHORED: the report leaves it out of the approved section, its key
entry in the JSON says it isn't anchored, case_status doesn't count it, and
get_findings / get_timeline mark it. The same case with the key held here
(retired by a forgotten-passphrase reset) stays approved. Cases and keys are
scratch, under the redirected /var/lib/vhir.
"""

from __future__ import annotations

import json
from pathlib import Path

import case_mcp.server as cms
import forensic_mcp
import forensic_mcp.case.manager as fmm
import pytest
import yaml
from vhir_cli import keys
from vhir_signing import sign_approved

NONE_SHOWN = "No approved, verified findings."
DONT_VERIFY = (
    "2 approved item(s) don't verify on this machine (e.g. approved under a key not held"
    " here): only a `status` report can be saved; tell the examiner: `vhir review"
    " --findings --verify` at the SIFT terminal shows why"
)
_SIGNED: dict[Path, object] = {}


def _f(fid, status="APPROVED"):
    return {"id": fid, "title": fid, "observation": "seen in 4688",
            "interpretation": "lateral movement", "confidence": "HIGH",
            "status": status}  # fmt: skip


def _e(tid, status="APPROVED"):
    return {"id": tid, "timestamp": "2026-10-01T10:00:00+00:00",
            "description": "event", "status": status}  # fmt: skip


@pytest.fixture
def case(tmp_path, monkeypatch):
    """F-tester-001 and T-tester-001 approved and signed by a key nobody holds."""
    import report_mcp.server as rs

    d = tmp_path / "cases" / "INC-U-1"
    d.mkdir(parents=True)
    (d / "CASE.yaml").write_text(yaml.dump({"case_id": "INC-U-1", "name": "u"}))
    (d / "reports").mkdir()
    (d / "findings.json").write_text(json.dumps([_f("F-tester-001")]))
    (d / "timeline.json").write_text(json.dumps([_e("T-tester-001")]))
    pointer = tmp_path / "active_case"
    pointer.write_text(str(d))
    monkeypatch.setenv("VHIR_CASE_DIR", str(d))
    monkeypatch.setattr(fmm, "_ACTIVE_CASE_FILE", pointer)
    monkeypatch.setattr(cms, "_ACTIVE_CASE_FILE", pointer)
    monkeypatch.setattr(rs, "_ACTIVE_CASE_FILE", tmp_path / "none")
    _SIGNED[d] = sign_approved(d, held=False)
    return d


def _hold(case) -> None:
    """This box holds the signing key: retired by a forgotten-passphrase reset."""
    data = keys.public_only()
    data["keys"] = [{"public_key": keys.b64(keys.public_raw(_SIGNED[case])),
                     "wrapped_private": None, "status": "retired",
                     "retired_reason": "forgotten-passphrase reset"}]  # fmt: skip
    keys.save("tester", data)


def _report_tool(name):
    from report_mcp.server import create_server

    return {t.name: t for t in create_server()._tool_manager.list_tools()}[name].fn


def _forensic_tool(name):
    from forensic_mcp.server import create_server

    return create_server()._tool_manager._tools[name].fn


# --- The report ---


def test_the_report_leaves_an_unanchored_approval_out(case):
    out = _report_tool("generate_report")(profile="full")
    assert out["report_data"]["findings"] == []
    not_verified = out["verification"]["not_verified"]
    assert {"id": "F-tester-001", "status": "UNANCHORED"} in not_verified


def test_a_full_report_is_refused_and_a_status_report_shows_none_approved(case):
    """Both approvals are UNANCHORED, so nothing verifies: a full report is
    refused, saying how many approvals don't verify here and where to see
    why; a status report saves and shows neither as approved."""
    save = _report_tool("save_report")
    got = save(filename="r.md", content="# R", profile="full")
    assert DONT_VERIFY in got.get("error", ""), got
    assert "has no approved finding" not in got["error"], got
    assert not (case / "reports" / "r.md").exists()
    got = save(filename="s.md", content="# S", profile="status")
    assert got.get("status") == "saved", got
    text = (case / "reports" / "s.md").read_text()
    assert NONE_SHOWN in text and "Approvals shown as approved: 0 " in text, text
    shown, _, not_shown = text.partition("Not verified, so not shown as approved:")
    for item in ("F-tester-001", "T-tester-001"):
        assert item not in shown and f"  {item} UNANCHORED" in not_shown, text


def test_the_report_json_says_the_key_is_not_anchored(case):
    out = _report_tool("generate_report")(profile="full")
    (entry,) = out["verification"]["keys"]
    assert entry["anchored"] is False


def test_with_the_key_held_here_the_report_shows_it(case):
    _hold(case)
    out = _report_tool("generate_report")(profile="full")
    assert [f["id"] for f in out["report_data"]["findings"]] == ["F-tester-001"]
    (entry,) = out["verification"]["keys"]
    assert entry["anchored"] is True


# --- case_status counts from the verdict ---


def _status():
    return cms.create_server()._tool_manager._tools["case_status"].fn()


def test_case_status_doesnt_count_an_unanchored_approval(case):
    out = _status()
    assert (out["finding_approved"], out["timeline_approved"]) == (0, 0)
    assert "F-tester-001 UNANCHORED" in out["warning"]


def test_with_the_key_held_here_case_status_counts_it(case):
    _hold(case)
    out = _status()
    assert (out["finding_approved"], out["timeline_approved"]) == (1, 1)
    assert "warning" not in out, out["warning"]


def test_when_the_check_fails_case_status_counts_nothing(case, monkeypatch):
    """The key is held here, but vhir's check raises: nothing counts as
    approved, and the warning says the check didn't run."""
    import vhir_cli.ledger_verify as lv

    _hold(case)

    def broken(case_dir):
        raise RuntimeError("the check broke")

    monkeypatch.setattr(lv, "approved_view", broken)
    out = _status()
    assert (out["finding_approved"], out["timeline_approved"]) == (0, 0)
    assert "couldn't verify: the check broke" in out["warning"]


# --- forensic-mcp's get_case_status is gone ---


def test_forensic_mcp_has_no_get_case_status():
    src = Path(forensic_mcp.__file__).parent
    hits = [p for p in src.rglob("*.py") if "def get_case_status" in p.read_text()]
    assert hits == []


# --- get_findings and get_timeline mark it ---


def test_get_findings_marks_an_unanchored_approval(case):
    out = _forensic_tool("get_findings")()
    (f,) = out["findings"]
    assert f["approval_verification"] == "UNANCHORED"
    assert "F-tester-001 UNANCHORED" in out["warning"]


def test_get_timeline_marks_an_unanchored_approval(case):
    out = _forensic_tool("get_timeline")()
    (e,) = out["events"]
    assert e["approval_verification"] == "UNANCHORED"


def test_with_the_key_held_here_both_say_valid(case):
    _hold(case)
    findings = _forensic_tool("get_findings")()["findings"]
    events = _forensic_tool("get_timeline")()["events"]
    assert [f["approval_verification"] for f in findings] == ["VALID"]
    assert [e["approval_verification"] for e in events] == ["VALID"]
