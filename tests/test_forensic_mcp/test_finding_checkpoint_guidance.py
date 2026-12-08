"""A staged conclusion carries the root-cause checkpoint's guidance.

record_finding adds the checkpoint guidance for a finding's type to its
considerations. It asked forensic-knowledge for a "conclusion" checkpoint,
which doesn't exist, so a conclusion got none; a conclusion states the cause,
so it takes the root_cause checkpoint. Attribution and exclusion keep their
own, and a plain finding gets none.

The real forensic-mcp server runs in-process on a scratch case under a scratch
HOME.
"""

from __future__ import annotations

import asyncio
import json

import forensic_mcp.case.manager as fmanager
import pytest
from forensic_knowledge import loader
from forensic_mcp.server import create_server

OWN = "sift-tester-20261112-001"

FINDING = {
    "title": "Service installed on wkstn-a",
    "observation": "A service named updsvc was installed at 09:14",
    "interpretation": "Persistence",
    "confidence": "MEDIUM",
    "confidence_justification": "One artifact",
    "audit_ids": [OWN],
    "event_timestamp": "2026-11-01T09:14:00Z",
    "challenged": {"outcome": "not_challenged", "reason": "no skeptic in this test"},
}

CHECKPOINTS = ("attribution", "root_cause", "exclusion", "clean_declaration")


@pytest.fixture
def case(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".vhir").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("VHIR_EXAMINER", "tester")
    monkeypatch.setenv("VHIR_CASES_DIR", str(tmp_path / "cases"))
    for var in ("VHIR_CASE_DIR", "VHIR_AUDIT_DIR", "VHIR_ACTIVE_CASE"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(fmanager, "_ACTIVE_CASE_FILE", home / ".vhir" / "active_case")
    case = tmp_path / "cases" / "case-a"
    (case / "audit").mkdir(parents=True)
    (case / "CASE.yaml").write_text("case_id: case-a\nname: case-a\nstatus: open\n")
    (case / "evidence.json").write_text('{"files": []}')
    (case / "audit" / "sift-mcp.jsonl").write_text(
        json.dumps({"audit_id": OWN, "tool": "run_command", "source": "mcp_server"})
        + "\n"
    )
    (home / ".vhir" / "active_case").write_text(str(case))
    return case


def _guidance(action_type: str) -> str:
    checkpoint = loader.get_checkpoint(action_type)
    assert checkpoint and checkpoint.get("guidance"), action_type  # data present
    return checkpoint["guidance"]


def _considerations(finding_type: str) -> list[str]:
    r = asyncio.run(
        create_server().call_tool(
            "record_finding", {"finding": {**FINDING, "type": finding_type}}
        )
    )
    r = r[0] if isinstance(r, tuple) else r
    result = json.loads(r[0].text)
    assert result["status"] == "STAGED", result
    return result["considerations"]


@pytest.mark.parametrize(
    "finding_type, checkpoint",
    [
        ("conclusion", "root_cause"),
        ("attribution", "attribution"),
        ("exclusion", "exclusion"),
        ("finding", None),
    ],
)
def test_a_staged_finding_carries_its_type_s_checkpoint_guidance(
    case, finding_type, checkpoint
):
    considerations = _considerations(finding_type)
    for other in CHECKPOINTS:
        if other == checkpoint:
            assert _guidance(other) in considerations, f"no {other} guidance"
        else:
            assert _guidance(other) not in considerations, f"{other} guidance"
