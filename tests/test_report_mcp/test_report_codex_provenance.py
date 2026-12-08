"""An approved finding whose only evidence is in audit/codex.jsonl, a log no
backend writes, keeps the grade its chain was capped to and the reason it was
capped. generate_report lists it; save_report's PROVENANCE block shows the
grade with that reason, for the finding and for its artifact. A FULL
finding's lines carry no reason."""

from __future__ import annotations

import json

import pytest
import yaml
from vhir_signing import sign_approved

H7Z, HM2 = "a" * 64, "b" * 64
ROOT = {
    "path": "/cases/c1/evidence/samples.7z",
    "sha256": H7Z,
    "label": "AI-registered",
}
# the reason the chain resolver stores when an entry is in an unlisted log
REASON = "recorded in audit/codex.jsonl, not a backend's audit file"
CODEX = {"audit_id": "codex-tester-001", "tool": "shell", "ts": "2026-10-08T09:00:00Z",
         "params": {"command": "vol -f mem2.raw windows.pslist"}}  # fmt: skip


@pytest.fixture
def case(tmp_path, monkeypatch):
    d = tmp_path / "INC-C-1"
    d.mkdir()
    (d / "CASE.yaml").write_text(yaml.dump({"case_id": "INC-C-1", "name": "c"}))
    (d / "audit").mkdir()
    (d / "audit" / "codex.jsonl").write_text(json.dumps(CODEX) + "\n")
    monkeypatch.setenv("VHIR_CASE_DIR", str(d))
    monkeypatch.setenv("VHIR_EXAMINER", "tester")
    import report_mcp.server as rs

    monkeypatch.setattr(rs, "_ACTIVE_CASE_FILE", tmp_path / "none")
    return d


def _finding(fid, grade, reason, aid):
    step = {"method": "registered-path", "audit_id": aid, "entry_sha256": "e" * 64,
            "from": {"path": ROOT["path"], "sha256": H7Z},
            "to": {"path": "/x/mem2.raw", "sha256": HM2}}  # fmt: skip
    return {"id": fid, "title": f"title {fid}", "observation": "o", "interpretation": "i",
            "confidence": "HIGH", "status": "APPROVED", "audit_ids": [aid],
            "provenance_schema": 2, "provenance_grade": grade,
            "artifacts": [{"source": "s", "content": "c", "audit_id": aid,
                           "provenance_grade": grade, "provenance_reason": reason,
                           "provenance_root": ROOT, "provenance_chain": [step]}]}  # fmt: skip


@pytest.fixture
def signed(case):
    findings = [
        _finding("F-tester-001", "DECLARED", REASON, CODEX["audit_id"]),
        _finding("F-tester-002", "FULL", "", "sift-tester-001"),  # the control
    ]
    (case / "findings.json").write_text(json.dumps(findings))
    (case / "timeline.json").write_text("[]")
    sign_approved(case)
    return case


def _tool(name):
    from report_mcp.server import create_server

    return {t.name: t for t in create_server()._tool_manager.list_tools()}[name]


def _provenance(case) -> dict[str, list[str]]:
    """Each finding's lines in the saved report's PROVENANCE block."""
    _tool("save_report").fn(filename="r.md", content="# Report", profile="full")
    saved = (case / "reports" / "r.md").read_text()
    block = saved[saved.rindex("\nPROVENANCE\n") :].splitlines()
    out: dict[str, list[str]] = {}
    for line in block:
        if line.startswith("[F-"):
            out[line[1 : line.index("]")]] = cur = []
        elif line.startswith("  ") and out:
            cur.append(line)
    return out


def test_generate_report_lists_the_codex_finding(signed):
    got = _tool("generate_report").fn(profile="full")
    got = got if isinstance(got, dict) else json.loads(got)
    assert "error" not in got, got
    ids = [f.get("id") for f in got["report_data"]["findings"]]
    assert ids == ["F-tester-001", "F-tester-002"], ids


def test_save_report_shows_the_codex_finding_s_stored_grade(signed):
    lines = _provenance(signed)["F-tester-001"]
    assert lines[0].startswith("  Provenance: DECLARED"), lines
    assert lines[1].startswith("    [1] DECLARED"), lines


def test_save_report_shows_the_reason_for_the_finding_and_its_artifact(signed):
    lines = _provenance(signed)["F-tester-001"]
    assert lines[0] == f"  Provenance: DECLARED: {REASON}", lines
    assert lines[1] == f"    [1] DECLARED: {REASON}", lines


def test_a_full_finding_s_lines_carry_no_reason(signed):
    lines = _provenance(signed)["F-tester-002"]
    assert lines[0] == "  Provenance: FULL" and lines[1] == "    [1] FULL", lines
    assert "codex" not in "\n".join(lines)
