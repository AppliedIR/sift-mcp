"""get_findings and get_timeline with a record naming a file whose name holds
bytes that aren't UTF-8.

A finding staged from such a name is saved with the JSON escape \\udcff, and
read back as a lone surrogate; the reply then failed to serialize, so the AI
could read no finding or event at all. Now the reply goes out with the name
shown as the text \\udcxx and the line saying what that means.
"""

from __future__ import annotations

import json

import forensic_mcp.case.manager as fmanager
import pytest
from forensic_mcp.server import create_server
from shown_replies import holds, noted, reply

BYTE = "a\udcff.db"  # a\xff.db as Python reads it from disk
SHOWN = "a\\udcff.db"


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
    cd = tmp_path / "cases" / "case-a"
    (cd / "audit").mkdir(parents=True)
    (cd / "CASE.yaml").write_text("case_id: case-a\nname: case-a\nstatus: open\n")
    (cd / "evidence.json").write_text('{"files": []}')
    (home / ".vhir" / "active_case").write_text(str(cd))
    return cd


def _write(case, title):
    f = {"id": "F-tester-001", "title": title, "status": "DRAFT",
         "observation": "seen", "examiner": "tester"}  # fmt: skip
    e = {"id": "T-tester-001", "timestamp": "2026-12-01T00:00:00Z",
         "description": "opened " + title, "status": "DRAFT",
         "examiner": "tester", "source": "mft"}  # fmt: skip
    (case / "findings.json").write_text(json.dumps([f]))  # the escape \udcff on disk
    (case / "timeline.json").write_text(json.dumps([e]))


def _blocks(texts):
    return [json.loads(t) for t in texts if t.lstrip().startswith("{")]


@pytest.mark.parametrize("tool, key", [("get_findings", "findings"),
                                       ("get_timeline", "events")])  # fmt: skip
@pytest.mark.parametrize("title, shown", [("a.db", "a.db"), (BYTE, SHOWN)],
                         ids=["ascii", "byte"])  # fmt: skip
def test_a_record_naming_a_byte_is_read_back(case, tool, key, title, shown):
    _write(case, title)
    texts = reply(create_server(), tool)
    (out,) = [b for b in _blocks(texts) if key in b]
    assert "error" not in out and out["total"] == 1
    assert holds(texts, shown)
    assert noted(texts) == (title != "a.db")
