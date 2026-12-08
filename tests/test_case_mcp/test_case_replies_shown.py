"""case-mcp replies naming a file whose name holds bytes that aren't UTF-8.

evidence_register and export_bundle wrote their record and audit line, then
failed to send the reply, so the AI was told a written record had failed;
evidence_verify failed outright. Now each reply goes out: a name is shown as
the text \\udcxx with the line saying what that means, and export_bundle,
whose records carry hashed text, replies exactly instead.
"""

from __future__ import annotations

import hashlib
import json
import os

import pytest
import yaml
from case_mcp.server import create_server
from shown_replies import holds, noted, reply

BYTE = "a\udcff.db"  # a\xff.db as Python reads it from disk
SHOWN = "a\\udcff.db"


@pytest.fixture
def case(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".vhir").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    cd = tmp_path / "case-b"
    for sub in ("evidence", "extractions", "reports", "audit"):
        (cd / sub).mkdir(parents=True)
    meta = {
        "case_id": "case-b",
        "name": "bytes",
        "status": "open",
        "examiner": "tester",
    }
    (cd / "CASE.yaml").write_text(yaml.dump(meta))
    for name, empty in (("findings.json", "[]"), ("timeline.json", "[]"),
                        ("todos.json", "[]"), ("evidence.json", '{"files": []}')):  # fmt: skip
        (cd / name).write_text(empty)
    monkeypatch.setenv("VHIR_CASES_DIR", str(tmp_path))
    monkeypatch.setenv("VHIR_CASE_DIR", str(cd))
    monkeypatch.setenv("VHIR_ACTIVE_CASE", "case-b")
    monkeypatch.setenv("VHIR_EXAMINER", "tester")
    monkeypatch.setenv("VHIR_AUDIT_DIR", str(cd / "audit"))
    import case_mcp.server as cs

    monkeypatch.setattr(cs, "_ACTIVE_CASE_FILE", tmp_path / "no_active_case")
    return cd


def _counts(cd):
    files = json.loads((cd / "evidence.json").read_text())["files"]
    log = cd / "audit" / "case-mcp.jsonl"
    return len(files), len(log.read_bytes().splitlines()) if log.exists() else 0


def _no_error(texts):
    """No JSON block is an error reply."""
    blocks = [json.loads(t) for t in texts if t.lstrip().startswith("{")]
    return bool(blocks) and all("error" not in b for b in blocks)


@pytest.mark.parametrize("name, shown", [("a.db", "a.db"), (BYTE, SHOWN)],
                         ids=["ascii", "byte"])  # fmt: skip
def test_register_replies_with_what_it_wrote(case, name, shown):
    (case / "evidence" / "bad").mkdir()
    (case / "evidence" / "bad" / name).write_bytes(b"x")
    link = case / "evidence" / "link.db"
    os.symlink(os.path.join("bad", name), link)
    n0, a0 = _counts(case)
    texts = reply(
        create_server(), "evidence_register", path=str(link), description="link"
    )
    assert _counts(case) == (n0 + 1, a0 + 1)
    assert holds(texts, "bad/" + shown) and _no_error(texts)
    assert noted(texts) == (name != "a.db")


@pytest.mark.parametrize("title", ["a.db", BYTE], ids=["ascii", "byte"])
def test_export_replies_exactly(case, title):
    f = {"id": "F-tester-001", "title": title, "status": "DRAFT",
         "modified_at": "2026-12-01T00:00:00+00:00"}  # fmt: skip
    (case / "findings.json").write_text(json.dumps([f]))
    _, a0 = _counts(case)
    texts = reply(create_server(), "export_bundle")
    assert _counts(case)[1] == a0 + 1
    (bundle,) = [json.loads(t) for t in texts if t.lstrip().startswith("{")]
    # the byte, not its shown text
    assert [x["title"] for x in bundle["findings"]] == [title]
    assert noted(texts) == 0
    assert all(t.isascii() for t in texts)


def _folder(case, register=True):
    d = case / "evidence" / "kape"
    d.mkdir()
    (d / BYTE).write_bytes(b"BYTE")
    (d / SHOWN).write_bytes(b"LITERAL")  # a file literally named a\udcff.db
    srv = create_server()
    if register:
        tool = srv._tool_manager.get_tool("evidence_register")
        tool.fn(path=str(d), description="kape")
    return d, srv


def test_verify_lists_a_folder_holding_a_byte_name(case):
    _, srv = _folder(case)
    texts = reply(srv, "evidence_verify")
    assert _no_error(texts) and holds(texts, SHOWN)
    assert noted(texts) == 1


def test_the_shown_text_as_an_argument_opens_the_literal_file(case):
    d, srv = _folder(case, register=False)
    texts = reply(srv, "evidence_register", path=str(d / SHOWN), description="literal")
    assert _no_error(texts)
    files = json.loads((case / "evidence.json").read_text())["files"]
    got = [f for f in files if f["path"].endswith("kape/" + SHOWN)]
    assert [f["sha256"] for f in got] == [hashlib.sha256(b"LITERAL").hexdigest()]
    assert noted(texts) == 0
