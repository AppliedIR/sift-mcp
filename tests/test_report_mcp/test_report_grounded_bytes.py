"""A grounded report naming a value that holds a byte that isn't UTF-8.

A record read from disk holds such a byte as a lone surrogate; every reply
shows it as the text \\udcxx, so the AI cites it in that form, and the saved
file holds that form too (UTF-8 can't carry the raw one). save_report decides
on the record as stored (which ids are approved), but it checks the values the
report names against the records as the AI was shown them, and it writes the
whole document, body and blocks, in that shown form. The sha256 its audit
entry records is of the bytes on disk. All values are synthetic.
"""

from __future__ import annotations

import hashlib
import json
import os

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from vhir_cli import keys, ledger
from vhir_cli.case_io import signed_text
from vhir_signing import hold

from .test_report_grounded import _files, _finding, _refused, _saved, make  # noqa: F401

PATH = "C:\\Temp\\ev\udcffil.exe"  # ev\xffil.exe as read from disk
SHOWN = "C:\\Temp\\ev\\udcffil.exe"  # as every reply shows it
OTHER = "C:\\Temp\\ev\udcfeil.exe"  # one byte apart: no record holds it
OTHER_SHOWN = "C:\\Temp\\ev\\udcfeil.exe"


def _case(make):
    return make(
        findings=[_finding("F-tester-001", observation=f"Ran {PATH} at logon.")]
    )


def test_a_report_citing_a_finding_that_holds_a_byte_saves_it_shown(make):  # noqa: F811
    rs, case, tool = _case(make)
    got = tool["save_report"](
        filename="r.md", content=f"# R\n\nF-tester-001: {SHOWN} ran.\n", profile="full"
    )
    saved = _saved(got, case)
    assert f"F-tester-001: {SHOWN} ran." in saved
    assert PATH not in saved


def test_the_byte_sent_raw_saves_and_is_written_shown(make):  # noqa: F811
    rs, case, tool = _case(make)
    got = tool["save_report"](
        filename="r.md", content=f"# R\n\nF-tester-001: {PATH} ran.\n", profile="full"
    )
    saved = _saved(got, case)
    assert f"F-tester-001: {SHOWN} ran." in saved


def test_a_value_one_byte_from_the_record_is_refused_shown(make):  # noqa: F811
    rs, case, tool = _case(make)
    got = tool["save_report"](
        filename="r.md",
        content=f"# R\n\nF-tester-001: {OTHER_SHOWN} ran.\n",
        profile="full",
    )
    _refused(got, case, [OTHER_SHOWN])


def test_a_value_one_byte_from_the_record_sent_raw_is_refused_shown(make):  # noqa: F811
    rs, case, tool = _case(make)
    got = tool["save_report"](
        filename="r.md", content=f"# R\n\nF-tester-001: {OTHER} ran.\n", profile="full"
    )
    error = _refused(got, case, [OTHER_SHOWN])
    assert OTHER not in error


def test_the_recorded_sha256_is_of_the_file_on_disk(make):  # noqa: F811
    rs, case, tool = _case(make)
    got = tool["save_report"](
        filename="r.md", content=f"# R\n\nF-tester-001: {PATH} ran.\n", profile="full"
    )
    _saved(got, case)
    data = (case / "reports" / "r.md").read_bytes()
    data.decode("utf-8")  # strict: nothing raw was written
    entries = [
        json.loads(line)
        for line in (case / "audit" / "report-mcp.jsonl").read_text().splitlines()
        if line.strip()
    ]
    saves = [e for e in entries if e.get("tool") == "save_report"]
    assert len(saves) == 1, entries
    assert saves[0]["result_summary"].get("sha256") == hashlib.sha256(data).hexdigest()
    assert _files(case) == ["r.md"]


def _titled(make):
    return make(
        findings=[
            _finding(
                "F-tester-001",
                title=f"Ran {PATH}",
                observation=f"Ran {PATH} at logon.",
            )
        ]
    )


def test_a_title_holding_a_byte_is_shown_once_in_the_saved_block(make):  # noqa: F811
    """The block is built from the record as a reply shows it, so its
    builders, which write a byte they get raw as "?", get it shown; shown
    text is UTF-8 already, so showing the document at write leaves it as is."""
    rs, case, tool = _titled(make)
    got = tool["save_report"](
        filename="r.md", content="# R\n\nF-tester-001 ran.\n", profile="full"
    )
    saved = _saved(got, case)
    assert f"[F-tester-001] Ran {SHOWN}" in saved
    assert "ev?il.exe" not in saved
    assert "\\\\udcff" not in saved  # shown once, never twice


def test_the_question_mark_form_of_a_byte_is_refused(make):  # noqa: F811
    """No record holds "?" where it holds a byte: the block shows the byte."""
    rs, case, tool = _titled(make)
    got = tool["save_report"](
        filename="r.md",
        content="# R\n\nF-tester-001: C:\\Temp\\ev?il.exe ran.\n",
        profile="full",
    )
    _refused(got, case, ["C:\\Temp\\ev?il.exe"])


def _approve_with_override(case, reason):
    """Approve the case's one finding as `vhir approve` does when an approval
    check failed and the examiner typed a reason, signed into the box chain."""
    path = case / "findings.json"
    items = json.loads(path.read_text())
    item = items[0]
    item.update(status="APPROVED", approved_by="tester")
    item["approved_at"] = "2026-10-08T10:00:00+00:00"
    failed = {"result": "failed", "items": [
        {"check": "audit", "subject": "a-1", "status": "failed", "detail": "gone"}
    ]}  # fmt: skip
    key = Ed25519PrivateKey.generate()
    pub = keys.b64(keys.public_raw(key))
    hold("tester", pub)
    decision = {"item_id": item["id"], "type": "finding", "decision": "approve",
                "status_after": "APPROVED", "coupled_from": None,
                "content_snapshot": signed_text(item, "finding"),
                "checks": failed, "approval_override_reason": reason}  # fmt: skip
    bodies = ledger.prepare(
        "INC-GROUNDED-1", [decision], "tester", pub, "cli", item["approved_at"]
    )
    with ledger.case_lock("INC-GROUNDED-1") as lock:
        ledger.commit(lock, bodies, [ledger.sign_body(b, key) for b in bodies], pub)
    mode = path.stat().st_mode
    path.chmod(0o644)
    path.write_text(json.dumps(items, indent=2))
    path.chmod(mode)


def test_an_override_reason_holding_a_byte_is_shown_once(make):  # noqa: F811
    """The VERIFICATION block's override lines come from the record too, and
    are built shown like the provenance block."""
    rs, case, tool = make(
        findings=[_finding("F-tester-001", status="DRAFT", observation=f"Ran {PATH}.")]
    )
    _approve_with_override(case, f"its audit entry for {PATH} was rotated")
    got = tool["save_report"](
        filename="r.md", content="# R\n\nF-tester-001 ran.\n", profile="full"
    )
    saved = _saved(got, case)
    assert "Approved with an override (an approval check failed):" in saved
    assert f"  F-tester-001: its audit entry for {SHOWN} was rotated" in saved
    assert "ev?il.exe" not in saved
    assert "\\\\udcff" not in saved  # shown once, never twice


def test_a_failure_message_holding_a_byte_saves_shown(make):  # noqa: F811
    """A case-level failure's message comes from verify's own read, not the
    view: it names the id raw, and the saved block shows it."""
    dup = _finding("F-x\udcff", status="DRAFT")
    rs, case, tool = make(findings=[dup, dict(dup)])
    got = tool["save_report"](
        filename="r.md", content="# Status\n\nWork continues.\n", profile="status"
    )
    saved = _saved(got, case)
    assert "Case-level: DUPLICATE_ID: F-x\\udcff is used by more than one" in saved
    assert "F-x?" not in saved
    assert "\\\\udcff" not in saved  # shown once, never twice


def _chain_unreadable(make, monkeypatch, path=PATH):
    """A case whose verify couldn't read a chain copy at a path holding a
    byte: the case-level message, verify's own read, names the path raw, and
    no record holds it (synthetic: a Windows-shaped path, as above)."""
    rs, case, tool = make(findings=[_finding("F-tester-001", status="DRAFT")])
    real = rs.approved_view

    def view(case_dir):
        v = real(case_dir)
        why = f"copy {path} can't be read (Permission denied)"
        v["result"].failures.append(("CHAIN_UNREADABLE", why))
        return v

    monkeypatch.setattr(rs, "approved_view", view)
    return case, tool


def test_a_failure_message_path_is_grounded_shown(make, monkeypatch):  # noqa: F811
    """A path only a failure message holds, quoted shown: the body is checked
    against the blocks as the report draws them."""
    case, tool = _chain_unreadable(make, monkeypatch)
    got = tool["save_report"](
        filename="r.md", content=f"# Status\n\nVerify can't read {SHOWN} yet.\n",
        profile="status",
    )  # fmt: skip
    saved = _saved(got, case)
    assert f"Case-level: CHAIN_UNREADABLE: copy {SHOWN} can't be read" in saved
    assert f"Verify can't read {SHOWN} yet." in saved


def test_a_raw_quote_of_a_failure_path_saves_shown(make, monkeypatch):  # noqa: F811
    """Quoted raw, the same path saves: the body is shown before it is checked,
    as it is for a value a finding holds."""
    case, tool = _chain_unreadable(make, monkeypatch)
    got = tool["save_report"](
        filename="r.md", content=f"# Status\n\nVerify can't read {PATH} yet.\n",
        profile="status",
    )  # fmt: skip
    saved = _saved(got, case)
    assert f"Verify can't read {SHOWN} yet." in saved
    assert PATH not in saved


def test_one_byte_off_a_failure_path_is_refused(make, monkeypatch):  # noqa: F811
    case, tool = _chain_unreadable(make, monkeypatch)
    got = tool["save_report"](
        filename="r.md",
        content=f"# Status\n\nVerify can't read {OTHER_SHOWN} yet.\n",
        profile="status",
    )
    _refused(got, case, [OTHER_SHOWN])


def test_a_raw_quote_one_byte_off_is_refused(make, monkeypatch):  # noqa: F811
    """The failure path one byte off, quoted raw, is refused too, named shown."""
    case, tool = _chain_unreadable(make, monkeypatch)
    got = tool["save_report"](
        filename="r.md", content=f"# Status\n\nVerify can't read {OTHER} yet.\n",
        profile="status",
    )  # fmt: skip
    error = _refused(got, case, [OTHER_SHOWN])
    assert OTHER not in error


SPACED = "C:\\Program Files\\ev\udcffil.exe"
SPACED_SHOWN = "C:\\Program Files\\ev\\udcffil.exe"
SPACED_OTHER_SHOWN = "C:\\Program Files\\ev\\udcfeil.exe"


def _status(tool, body):
    return tool["save_report"](
        filename="r.md", content=f"# Status\n\n{body}\n", profile="status"
    )


@pytest.mark.parametrize("quote", ["`", ""], ids=["backticks", "unquoted"])
def test_a_spaced_failure_path_saves(make, monkeypatch, quote):  # noqa: F811
    """In backticks it is the one path; unquoted, its readings are the words
    up to the space and the whole path, and the block holds both."""
    case, tool = _chain_unreadable(make, monkeypatch, SPACED)
    body = f"Verify can't read {quote}{SPACED_SHOWN}{quote} yet."
    saved = _saved(_status(tool, body), case)
    assert f"Case-level: CHAIN_UNREADABLE: copy {SPACED_SHOWN} can't" in saved
    assert body in saved


def test_a_spaced_failure_path_one_byte_off_is_refused(make, monkeypatch):  # noqa: F811
    case, tool = _chain_unreadable(make, monkeypatch, SPACED)
    got = _status(tool, f"Verify can't read `{SPACED_OTHER_SHOWN}` yet.")
    _refused(got, case, [SPACED_OTHER_SHOWN])


# The word after its space holds a backslash only as shown (ev\udcffil.exe):
# read raw, that word would end the path's readings at C:\Temp\my
SPLIT = "C:\\Temp\\my ev\udcffil.exe"
SPLIT_SHOWN = "C:\\Temp\\my ev\\udcffil.exe"
SPLIT_OTHER = "C:\\Temp\\my ev\udcfeil.exe"
SPLIT_OTHER_SHOWN = "C:\\Temp\\my ev\\udcfeil.exe"


def test_a_byte_in_the_next_word_is_read_shown(make, monkeypatch):  # noqa: F811
    """Unquoted and sent raw, its readings are taken shown, as the block's
    are: the words up to the space, and the whole path; both are held."""
    case, tool = _chain_unreadable(make, monkeypatch, SPLIT)
    saved = _saved(_status(tool, f"Verify can't read {SPLIT} yet."), case)
    assert f"Case-level: CHAIN_UNREADABLE: copy {SPLIT_SHOWN} can't" in saved
    assert f"Verify can't read {SPLIT_SHOWN} yet." in saved


def test_the_next_word_one_byte_off_is_refused(make, monkeypatch):  # noqa: F811
    """Its whole reading is held by no source, so its end is ambiguous."""
    case, tool = _chain_unreadable(make, monkeypatch, SPLIT)
    got = _status(tool, f"Verify can't read {SPLIT_OTHER} yet.")
    error = _refused(got, case, [SPLIT_OTHER_SHOWN])
    assert SPLIT_OTHER not in error


@pytest.mark.parametrize("how", ["not UTF-8", "no read permission"])
def test_a_chain_copy_verify_can_t_read_saves_shown(make, how):  # noqa: F811
    """No stand-in for verify: a chain copy in the case, its name holding a
    byte, that verify can't read; the block names it shown, once."""
    if how == "no read permission" and os.geteuid() == 0:
        pytest.skip("root reads a file with no read permission")
    rs, case, tool = make(findings=[_finding("F-tester-001", status="DRAFT")])
    chains = case / "ledger" / "chains"
    chains.mkdir(parents=True, exist_ok=True)
    copy = chains / "c\udcff.jsonl"
    copy.write_bytes(b"\xff\xfe\n")
    if how == "no read permission":
        copy.chmod(0o000)
    try:
        got = _status(tool, "Work continues.")
    finally:
        copy.chmod(0o600)
    saved = _saved(got, case)
    line = next(x for x in saved.splitlines() if "CHAIN_UNREADABLE" in x)
    assert line.startswith("Case-level: CHAIN_UNREADABLE: "), line
    assert "/ledger/chains/c\\udcff.jsonl can't be read (" in line, line
    assert "\udcff" not in saved
    assert "\\\\udcff" not in saved  # shown once, never twice
