"""list_reports' four states. A save entry (save_report's
in audit/report-mcp.jsonl, `vhir report --save`'s in audit/vhir-cli.jsonl)
matches a file in reports/ by its result_summary.filename, a path relative to
reports/, compared whole after lexical normalisation; each file is labelled:
"unchanged" (a matching entry's sha256 is the file's), "changed since it was
saved" (matching entries record other sha256s), "saved before hashes were
recorded: can't confirm it's unchanged" (matching entries record none, as
0.6.6.2's do) or "no save record: Valhuntir can't confirm it saved this file
or that it's unchanged". list_reports never opens a path built from a record.
Both writers build the entry with vhir_cli's one save_record helper, so a save
outside reports/ is recorded as "../<name>" and never names a reports/ file.
All values are synthetic."""

from __future__ import annotations

import hashlib
import json

import pytest

from .test_report_grounded import _finding, _saved, make  # noqa: F401

UNCHANGED = "unchanged"
CHANGED = "changed since it was saved"
NO_HASH = "saved before hashes were recorded: can't confirm it's unchanged"
NO_RECORD = (
    "no save record: Valhuntir can't confirm it saved this file or that it's unchanged"
)
BODY = "# R\n\nSee F-tester-001.\n"


def _labels(tool) -> dict[str, str | None]:
    got = tool["list_reports"]()
    assert "error" not in got, got
    return {r["filename"]: r.get("note") for r in got["reports"]}


def _append(case, name: str, *lines) -> None:
    (case / "audit").mkdir(exist_ok=True)
    with (case / "audit" / name).open("a") as f:
        for line in lines:
            f.write((line if isinstance(line, str) else json.dumps(line)) + "\n")


def _entry(tool: str, filename, sha=None) -> dict:
    summary = {"status": "saved", "filename": filename}
    if sha is not None:
        summary["sha256"] = sha
    return {"ts": "2026-12-01T00:00:00+00:00", "tool": tool,
            "params": {"filename": filename}, "result_summary": summary}  # fmt: skip


def _hand(case, name: str, data: bytes) -> str:
    (case / "reports").mkdir(exist_ok=True)
    (case / "reports" / name).write_bytes(data)
    return hashlib.sha256(data).hexdigest()


# state 1: the file save_report wrote, as it wrote it
def test_state1_a_save_report_file_is_unchanged(make):
    rs, case, tool = make(findings=[_finding("F-tester-001")])
    _saved(tool["save_report"](filename="r.md", content=BODY, profile="full"), case)
    assert _labels(tool) == {"r.md": UNCHANGED}


# state 2: the same file edited after the save
def test_state2_a_saved_file_edited_after_is_changed_since_it_was_saved(make):
    rs, case, tool = make(findings=[_finding("F-tester-001")])
    _saved(tool["save_report"](filename="r.md", content=BODY, profile="full"), case)
    with (case / "reports" / "r.md").open("a") as f:
        f.write("added by hand\n")
    assert _labels(tool) == {"r.md": CHANGED}


# state 3: 0.6.6.2's save_report entries, as 0.6.6.2 saved them (no sha256;
# an omitted profile recorded as "")
@pytest.mark.parametrize(
    "filename,profile", [("mcp-full.md", "full"), ("mcp-omitted.md", "")]
)
def test_state3_a_0662_entry_with_no_sha256_is_saved_before_hashes(
    make, filename, profile
):
    rs, case, tool = make()
    _hand(case, filename, b"# 0.6.6.2 report\n")
    _append(case, "report-mcp.jsonl", {
        "ts": "2026-12-01T17:47:54.324862+00:00", "mcp": "report-mcp", "tool": "save_report",
        "audit_id": "report-tester-20261201-01m8sbgrjm6ga54669q7x2x159", "examiner": "tester",
        "case_id": "", "source": "mcp_server",
        "params": {"filename": filename, "profile": profile, "characters": 28},
        "result_summary": {"status": "saved", "filename": filename}})  # fmt: skip
    assert _labels(tool) == {filename: NO_HASH}


# state 4: a file no writer recorded; the old wording is gone
def test_state4_a_file_no_writer_recorded_has_no_save_record(make):
    rs, case, tool = make()
    _hand(case, "hand.md", b"# Written by hand\n")
    got = tool["list_reports"]()
    assert _labels(tool) == {"hand.md": NO_RECORD}
    assert "not a report of this case" not in json.dumps(got)


# a sha256 recorded for one filename doesn't vouch for a copy under another
def test_a_sha256_recorded_for_another_filename_does_not_match(make):
    rs, case, tool = make(findings=[_finding("F-tester-001")])
    text = _saved(
        tool["save_report"](filename="r.md", content=BODY, profile="full"), case
    )
    _hand(case, "copy.md", text.encode())
    assert _labels(tool) == {"r.md": UNCHANGED, "copy.md": NO_RECORD}


# any matching entry's sha256 matching is enough; entries with no sha256 don't
# outweigh one that records a different sha256
def test_any_recorded_sha256_decides_among_entries_for_one_file(make):
    rs, case, tool = make()
    sha_a = _hand(case, "a.md", b"a now\n")
    _hand(case, "b.md", b"b now\n")
    old = hashlib.sha256(b"before\n").hexdigest()
    _append(case, "report-mcp.jsonl", _entry("save_report", "a.md", old),
            _entry("save_report", "a.md", sha_a.upper()),
            _entry("save_report", "b.md"), _entry("save_report", "b.md", old))  # fmt: skip
    assert _labels(tool) == {"a.md": UNCHANGED, "b.md": CHANGED}


# the recorded path is compared after lexical normalisation
def test_a_recorded_path_is_normalised_lexically(make):
    rs, case, tool = make()
    sha = _hand(case, "n.md", b"n\n")
    _append(case, "report-mcp.jsonl", _entry("save_report", "./n.md", sha))
    assert _labels(tool) == {"n.md": UNCHANGED}


# lines the reader can't use count as no entry: bad JSON, a non-object, another
# tool's entry, a result_summary that isn't an object, a filename that isn't a
# string, an entry of the other writer's tool in the wrong file
def test_unusable_audit_lines_are_no_save_record(make):
    rs, case, tool = make()
    sha = _hand(case, "j.md", b"j\n")
    other = _entry("generate_report", "j.md", sha)
    not_dict = dict(_entry("save_report", "j.md", sha), result_summary=["j.md", sha])
    not_str = _entry("save_report", ["j.md"], sha)
    _append(case, "report-mcp.jsonl", "{not json", "[]", "null", other, not_dict, not_str,
            _entry("vhir report --save", "j.md", sha))  # fmt: skip
    _append(case, "vhir-cli.jsonl", "{", _entry("save_report", "j.md", sha))
    assert _labels(tool) == {"j.md": NO_RECORD}


# `vhir report --save` into reports/, through the CLI's own save path
@pytest.mark.parametrize("name", ["cli.txt", "cli.json"])
def test_a_cli_save_into_reports_is_unchanged(make, name):
    from vhir_cli.commands import report as cli

    rs, case, tool = make()
    cli._save_output(case, name, "# CLI report\n", None)
    assert _labels(tool) == {name: UNCHANGED}


# `vhir report --save <case>/top.txt` doesn't vouch for a reports/top.txt, the
# same bytes or not
@pytest.mark.parametrize("same", [True, False], ids=["same-bytes", "other-bytes"])
def test_a_cli_save_outside_reports_does_not_verify_a_reports_file(make, same):
    from vhir_cli.commands import report as cli

    rs, case, tool = make()
    cli._save_output(case, str(case / "top.txt"), "# CLI report\n", None)
    _hand(case, "top.txt", b"# CLI report\n" if same else b"# other\n")
    assert _labels(tool) == {"top.txt": NO_RECORD}


# a "../top.txt" record names <case>/top.txt, never reports/top.txt, and
# list_reports doesn't open it: it carries reports/top.txt's sha256 and
# <case>/top.txt doesn't exist (an open of it would fail the call)
def test_a_record_outside_reports_is_never_opened_or_matched(make):
    rs, case, tool = make()
    sha = _hand(case, "top.txt", b"top\n")
    _append(case, "vhir-cli.jsonl", _entry("vhir report --save", "../top.txt", sha))
    assert not (case / "top.txt").exists()
    assert _labels(tool) == {"top.txt": NO_RECORD}


# one save-recording path: save_report's result_summary is vhir_cli's
# save_record of the file it wrote, as the CLI's is
def test_both_writers_record_save_record_of_the_file_written(make):
    from vhir_cli.commands import report as cli

    rs, case, tool = make(findings=[_finding("F-tester-001")])
    _saved(tool["save_report"](filename="r.md", content=BODY, profile="full"), case)
    cli._save_output(case, str(case / "top.txt"), "# CLI\n", None)
    cli._save_output(case, "sub/deep.txt", "# CLI\n", None)
    mcp = [
        json.loads(x)
        for x in (case / "audit" / "report-mcp.jsonl").read_text().splitlines()
    ]
    vc = [
        json.loads(x)
        for x in (case / "audit" / "vhir-cli.jsonl").read_text().splitlines()
    ]
    assert [e["result_summary"] for e in mcp if e["tool"] == "save_report"] == [
        cli.save_record(case, case / "reports" / "r.md")
    ]
    assert [e["result_summary"] for e in vc] == [
        cli.save_record(case, case / "top.txt"),
        cli.save_record(case, case / "reports" / "sub" / "deep.txt")]  # fmt: skip
    assert [e["result_summary"]["filename"] for e in vc] == [
        "../top.txt",
        "sub/deep.txt",
    ]


def test_report_mcp_guidance_says_what_to_do_with_each_label():
    from sift_common.instructions import REPORT_MCP

    for text in ("list_reports", "unchanged", "tell the examiner"):
        assert text in REPORT_MCP, text
