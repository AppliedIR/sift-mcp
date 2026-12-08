"""save_report reads a body with CRLF or lone CR line ends as it reads one
with LF: it turns them into LF once, before the body is split into
paragraphs and its paths are read, so a path's clause ends at a blank line
and a TODO's values count only in the paragraph that cites it, whatever the
line ends. The saved report has LF line ends. A quote that doesn't close on
its line isn't read as one: the refusal says to put the path in backticks on
one line, and the writer is told why. All values are synthetic."""

from __future__ import annotations

import pytest

from .test_report_grounded import (  # noqa: F401
    _finding,
    _ioc,
    _refused,
    _saved,
    _todo,
    make,
)

ENDS = ["\r\n", "\r", "\n"]
END_IDS = ["crlf", "cr", "lf"]
EVIL = r"C:\Program Files\Evil\evil.exe"
ONE_LINE = "put it in backticks on one line"
WHY = "A quote that doesn't close on its line isn't read as one"
BODIES = {
    "account": (r"C:\x\a.exe", "F-tester-001: C:\\x\\a.exe ran.{n}{n}"
                "The account was CORP\\bob.{n}"),
    "logs": (r"C:\Tools\a.exe", "F-tester-001: the task ran C:\\Tools\\a.exe.{n}{n}"
             "Logs went to logs\\out.txt.{n}"),
}  # fmt: skip


def _save(tool, body: str, name: str = "r.md") -> dict:
    return tool["save_report"](filename=name, content=body, profile="full")


def _lines(n: str, *paragraphs: str) -> str:
    return n.join(["# Report", "", *[x for p in paragraphs for x in (p, "")]])


def _mixed(*paragraphs: str) -> str:
    """As _lines, each line ending CRLF, LF and CR in turn: a CR never comes
    right before an LF, which would be one CRLF."""
    rows = ["# Report", "", *[x for p in paragraphs for x in (p, "")]]
    return "".join(r + ("\r\n", "\n", "\r")[i % 3] for i, r in enumerate(rows))


def _saved_bytes(got: dict, case) -> bytes:
    """The saved report as bytes: read as text, CR and CRLF would read as LF."""
    _saved(got, case)
    return (case / "reports" / got["filename"]).read_bytes()


# A recorded path's clause ends at a blank line with any line ends: the
# next paragraph's backslash word isn't read as part of it (at the head before
# this fix a CRLF or CR body was one paragraph, so the path had two readings
# and was refused); LF is the control
@pytest.mark.parametrize("n", ENDS, ids=END_IDS)
@pytest.mark.parametrize("shape", sorted(BODIES))
def test_c1_a_path_clause_ends_at_a_blank_line_with_any_line_ends(make, shape, n):
    held, body = BODIES[shape]
    rs, case, tool = make(
        findings=[_finding("F-tester-001", observation=f"Ran {held}.")]
    )
    _saved(_save(tool, "# Report" + n + n + body.format(n=n)), case)


# A TODO's value counts only in the paragraph that cites the TODO, with
# any line ends (a CRLF or CR body was one paragraph, so its id anywhere
# grounded the value everywhere)
@pytest.mark.parametrize("n", ENDS, ids=END_IDS)
def test_c2_a_todo_value_needs_its_id_in_its_paragraph_with_any_line_ends(make, n):
    rs, case, tool = make(
        findings=[_finding("F-tester-001")],
        todos=[_todo("TODO-tester-001", "check the logs of 198.51.100.44")],
    )
    body = _lines(
        n,
        "See F-tester-001. Host 198.51.100.44 was not examined.",
        "Open: TODO-tester-001.",
    )
    _refused(_save(tool, body), case, ["198.51.100.44"])


# The paragraph citing the TODO grounds its value, with any line ends
@pytest.mark.parametrize("n", ENDS, ids=END_IDS)
def test_c3_a_todo_value_in_the_citing_paragraph_saves_with_any_line_ends(make, n):
    rs, case, tool = make(
        findings=[_finding("F-tester-001")],
        todos=[_todo("TODO-tester-001", "check the logs of 198.51.100.44")],
    )
    body = _lines(
        n, "See F-tester-001.", "Not examined: 198.51.100.44 (TODO-tester-001)."
    )
    _saved(_save(tool, body), case)


# The saved report has LF line ends, its body as written with LF (read as
# bytes)
@pytest.mark.parametrize("n", ["\r\n", "\r"], ids=["crlf", "cr"])
def test_c4_the_saved_report_has_lf_line_ends(make, n):
    rs, case, tool = make(findings=[_finding("F-tester-001")])
    body = _lines(n, "See F-tester-001.", "Nothing else was found.")
    saved = _saved_bytes(_save(tool, body), case)
    assert b"\r" not in saved, saved[:80]
    want = _lines("\n", "See F-tester-001.", "Nothing else was found.").encode()
    assert saved.startswith(want), saved[:80]


# A body mixing CRLF, LF and CR line ends: a TODO's value counts only in the
# paragraph that cites it
def test_c5_a_todo_value_needs_its_id_in_its_paragraph_in_a_mixed_body(make):
    rs, case, tool = make(
        findings=[_finding("F-tester-001")],
        todos=[_todo("TODO-tester-001", "check the logs of 198.51.100.44")],
    )
    body = _mixed(
        "See F-tester-001. Host 198.51.100.44 was not examined.",
        "Open: TODO-tester-001.",
    )
    _refused(_save(tool, body), case, ["198.51.100.44"])


# A body mixing CRLF, LF and CR line ends is saved with LF line ends
def test_c6_a_mixed_body_is_saved_with_lf_line_ends(make):
    rs, case, tool = make(findings=[_finding("F-tester-001")])
    body = _mixed("See F-tester-001.", "Nothing else was found.")
    saved = _saved_bytes(_save(tool, body), case)
    assert b"\r" not in saved, saved[:80]
    want = _lines("\n", "See F-tester-001.", "Nothing else was found.").encode()
    assert saved.startswith(want), saved[:80]


# A backticked path split by a line break is read unquoted (its quote
# doesn't close on its line); the refusal says to put it in backticks on one
# line. Written on one line it saves (control)
@pytest.mark.parametrize("n", ["\n", "\r\n"], ids=["lf", "crlf"])
def test_b1_a_backticked_path_split_by_a_line_break_is_told_one_line(make, n):
    rs, case, tool = make(
        findings=[_finding("F-tester-001")],
        iocs=[_ioc("IOC-tester-001", EVIL, "file-path")],
    )
    split = EVIL.replace(" ", n, 1)
    got = _save(tool, f"# Report{n}{n}F-tester-001: `{split}` ran.{n}", "a.md")
    _refused(got, case, [f"{EVIL}: its end is ambiguous; {ONE_LINE}"])
    _saved(_save(tool, f"# Report\n\nF-tester-001: `{EVIL}` ran.\n", "b.md"), case)


# save_report's description and generate_report's writing guidance say a
# quote must close on its line, and why
@pytest.mark.parametrize("line", ["the whole path inside them and on one line", WHY])
def test_b2_the_writer_is_told_a_quote_closes_on_its_line(make, line):
    rs, case, fns = make(findings=[_finding("F-tester-001")])
    tools = {t.name: t for t in rs.create_server()._tool_manager.list_tools()}
    said = fns["generate_report"](profile="full")["writing_guidance"]
    assert line in " ".join(tools["save_report"].description.split())
    assert line in " ".join(said.split())
