"""Two rules. (1) A Windows path with a space is judged whole, never on its first
part: a path in quotes (" ' or a backtick) is the text between them; a record
field that is wholly a path (an IOC's value, an evidence path) is the whole
field; an unquoted path that runs on past a space to another backslash has an
end that can't be told, so it grounds nothing and is refused; an unspaced
path grounds as before. (2) An id inside a path grounded whole is part of
that path, not a citation; an id inside a path no source holds is still
judged. All values are synthetic."""

from __future__ import annotations

import pytest

from .test_report_grounded import (  # noqa: F401
    _finding,
    _ioc,
    _refused,
    _saved,
    make,
)

SPACED = r"C:\Program Files\Vendor\tool.exe"
OTHER = r"C:\Program Files\Evil\evil.exe"
FIRST = "C:\\Program"
UNTOLD = "put it in backticks"


def _save(tool, body: str) -> dict:
    return tool["save_report"](filename="r.md", content=body, profile="full")


def _spaced_case(make, held):  # noqa: F811
    return make(
        findings=[_finding("F-tester-001")],
        iocs=[_ioc("IOC-tester-001", held, "file-path")],
    )


# A spaced path whose first part a record holds is accepted today;
# unquoted, the refusal says its end can't be told; quoted, it names the path
@pytest.mark.parametrize(
    "written, named",
    [(f"Then {OTHER} ran.", [FIRST, UNTOLD]), (f"Then `{OTHER}` ran.", [OTHER])],
    ids=["unquoted", "quoted"],
)
def test_s1_a_spaced_path_is_not_grounded_by_its_first_part(make, written, named):  # noqa: F811
    rs, case, tool = _spaced_case(make, SPACED)
    body = f"# Report\n\nF-tester-001 found it. {written}\n"
    _refused(_save(tool, body), case, named)


# Unquoted, a spaced path is refused even when a record holds it
# whole: its end can't be told from the text (fail closed); an unclosed quote
# is unquoted
@pytest.mark.parametrize(
    "written",
    [f"Then {SPACED} ran.", f"Then {SPACED}", f"Then `{SPACED} ran."],
    ids=["mid-sentence", "line-end", "unclosed-quote"],
)
def test_s2_an_unquoted_spaced_path_is_refused_even_when_held_whole(make, written):  # noqa: F811
    rs, case, tool = _spaced_case(make, SPACED)
    body = f"# Report\n\nF-tester-001 found it. {written}\n"
    _refused(_save(tool, body), case, [FIRST, UNTOLD])


# A record field that is wholly a path with a space in its last part
# grounds that path, not its first part
def test_s3_a_whole_field_path_does_not_ground_its_first_part(make):  # noqa: F811
    held = r"C:\Users\bob\My Documents"
    rs, case, tool = _spaced_case(make, held)
    body = "# Report\n\nF-tester-001 found C:\\Users\\bob\\My Pictures in use.\n"
    _refused(_save(tool, body), case, ["C:\\Users\\bob\\My"])
    _saved(_save(tool, f"# Report\n\nF-tester-001 found `{held}` in use.\n"), case)


# (1) a spaced path in quotes grounds when a record holds it whole
@pytest.mark.parametrize("q", ["`", '"', "'"], ids=["backtick", "double", "single"])
def test_s4_a_quoted_spaced_path_held_whole_saves(make, q):  # noqa: F811
    rs, case, tool = _spaced_case(make, SPACED)
    body = f"# Report\n\nF-tester-001 found it: {q}{SPACED}{q} ran.\n"
    _saved(_save(tool, body), case)


# An unspaced path in a sentence grounds as before, a second path
# after it in the same sentence too, and in markdown bold
def test_s5_an_unspaced_path_still_grounds(make):  # noqa: F811
    a, b = r"C:\Windows\Temp\evil.exe", r"C:\Windows\Temp\b.exe"
    rs, case, tool = make(
        findings=[_finding("F-tester-001", observation=f"Ran {a} and {b} on WKSTN05.")]
    )
    body = (
        f"# Report\n\nF-tester-001: {a} ran at 08:00, then {a} and {b} ran. "
        f"**{b}** stayed.\n"
    )
    _saved(_save(tool, body), case)


EXPORT = r"C:\exports\case_F-tester-999_notes.txt"


# An id inside a path an approved record holds is part of the path
# (this once saved; reading the id's emphasis refuses it)
@pytest.mark.parametrize("q", ["", "`"], ids=["plain", "backtick"])
def test_p1_an_id_inside_a_grounded_path_is_not_a_citation(make, q):  # noqa: F811
    rs, case, tool = make(
        findings=[_finding("F-tester-001", observation=f"Copied to {EXPORT} by bob.")]
    )
    body = f"# Report\n\nF-tester-001: the data went to {q}{EXPORT}{q}.\n"
    _saved(_save(tool, body), case)


# The same id in emphasis, and inside a path no source holds, is
# still judged
@pytest.mark.parametrize(
    "written",
    ["_F-tester-999_", r"C:\exports\other_F-tester-999_x.txt"],
    ids=["emphasis", "ungrounded-path"],
)
def test_p2_an_id_in_emphasis_or_an_ungrounded_path_is_judged(make, written):  # noqa: F811
    rs, case, tool = make(
        findings=[_finding("F-tester-001", observation=f"Copied to {EXPORT} by bob.")]
    )
    body = f"# Report\n\nF-tester-001: also {written}.\n"
    _refused(_save(tool, body), case, ["F-tester-999"])


GUIDE = "write paths with spaces in backticks"


# (1) the writer is told: save_report's description and generate_report's
# writing guidance both hold the line
def test_g1_the_writer_is_told_to_backtick_spaced_paths(make):  # noqa: F811
    rs, case, fns = make(findings=[_finding("F-tester-001")])
    tools = {t.name: t for t in rs.create_server()._tool_manager.list_tools()}
    assert GUIDE in tools["save_report"].description
    assert GUIDE in fns["generate_report"](profile="full")["writing_guidance"]
