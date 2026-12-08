"""(1) In a report
body any space between words (a line break, NBSP or another Unicode space) is
spacing and never ends a path's clause, so a path split by one has both
readings and is refused unless every reading is grounded, and the refusal
names it on one line; a source's clause still ends at a line break. (2) Only
a real hive name (HKLM, HKCU, HKU, HKCR, HKCC and the five HKEY_ names) or a
UNC path's \\ ends a clause; any other HKEY_ word is an ordinary word. The
writer is told: a line break doesn't end a path, words after a closing
backtick aren't read as part of that path, and registry keys and UNC paths
aren't checked. Rows pin: a lower-case drive path is
unread, and a whole field past the clause's 16th word is read as prose.
All values are synthetic."""

from __future__ import annotations

import pytest

from .test_report_grounded import (  # noqa: F401
    _finding,
    _ioc,
    _refused,
    _saved,
    make,
)
from .test_report_grounded_r5 import FIRST, UNTOLD

GOOD = r"C:\Program Files\Evil\good.exe"
EVIL = r"C:\Program Files\Evil\evil.exe"
SPACES = ["\n", "\r\n", "\u00a0", "\u2009", "\u3000"]
SPACE_IDS = ["newline", "crlf", "nbsp", "thin", "ideographic"]
ROOT = r"C:\root"
HIVES = [
    "HKLM",
    "HKCU",
    "HKU",
    "HKCR",
    "HKCC",
    "HKEY_LOCAL_MACHINE",
    "HKEY_CURRENT_USER",
    "HKEY_USERS",
    "HKEY_CLASSES_ROOT",
    "HKEY_CURRENT_CONFIG",
]


def _save(tool, body: str, name: str = "r.md") -> dict:
    return tool["save_report"](filename=name, content=body, profile="full")


def _one(make, observation):  # noqa: F811
    return make(findings=[_finding("F-tester-001", observation=observation)])


def _body(said: str) -> str:
    return f"# Report\n\nF-tester-001: {said} ran.\n"


# An unrecorded spaced path split by a line break or a non-ASCII
# space in a body has both readings: refused (before, its first part,
# held by the source's prose, was its one reading and it saved)
@pytest.mark.parametrize("sp", SPACES, ids=SPACE_IDS)
def test_s1_a_body_path_split_by_any_space_is_ambiguous(make, sp):  # noqa: F811
    rs, case, tool = _one(make, f"Ran {GOOD} at boot.")
    got = _save(tool, _body(EVIL.replace(" ", sp, 1)))
    _refused(got, case, [FIRST, UNTOLD])


# The same path recorded whole is refused split (the split reading
# isn't the recorded one: fail closed) and saves in backticks (control)
@pytest.mark.parametrize("sp", SPACES, ids=SPACE_IDS)
def test_s2_a_recorded_path_split_in_a_body_is_refused(make, sp):  # noqa: F811
    rs, case, tool = _one(make, f"Ran {EVIL} at boot.")
    _refused(_save(tool, _body(EVIL.replace(" ", sp, 1)), "a.md"), case, [UNTOLD])
    _saved(_save(tool, _body(f"`{EVIL}`"), "b.md"), case)


# A source's clause still ends at a line break: a source that splits
# the path holds only its first part (refused whole, saved on that part)
def test_s3_a_source_split_by_a_line_break_holds_its_first_part(make):  # noqa: F811
    rs, case, tool = _one(make, "Ran " + EVIL.replace(" ", "\n", 1) + " at boot.")
    _refused(_save(tool, _body(f"`{EVIL}`"), "a.md"), case, [EVIL])
    _saved(_save(tool, _body(f"`{FIRST}`"), "b.md"), case)


# Words after a closing backtick aren't read as part of that path:
# a backticked first part saves with an unrecorded tail after it
def test_s4_words_after_a_closing_backtick_are_not_read(make):  # noqa: F811
    rs, case, tool = _one(make, f"Ran {GOOD} at boot.")
    _saved(_save(tool, _body(f"`{FIRST}` Files\\Evil\\evil.exe")), case)


# A refusal names a path split by any run of spaces on one
# line, the run shown as one space (its grounding is unchanged)
@pytest.mark.parametrize("sp", [*SPACES, "\t \t"], ids=[*SPACE_IDS, "tabs"])
def test_s5_a_split_path_is_named_on_one_line(make, sp):  # noqa: F811
    rs, case, tool = _one(make, f"Ran {GOOD} at boot.")
    got = _save(tool, _body(EVIL.replace(" ", sp, 1)))
    _refused(got, case, [UNTOLD])
    assert f"{EVIL}: {rs.UNTOLD}" in got["refused"], got["refused"]
    assert got["error"].split("\n")[1:-1] == got["refused"], got["error"]


# A made-up HKEY_ word is an ordinary word: the path before it has
# both readings, and the longer one isn't recorded (before, it ended the
# clause and the path saved on its first part)
@pytest.mark.parametrize("word", ["HKEY_FAKE", "HKEY_LOCAL_MACHINE_X"])
def test_h1_a_made_up_hkey_word_does_not_end_a_clause(make, word):  # noqa: F811
    rs, case, tool = _one(make, f"Ran {ROOT} on WKSTN05.")
    got = _save(tool, _body(f"{ROOT} {word}\\evil.exe"))
    _refused(got, case, [ROOT, UNTOLD])


# Pinned: a real hive or a UNC path ends the clause and
# what follows it isn't checked: the path saves on its first part
@pytest.mark.parametrize("word", [*HIVES, r"\\fs01"])
def test_h2_a_real_hive_or_unc_path_ends_a_clause(make, word):  # noqa: F811
    rs, case, tool = _one(make, f"Ran {ROOT} on WKSTN05.")
    _saved(_save(tool, _body(f"{ROOT} {word}\\evil.exe")), case)


# save_report's description and generate_report's writing
# guidance tell the writer each rule
@pytest.mark.parametrize(
    "line",
    [
        "a line break doesn't end it",
        "words after a closing backtick are not read as part of that path",
        "Registry keys and UNC paths are not checked",
    ],
    ids=["line-break", "after-backtick", "not-checked"],
)
def test_g2_the_writer_is_told(make, line):  # noqa: F811
    rs, case, fns = make(findings=[_finding("F-tester-001")])
    tools = {t.name: t for t in rs.create_server()._tool_manager.list_tools()}
    said = fns["generate_report"](profile="full")["writing_guidance"]
    assert line in " ".join(tools["save_report"].description.split())
    assert line in " ".join(said.split())


# Pinned: a lower-case drive path isn't read
def test_l1_a_lower_case_drive_path_is_not_read(make):  # noqa: F811
    rs, case, tool = _one(make, f"Ran {GOOD} at boot.")
    _saved(_save(tool, _body(r"c:\users\bob\evil.exe")), case)


# Pinned: a whole field with a backslash word past the
# clause's 16th is read as prose: the whole value in backticks is refused
# and its first part grounds
def test_w4_a_whole_field_past_the_clause_cap_is_read_as_prose(make):  # noqa: F811
    value = ROOT + " a\\b" * 17
    rs, case, tool = make(
        findings=[_finding("F-tester-001")],
        iocs=[_ioc("IOC-tester-001", value, "file-path")],
    )
    _refused(_save(tool, _body(f"`{value}`"), "a.md"), case, [value])
    _saved(_save(tool, _body(f"`{ROOT}`"), "b.md"), case)
