"""An unquoted path's end. A body
path's end is ambiguous when a later word in its clause holds a backslash (a
clause ends at a line end, a , ; or |, or a word holding a drive or starting a
UNC path or a registry root; not at a sentence end): it grounds only when
every reading of it (each end up to that word) is grounded, and is refused
otherwise, asking for backticks. A source's prose path holds all its
readings; a record field that is wholly one path (fewer than two words after
its last backslash word) holds only that path. Paths in quotes are the text
between them; text after a closing quote that holds a backslash makes the
end ambiguous too, and each quoted path is read on its own. All values are
synthetic."""

from __future__ import annotations

import time

import pytest

from .test_report_grounded import (  # noqa: F401
    _finding,
    _ioc,
    _refused,
    _saved,
    make,
)
from .test_report_grounded_r5 import SPACED, UNTOLD

EXE = r"C:\Users\bob\evil.exe"
KEY = r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run"
UNC = r"\\fs01\share\evil.exe"
# (what a source says, what a body says): each names a later backslash on the
# path's line, in a word that isn't the next one
LATER = {
    "domain-user": (f"{EXE} was run by CORP\\bob.", f"{EXE} ran as CORP\\bob."),
    "registry-key": (
        f"{EXE} was set to start in {KEY}.",
        f"{EXE} ran and then set {KEY}.",
    ),
    "unc-path": (f"{EXE} was copied out to {UNC}.", f"{EXE} ran from a copy at {UNC}."),
}
PLAIN = (f"Ran {EXE} on WKSTN05.", f"{EXE} ran.")


def _save(tool, body: str, name: str = "r.md") -> dict:
    return tool["save_report"](filename=name, content=body, profile="full")


def _one(make, observation):  # noqa: F811
    return make(findings=[_finding("F-tester-001", observation=observation)])


# A later backslash word in a source leaves the path's own end held; in a
# body, a registry root or a UNC path ends the clause (the path saves), while
# a DOMAIN\user word makes the end ambiguous (refused, asking for backticks:
# fail closed, as CORP\bob can't be told from a folder)
@pytest.mark.parametrize("where", ["source", "body", "both"])
@pytest.mark.parametrize("later", list(LATER))
def test_n1_a_later_backslash_on_the_line(make, later, where):  # noqa: F811
    source = LATER[later][0] if where != "body" else PLAIN[0]
    said = LATER[later][1] if where != "source" else PLAIN[1]
    rs, case, tool = _one(make, source)
    got = _save(tool, f"# Report\n\nF-tester-001: {said}\n")
    if later == "domain-user" and where != "source":
        _refused(got, case, [EXE, UNTOLD])
    else:
        _saved(got, case)


# A spaced path in a source is held whole when a later backslash on its line
# comes after its end
def test_n3_a_spaced_source_path_before_a_later_backslash_is_held(make):  # noqa: F811
    rs, case, tool = _one(make, f"{SPACED} was run by CORP\\bob.")
    _saved(_save(tool, f"# Report\n\nF-tester-001: `{SPACED}` ran.\n"), case)


X86 = r"C:\Program Files (x86)\Vendor\tool.exe"
DAS = r"C:\Documents and Settings\bob\evil.exe"
VS = r"C:\Program Files\Microsoft Visual Studio\Common7\devenv.exe"
RUN_ON, RUN_ON_IDS = [SPACED, X86, DAS, VS], ["one", "x86", "das", "vs"]


# A prose source that names a spaced path unquoted holds every
# reading of it: the same path unquoted in a body grounds (each of its
# readings is held), so does its first part in backticks (accepted: a path in
# backticks can ground on the leading words of a spaced path written unquoted
# in a source), and the whole path in backticks
@pytest.mark.parametrize("path", RUN_ON, ids=RUN_ON_IDS)
def test_n2_a_prose_source_holds_every_reading_of_a_spaced_path(make, path):  # noqa: F811
    rs, case, tool = _one(make, f"Ran {path} on WKSTN05.")
    first = path.split(" ")[0]
    _saved(_save(tool, f"# Report\n\nF-tester-001: {path} ran.\n", "a.md"), case)
    _saved(_save(tool, f"# Report\n\nF-tester-001: `{first}` ran.\n", "b.md"), case)
    _saved(_save(tool, f"# Report\n\nF-tester-001: `{path}` ran.\n", "c.md"), case)


# A (x86) path not held is refused, though a prose source names
# another path under C:\Program (not every reading of it is held)
def test_n4_an_x86_path_is_not_grounded_by_another_program_path(make):  # noqa: F811
    rs, case, tool = _one(make, f"Ran {X86} on WKSTN05.")
    body = "# Report\n\nF-tester-001: C:\\Program Files (x86)\\Evil\\evil.exe ran.\n"
    _refused(_save(tool, body), case, [UNTOLD])


# (x86) unquoted with only a C:\Program prose source (another path)
# is refused; with the whole path in a prose source it saves (n2)
def test_n6_an_x86_path_with_only_a_program_source_is_refused(make):  # noqa: F811
    rs, case, tool = _one(make, f"Ran {SPACED} on WKSTN05.")
    body = f"# Report\n\nF-tester-001: {X86} ran.\n"
    _refused(_save(tool, body), case, [X86, UNTOLD])


# A DOMAIN\user word right after the path makes its end ambiguous:
# refused, naming the path and asking for backticks (fail closed)
def test_n5_a_domain_user_word_after_a_path_makes_its_end_ambiguous(make):  # noqa: F811
    rs, case, tool = _one(make, PLAIN[0])
    body = f"# Report\n\nF-tester-001: {EXE} as CORP\\bob ran.\n"
    _refused(_save(tool, body), case, [EXE, UNTOLD])


DEFENDER = r"C:\ProgramData\Microsoft\Windows Defender Advanced Threat Protection"


# A 4-word folder no longer reads as its first part:
# the body's other file under it is refused
def test_c1_a_long_spaced_folder_is_not_grounded_by_its_first_part(make):  # noqa: F811
    rs, case, tool = _one(make, f"Ran {DEFENDER}\\MsSense.exe.")
    body = f"# Report\n\nF-tester-001: {DEFENDER}\\Evil.exe ran.\n"
    _refused(_save(tool, body), case, [f"{DEFENDER}\\Evil.exe", UNTOLD])


# A path in backticks grounds on the leading words of a
# spaced path a source writes unquoted
def test_c2_a_backticked_first_part_grounds_on_an_unquoted_source(make):  # noqa: F811
    rs, case, tool = _one(make, f"Ran {DEFENDER}\\MsSense.exe.")
    body = "# Report\n\nF-tester-001: `C:\\ProgramData\\Microsoft\\Windows` ran.\n"
    _saved(_save(tool, body), case)


# HKLM inside a path (not a word starting a registry root) doesn't
# end the clause: the path runs on as one, refused by its whole name unless
# a source holds every reading
@pytest.mark.parametrize("held", [False, True], ids=["other", "held"])
def test_c3_hklm_inside_a_path_stays_a_path(make, held):  # noqa: F811
    path = r"C:\x\HKLM tools\y.exe"
    source = path if held else r"C:\x\other.exe"
    rs, case, tool = _one(make, f"Ran {source} on WKSTN05.")
    got = _save(tool, f"# Report\n\nF-tester-001: {path} ran.\n")
    if held:
        _saved(got, case)
    else:
        _refused(got, case, [path, UNTOLD])


# A word past the 16th of a clause that holds a backslash makes
# the end ambiguous whatever the source holds
def test_c4_a_backslash_past_the_clause_cap_refuses_the_path(make):  # noqa: F811
    rs, case, tool = _one(make, PLAIN[0])
    words = " ".join(["ran"] * 16)
    body = f"# Report\n\nF-tester-001: {EXE} {words} as CORP\\bob.\n"
    _refused(_save(tool, body), case, [EXE, UNTOLD])
    body = f"# Report\n\nF-tester-001: {EXE} {words}.\n"
    _saved(_save(tool, body), case)


GOOD, EVIL = r"C:\Windows\Temp\good.exe", r"C:\Windows\Temp\evil.exe"


# Two quoted paths joined by → - or + are each read: the
# second, unrecorded, is refused; both recorded, the join saves (control)
@pytest.mark.parametrize("both", [False, True], ids=["good-only", "both"])
@pytest.mark.parametrize("join", ["→", "-", "+"], ids=["arrow", "hyphen", "plus"])
def test_j1_quoted_paths_joined_are_each_read(make, join, both):  # noqa: F811
    held = f"{GOOD} and {EVIL}" if both else GOOD
    rs, case, tool = _one(make, f"Ran {held} on WKSTN05.")
    got = _save(tool, f"# Report\n\nF-tester-001: `{GOOD}`{join}`{EVIL}` ran.\n")
    if both:
        _saved(got, case)
    else:
        _refused(got, case, [EVIL])


# A quote inside a path ends no reading of it: a single
# quote, and a backtick inside a double-backtick span, are read with the text
# after them; the recorded path saves (control)
@pytest.mark.parametrize(
    "o, c",
    [("'", "'"), ("``", "``")],
    ids=["single-quote", "double-backtick"],
)
def test_q1_a_quote_inside_a_path_is_read_on(make, o, c):  # noqa: F811
    mark = "'" if o == "'" else "`"
    good = f"C:\\Users\\O{mark}Brien\\good.exe"
    evil = f"C:\\Users\\O{mark}Brien\\evil.exe"
    rs, case, tool = _one(make, f"Ran {o}{good}{c} on WKSTN05.")
    body = "# Report\n\nF-tester-001: {} ran.\n"
    _refused(_save(tool, body.format(o + evil + c)), case, [UNTOLD])
    _saved(_save(tool, body.format(o + good + c)), case)


# A 2 MiB paragraph of one recorded path repeated saves
# in time that grows with its size, not faster. The masking took, at the
# base, 16.6 s at 1.12 MB and 45.7 s at 2.24 MB (time growing as about the
# 1.5th power of size); one pass reads it in linear time. The bound is on
# growth, so the runner's load cancels out: 2 MiB against 128 KiB, 16 times
# the size, takes about 16 times as long when linear and about 60 times at
# the base; GROWTH (16 to the power 1.25) sits between. CEILING catches a
# save grown slower as a whole: the 2 MiB save takes 3 s to 10 s on the
# machines measured (a laptop, CI runners under load), so about 3 times that
GROWTH = 32.0
CEILING = 30.0


def test_t1_a_2mib_paragraph_of_repeated_paths_saves_in_bounded_time(make):  # noqa: F811
    rs, case, tool = _one(make, PLAIN[0])
    line = f"{EXE} ran. "
    took = {}
    for kib in (128, 2048):
        body = "# Report\n\nF-tester-001: " + line * (kib * 1024 // len(line) + 1)
        t0 = time.monotonic()
        got = _save(tool, body + "\n")
        took[kib] = time.monotonic() - t0
        _saved(got, case)
    growth = took[2048] / took[128]
    print(
        f"t1: 128 KiB {took[128]:.2f} s, 2 MiB {took[2048]:.2f} s, growth {growth:.1f}, bound {GROWTH}"
    )
    assert growth < GROWTH, took
    assert took[2048] < CEILING, took


CMDLINE = r"C:\Windows\System32\cmd.exe /c whoami"


# A field that is a path and then two or more words is prose: the exe named
# alone grounds from it (and the whole command line, quoted, still does)
@pytest.mark.parametrize(
    "said",
    [r"C:\Windows\System32\cmd.exe ran.", f"`{CMDLINE}` ran."],
    ids=["exe-alone", "quoted-command-line"],
)
def test_w1_a_field_that_is_more_than_a_path_is_read_as_prose(make, said):  # noqa: F811
    rs, case, tool = make(
        findings=[_finding("F-tester-001")],
        iocs=[_ioc("IOC-tester-001", CMDLINE, "process:command-line")],
    )
    _saved(_save(tool, f"# Report\n\nF-tester-001: {said}\n"), case)


# A path and one word is still one whole field: the exe alone
# doesn't ground (fail closed)
def test_w3_a_path_and_one_word_is_still_one_field(make):  # noqa: F811
    exe = r"C:\Windows\System32\cmd.exe"
    rs, case, tool = make(
        findings=[_finding("F-tester-001")],
        iocs=[_ioc("IOC-tester-001", f"{exe} /c", "process:command-line")],
    )
    _refused(_save(tool, f"# Report\n\nF-tester-001: {exe} ran.\n"), case, [exe])


# A field that is exactly one spaced path holds that path only: it
# grounds whole, never its first part, and unquoted in a body it is refused
# (not every reading is held)
@pytest.mark.parametrize("path", RUN_ON, ids=RUN_ON_IDS)
def test_w2_a_field_that_is_one_spaced_path_is_still_whole(make, path):  # noqa: F811
    rs, case, tool = make(
        findings=[_finding("F-tester-001")],
        iocs=[_ioc("IOC-tester-001", path, "file-path")],
    )
    first = path.split(" ")[0]
    _refused(_save(tool, f"# Report\n\nF-tester-001: `{first}` ran.\n"), case, [first])
    _refused(_save(tool, f"# Report\n\nF-tester-001: {path} ran.\n"), case, [UNTOLD])
    _saved(_save(tool, f"# Report\n\nF-tester-001: `{path}` ran.\n"), case)
