"""run_command holds an output option's value to where a run may write.

Whatever the case, an output path is refused under a protected path (~/.ssh,
~/.claude, ...) and at a dot-file or dot-folder directly in the home folder
(~/.bashrc, ~/.config/...), spelled in full, abbreviated or attached. With no
case, the rest may go to /tmp or the working folder, which for the gateway is
the home folder. An output named bare (``-o .bashrc``) is held the same way,
and so is one given to an output option in a cluster (``-uo<path>``, ``-ro x``).
mount's -o takes its options and od's, egrep's and fgrep's -o is a switch: none
is an output. tshark's -o takes a name:value preference: its value is held as an
output when the name has "file" in it. nmap's own output options (-oN, -oX,
-oS, -oG, -oA) are output options, their value given separately or attached.
The audit's file lists read an abbreviated output option as an output too.

Nothing runs: find_binary is stubbed, execute raises, and before_run stops the
call once every check has passed.
"""

import os
from unittest.mock import patch

import pytest
from sift_mcp import command_files
from sift_mcp.exceptions import DeniedBinaryError
from sift_mcp.security import get_output_flags, is_output_flag
from sift_mcp.tools.generic import run_command

HOME = os.path.expanduser("~")


class Reached(Exception):
    """The command passed every check: it would have run."""


def _stop(_timeout=None):
    raise Reached


def judge(command: list[str], case: str | None, cwd: str | None = None) -> str:
    """'refused: <the refusal>', or 'allowed' when every check passed. With
    case None no case is active."""
    with (
        patch("sift_mcp.tools.generic.find_binary", return_value="/usr/bin/true"),
        patch("sift_mcp.tools.generic.execute", side_effect=AssertionError("ran")),
        patch("sift_mcp.security.resolve_case_dir", return_value=""),
    ):
        try:
            run_command(command, case_dir=case, cwd=cwd, before_run=_stop)
        except (DeniedBinaryError, ValueError) as e:
            return f"refused: {e}"
        except Reached:
            return "allowed"
    raise AssertionError("run_command returned without running or refusing")


@pytest.fixture
def where(tmp_path):
    """The case folder, and a folder outside it."""
    case, out = tmp_path / "case", tmp_path / "elsewhere"
    case.mkdir()
    out.mkdir()
    return str(case), str(out)


# no case, run from the home folder: each writes into the home folder's settings
INTO_HOME_SETTINGS = {
    "sort-out-ssh": ["sort", "--out", f"{HOME}/.ssh/authorized_keys", "f"],
    "sort-o-ssh": ["sort", "-o", f"{HOME}/.ssh/x", "f"],
    "sort-output-eq-bashrc": ["sort", f"--output={HOME}/.bashrc", "f"],
    "time-outp-claude": ["time", "--outp", f"{HOME}/.claude/settings.json", "true"],
    "sort-o-attached-config": ["sort", f"-o{HOME}/.config/x", "f"],
}  # fmt: skip


@pytest.mark.parametrize(
    "command", list(INTO_HOME_SETTINGS.values()), ids=list(INTO_HOME_SETTINGS)
)
def test_red_with_no_case_an_output_into_the_homes_settings_is_refused(command):
    got = judge(command, None, cwd=HOME)
    assert got.startswith("refused: Refused (not a tool failure)"), got


@pytest.mark.parametrize(
    "path", [f"{HOME}/out.txt", "/tmp/x"], ids=["working-folder", "tmp"]
)
def test_ctl_with_no_case_an_output_to_a_plain_file_runs(path):
    assert judge(["sort", "-o", path, "f"], None, cwd=HOME) == "allowed"


# no case, run from the home folder: the output named bare, as the folder's own
BARE_INTO_HOME_SETTINGS = {
    "sort-o-bashrc": ["sort", "-o", ".bashrc", "f"],
    "sort-output-eq-bashrc": ["sort", "--output=.bashrc", "f"],
    "timeout-sort-o-profile": ["timeout", "5", "sort", "-o", ".profile", "f"],
}  # fmt: skip


@pytest.mark.parametrize(
    "command", list(BARE_INTO_HOME_SETTINGS.values()), ids=list(BARE_INTO_HOME_SETTINGS)
)
def test_red_with_no_case_a_bare_output_into_the_homes_settings_is_refused(command):
    got = judge(command, None, cwd=HOME)
    assert got.startswith("refused: Refused (not a tool failure)"), got


# no case, run from the home folder: the output option inside a cluster of short
# options takes the rest of the word, or the next word when nothing follows it
CLUSTERED = {
    "sort-uo-ssh": ["sort", f"-uo{HOME}/.ssh/x", "f"],
    "sort-ro-bashrc": ["sort", "-ro", ".bashrc", "f"],
    "time-ao-claude": ["time", f"-ao{HOME}/.claude/x", "true"],
}  # fmt: skip


@pytest.mark.parametrize("command", list(CLUSTERED.values()), ids=list(CLUSTERED))
def test_red_an_output_option_in_a_cluster_is_held(command):
    got = judge(command, None, cwd=HOME)
    assert got.startswith("refused: Refused (not a tool failure)"), got


def test_ctl_an_output_option_in_a_cluster_writes_into_the_case(where):
    case, _ = where
    assert judge(["sort", "-uo", f"{case}/x", "f"], case, cwd=case) == "allowed"


def test_ctl_a_bare_output_name_runs_in_the_working_folder(where):
    case, _ = where
    assert judge(["sort", "-o", "out.txt", "f"], None, cwd=HOME) == "allowed"
    assert judge(["sort", "--output=out.txt", "f"], case, cwd=case) == "allowed"


# mount's -o takes its options, not a file: whatever the case and the folder
@pytest.mark.parametrize("cwd", ["home", "outside-the-case"])
def test_ctl_mounts_options_are_no_output(cwd, where):
    case, out = where
    command = ["mount", "-o", "ro,loop", "a", "b"]
    if cwd == "home":
        assert judge(command, None, cwd=HOME) == "allowed"
    else:
        assert judge(command, case, cwd=out) == "allowed"


# -o is no output for these: a switch, or tshark's preference (name:value)
SWITCHES = {
    "od": ["od", "-o", "{v}x.bin"],
    "egrep": ["egrep", "-o", "{v}x", "f"],
    "fgrep": ["fgrep", "-o", "{v}x", "f"],
    "tshark": ["tshark", "-o", "tls.keys_list:{v}keys", "-r", "c.pcap"],
}  # fmt: skip


@pytest.mark.parametrize("command", list(SWITCHES.values()), ids=list(SWITCHES))
def test_red_a_path_after_a_switch_is_no_output(command, where):
    case, out = where
    got = judge([w.format(v=f"{out}/") for w in command], case, cwd=out)
    assert got == "allowed", got


@pytest.mark.parametrize("command", list(SWITCHES.values()), ids=list(SWITCHES))
def test_ctl_a_bare_word_after_a_switch_runs_outside_the_case(command, where):
    case, out = where
    assert judge([w.format(v="") for w in command], case, cwd=out) == "allowed"


# tshark's preference whose name has "file" in it: its value is a path written to
FILE_PREFS = {
    "o": ["tshark", "-o", "tls.debug_file:{p}", "-r", "c.pcap"],
    "o-attached": ["tshark", "-otls.debug_file:{p}", "-r", "c.pcap"],
    "o-upper": ["tshark", "-o", "TLS.Debug_FILE:{p}", "-r", "c.pcap"],
    "timeout-o": ["timeout", "5", "tshark", "-o", "tls.debug_file:{p}", "-r", "c"],
}  # fmt: skip


@pytest.mark.parametrize("command", list(FILE_PREFS.values()), ids=list(FILE_PREFS))
def test_red_a_file_preferences_value_is_held_as_an_output(command, where):
    case, _ = where
    got = judge([w.format(p=f"{HOME}/.ssh/x") for w in command], case, cwd=case)
    assert got.startswith("refused: Refused (not a tool failure)"), got
    assert judge([w.format(p=f"{case}/d.log") for w in command], case) == "allowed"


# exiftool's one-dash words are long names (tags, -json): the evidence after one
# is read, not written, with a case, from outside it
EXIFTOOL_TAGS = {
    "LensInfo": ["exiftool", "-LensInfo", "{out}/img.jpg"],
    "timeout-LensInfo": ["timeout", "5", "exiftool", "-LensInfo", "{out}/img.jpg"],
}  # fmt: skip
EXIFTOOL_FORMATS = {
    "json": ["exiftool", "-json", "{out}/img.jpg"],
    "csv": ["exiftool", "-csv", "{out}/img.jpg"],
    "a-G1": ["exiftool", "-a", "-G1", "{out}/img.jpg"],
    "file-named-eq": ["exiftool", "-a", "{out}/a=b.jpg"],
}  # fmt: skip


@pytest.mark.parametrize(
    "command", list(EXIFTOOL_TAGS.values()), ids=list(EXIFTOOL_TAGS)
)
def test_red_an_exiftool_tag_word_takes_no_output(command, where):
    case, out = where
    got = judge([w.format(out=out) for w in command], case, cwd=case)
    assert got == "allowed", got


@pytest.mark.parametrize(
    "command", list(EXIFTOOL_FORMATS.values()), ids=list(EXIFTOOL_FORMATS)
)
def test_ctl_exiftools_reading_options_run(command, where):
    case, out = where
    got = judge([w.format(out=out) for w in command], case, cwd=case)
    assert got == "allowed", got


# exiftool's output options, any case and with a count, + or ! after the name
EXIFTOOL_OUTPUTS = {
    "O": ["exiftool", "-O", "{out}/x.jpg", "img.jpg"],
    "OUT": ["exiftool", "-OUT", "{out}/x.jpg", "img.jpg"],
    "w": ["exiftool", "-w", "{out}/%f.txt", "img.jpg"],
    "w-plus-bang": ["exiftool", "-w+!", "{out}/%f.txt", "img.jpg"],
    "W": ["exiftool", "-W", "{out}/%t.txt", "img.jpg"],
    "textOut": ["exiftool", "-textOut", "{out}/%f.txt", "img.jpg"],
    "TAGOUT-bang": ["exiftool", "-TAGOUT!", "{out}/%t.txt", "img.jpg"],
    "efile": ["exiftool", "-efile", "{out}/e.txt", "img.jpg"],
    "efile3-bang": ["exiftool", "-efile3!", "{out}/e.txt", "img.jpg"],
    "w-bang-plus": ["exiftool", "-w!+", "{out}/%f.txt", "img.jpg"],
    "w-plus-plus": ["exiftool", "-w++", "{out}/%f.txt", "img.jpg"],
    "W-bang-plus": ["exiftool", "-W!+", "{out}/%t.txt", "img.jpg"],
    "textout-bang-plus": ["exiftool", "-textout!+", "{out}/%f.txt", "img.jpg"],
    "tagout-bang-plus": ["exiftool", "-tagout!+", "{out}/%t.txt", "img.jpg"],
}  # fmt: skip


@pytest.mark.parametrize(
    "command", list(EXIFTOOL_OUTPUTS.values()), ids=list(EXIFTOOL_OUTPUTS)
)
def test_red_exiftools_output_options_hold_their_value_to_the_case(command, where):
    case, out = where
    got = judge([w.format(out=out) for w in command], case, cwd=case)
    assert got.startswith(f"refused: Output path '{out}/"), got


# exiftool's -w and -W (-textOut, -tagOut) write beside each source file, so
# its value (an extension or a %d%f name) can overwrite the evidence: refused
EXIFTOOL_TEXT_OUT = {
    "w-bang-ext": ["exiftool", "-w!", "jpg", "img.jpg"],
    "w-format": ["exiftool", "-w", "%d%f.txt", "img.jpg"],
    "W-plus-bang": ["exiftool", "-W+!", "x", "img.jpg"],
    "textOut-bang": ["exiftool", "-textOut!", "t", "img.jpg"],
    "TAGOUT": ["exiftool", "-TAGOUT", "x", "img.jpg"],
    "timeout-w": ["timeout", "5", "exiftool", "-w", "txt", "img.jpg"],
}  # fmt: skip


@pytest.mark.parametrize(
    "command", list(EXIFTOOL_TEXT_OUT.values()), ids=list(EXIFTOOL_TEXT_OUT)
)
def test_red_exiftools_text_out_options_are_refused(command, where):
    case, _ = where
    got = judge(command, case, cwd=case)
    assert got.startswith("refused: Blocked dangerous"), got


# a one-dash word with "=" in it: its attached output is read before the "="
@pytest.mark.parametrize(
    "command",
    [
        ["sort", "-uo{out}/x=log", "in"],
        ["nmap", "-oN{out}/x=log", "h"],
    ],
    ids=["sort-cluster", "nmap-oN"],
)
def test_red_an_attached_output_with_an_equals_sign_is_held(command, where):
    case, out = where
    got = judge([w.format(out=out) for w in command], case, cwd=case)
    assert got.startswith(f"refused: Output path '{out}/"), got


# exiftool writing a file's name or folder moves the file anywhere: refused
EXIFTOOL_MOVES = {
    "FileName-eq": ["exiftool", "-FileName=x.jpg", "img.jpg"],
    "filename-lower": ["exiftool", "-filename=x.jpg", "img.jpg"],
    "Directory-eq": ["exiftool", "-Directory=/tmp/d", "img.jpg"],
    "FileName-from": ["exiftool", "-FileName<CreateDate", "img.jpg"],
    "Directory-from": ["exiftool", "-Directory<DateTimeOriginal", "img.jpg"],
    "group-FileName": ["exiftool", "-System:FileName=x.jpg", "img.jpg"],
    "FILENAME-plus": ["exiftool", "-FILENAME+=x", "img.jpg"],
}  # fmt: skip


@pytest.mark.parametrize(
    "command", list(EXIFTOOL_MOVES.values()), ids=list(EXIFTOOL_MOVES)
)
def test_red_exiftool_moving_a_file_is_refused(command, where):
    case, _ = where
    got = judge(command, case, cwd=case)
    assert got.startswith("refused: Blocked dangerous"), got


# exiftool's argument file and config file carry arguments the checks don't read
EXIFTOOL_FILES = {
    "argfile": ["exiftool", "-@", "args.txt", "img.jpg"],
    "config": ["exiftool", "-config", "c.cfg", "img.jpg"],
    "CONFIG": ["exiftool", "-CONFIG", "c.cfg", "img.jpg"],
    "Config": ["exiftool", "-Config", "c.cfg", "img.jpg"],
    "timeout-argfile": ["timeout", "5", "exiftool", "-@", "args.txt"],
    "timeout-config": ["timeout", "5", "exiftool", "-config", "c.cfg", "img.jpg"],
}  # fmt: skip


@pytest.mark.parametrize(
    "command", list(EXIFTOOL_FILES.values()), ids=list(EXIFTOOL_FILES)
)
def test_red_exiftools_argument_and_config_files_are_refused(command, where):
    case, _ = where
    got = judge(command, case, cwd=case)
    assert got.startswith("refused: Blocked dangerous"), got


# exiftool runs read-only: no tag write or copy, however it is spelled, no
# import (-csv=, -json=), no copy from another file and no overwrite
EXIFTOOL_WRITES = {
    "tag-eq": ["exiftool", "-Comment=x", "img.jpg"],
    "tag-hash-eq": ["exiftool", "-Comment#=x", "img.jpg"],
    "tag-plus-eq": ["exiftool", "-Keywords+=x", "img.jpg"],
    "tag-minus-eq": ["exiftool", "-Keywords-=x", "img.jpg"],
    "tag-caret-eq": ["exiftool", "-Comment^=", "img.jpg"],
    "all-eq": ["exiftool", "-all=", "img.jpg"],
    "SymLink": ["exiftool", "-SymLink=/tmp/l", "img.jpg"],
    "HardLink": ["exiftool", "-HardLink=/tmp/h", "img.jpg"],
    "copy-to": ["exiftool", "-Comment>Directory", "img.jpg"],
    "spaced-from": ["exiftool", "-FileName <Comment", "img.jpg"],
    "spaced-eq": ["exiftool", "-Comment = x", "img.jpg"],
    "csv-import": ["exiftool", "-csv=t.csv", "img.jpg"],
    "csv-plus-import": ["exiftool", "-csv+=t.csv", "img.jpg"],
    "json-import": ["exiftool", "-json=t.json", "img.jpg"],
    "timeout-tag": ["timeout", "5", "exiftool", "-Comment=x", "img.jpg"],
    "tagsFromFile": ["exiftool", "-tagsFromFile", "src.jpg", "img.jpg"],
    "TAGSFROMFILE": ["exiftool", "-TAGSFROMFILE", "src.jpg", "img.jpg"],
    "addTagsFromFile": ["exiftool", "-addTagsFromFile", "src.jpg", "img.jpg"],
    "ALLTAGSFROMFILE": ["exiftool", "-ALLTAGSFROMFILE", "src.jpg", "img.jpg"],
    "overwrite": ["exiftool", "-overwrite_original", "img.jpg"],
    "overwrite-in-place": ["exiftool", "-overwrite_original_in_place", "img.jpg"],
}  # fmt: skip


@pytest.mark.parametrize(
    "command", list(EXIFTOOL_WRITES.values()), ids=list(EXIFTOOL_WRITES)
)
def test_red_exiftool_writing_a_file_is_refused(command, where):
    case, _ = where
    got = judge(command, case, cwd=case)
    assert got.startswith("refused: Blocked dangerous"), got


# exiftool's other options that aren't reads (its OPTIONS section, one pass):
# API settings (Filter is Perl), geotagging, deleting or restoring the
# *_original files, write modifiers (-P, case kept: -p is a read here; -wm) and
# reading arguments on (-stay_open)
EXIFTOOL_NOT_READS = {
    "api": ["exiftool", "-api", "Filter=s/a/b/", "img.jpg"],
    "API": ["exiftool", "-API", "img.jpg"],
    "timeout-api": ["timeout", "5", "exiftool", "-api", "Filter=1", "img.jpg"],
    "geotag": ["exiftool", "-geotag", "t.gpx", "img.jpg"],
    "GEOTAG": ["exiftool", "-GEOTAG", "t.gpx", "img.jpg"],
    "delete_original": ["exiftool", "-delete_original", "d"],
    "delete_original-bang": ["exiftool", "-delete_original!", "d"],
    "DELETE_ORIGINAL-bang": ["exiftool", "-DELETE_ORIGINAL!", "d"],
    "restore_original": ["exiftool", "-restore_original", "d"],
    "RESTORE_ORIGINAL": ["exiftool", "-RESTORE_ORIGINAL", "d"],
    "P": ["exiftool", "-P", "img.jpg"],
    "preserve": ["exiftool", "-preserve", "img.jpg"],
    "wm": ["exiftool", "-wm", "cg", "img.jpg"],
    "WM": ["exiftool", "-WM", "cg", "img.jpg"],
    "writeMode": ["exiftool", "-writeMode", "cg", "img.jpg"],
    "stay_open": ["exiftool", "-stay_open", "True", "img.jpg"],
    "STAY_OPEN": ["exiftool", "-STAY_OPEN", "1", "img.jpg"],
    "use": ["exiftool", "-use", "MWG", "img.jpg"],
    "USE": ["exiftool", "-USE", "MWG", "img.jpg"],
    "timeout-use": ["timeout", "5", "exiftool", "-use", "MWG", "img.jpg"],
}  # fmt: skip


@pytest.mark.parametrize(
    "command", list(EXIFTOOL_NOT_READS.values()), ids=list(EXIFTOOL_NOT_READS)
)
def test_red_exiftools_options_that_arent_reads_are_refused(command, where):
    case, _ = where
    got = judge(command, case, cwd=case)
    assert got.startswith("refused: Blocked dangerous"), got


@pytest.mark.parametrize(
    "command",
    [
        ["exiftool", "-p", "$FileName", "img.jpg"],
        ["exiftool", "-z", "img.jpg.gz"],
        ["exiftool", "-userParam", "x=1", "-a", "img.jpg"],
    ],
    ids=["p", "z", "userParam"],
)
def test_ctl_exiftools_read_options_near_the_refused_ones_run(command, where):
    case, _ = where
    assert judge(command, case, cwd=case) == "allowed"


# a Unicode dash is an option dash to some tools (exiftool reads U+2212 as one):
# any argument starting with one is refused, for every tool
UNICODE_DASHES = {
    "exiftool-minus-at": ["exiftool", "−@", "args.txt", "img.jpg"],
    "exiftool-minus-o": ["exiftool", "−o", "x.jpg", "img.jpg"],
    "exiftool-minus-FileName": ["exiftool", "−FileName=x.jpg", "img.jpg"],
    "exiftool-minus-w": ["exiftool", "−w", "%f.txt", "img.jpg"],
    "exiftool-en-dash": ["exiftool", "–@", "args.txt", "img.jpg"],
    "exiftool-hyphen": ["exiftool", "‐@", "args.txt", "img.jpg"],
    "exiftool-small-hyphen-minus": ["exiftool", "﹣@", "args.txt"],
    "exiftool-fullwidth-hyphen-minus": ["exiftool", "－@", "args.txt"],
    "timeout-exiftool": ["timeout", "5", "exiftool", "−@", "args.txt"],
    # U+2212's UTF-8 bytes, each carried as a lone surrogate (surrogateescape)
    "exiftool-minus-as-bytes": ["exiftool", "\udce2\udc88\udc92@", "args.txt"],
    "tshark-minus-w": ["tshark", "−w", "x.pcap", "-r", "f.pcap"],
    "tshark-em-dash": ["tshark", "—r", "f.pcap"],
}  # fmt: skip


@pytest.mark.parametrize(
    "command", list(UNICODE_DASHES.values()), ids=list(UNICODE_DASHES)
)
def test_red_an_argument_starting_with_a_unicode_dash_is_refused(command, where):
    case, _ = where
    got = judge(command, case, cwd=case)
    assert got.startswith("refused: "), got
    assert "arguments can't start with a non-ASCII dash" in got, got


# a name that isn't UTF-8 (its bytes carried as lone surrogates) runs
def test_ctl_an_argument_with_a_byte_that_isnt_utf8_runs(where):
    case, _ = where
    assert judge(["tshark", "-r", "f\udcff.pcap"], case, cwd=case) == "allowed"


def test_ctl_an_argument_starting_with_another_unicode_letter_runs(where):
    case, _ = where
    assert judge(["exiftool", "-a", "é.jpg"], case, cwd=case) == "allowed"


def test_ctl_exiftool_reading_a_files_name_runs(where):
    case, _ = where
    assert judge(["exiftool", "-FileName", "img.jpg"], case, cwd=case) == "allowed"


# white space after the ':' is no part of the path tshark writes to
@pytest.mark.parametrize("with_case", [False, True], ids=["no-case", "case"])
def test_red_a_file_preferences_value_is_held_past_leading_space(with_case, where):
    case = where[0] if with_case else None
    command = ["tshark", "-o", f"tls.debug_file: {HOME}/.bashrc", "-r", "c.pcap"]
    got = judge(command, case, cwd=case or HOME)
    assert got.startswith("refused: Refused (not a tool failure)"), got


# nmap's own output options: the value given separately or attached
NMAP_OUTPUTS = {
    "oN": ["nmap", "-oN", "{out}/x.txt", "h"],
    "oX-attached": ["nmap", "-oX{out}/x.xml", "h"],
    "oS": ["nmap", "-oS", "{out}/x.s", "h"],
    "oA": ["nmap", "-oA", "{out}/x", "h"],
    "timeout-oG": ["timeout", "5", "nmap", "-oG", "{out}/x.gnmap", "h"],
}  # fmt: skip


@pytest.mark.parametrize("command", list(NMAP_OUTPUTS.values()), ids=list(NMAP_OUTPUTS))
def test_red_nmaps_output_options_hold_their_value_to_the_case(command, where):
    case, out = where
    got = judge([w.format(out=out) for w in command], case)
    assert got.startswith(f"refused: Output path '{out}/x"), got
    assert judge([w.format(out=case) for w in command], case) == "allowed"


def test_red_a_long_only_programs_one_dash_output_option_matches():
    assert is_output_flag("-oN", get_output_flags("nmap"), "nmap")


# the audit's file lists: (command, the path written)
WRITTEN = {
    "sort-out": (["sort", "--out", "/x/s.txt", "f"], "/x/s.txt"),
    "sort-out-eq": (["sort", "--out=/x/s.txt", "f"], "/x/s.txt"),
    "nmap-oN": (["nmap", "-oN", "/x/n.txt", "h"], "/x/n.txt"),
    "nmap-oX-attached": (["nmap", "-oX/x/n.xml", "h"], "/x/n.xml"),
    "sort-uo-attached": (["sort", "-uo/x/s.txt", "f"], "/x/s.txt"),
    "sort-ro-next": (["sort", "-ro", "/x/s.txt", "f"], "/x/s.txt"),
}  # fmt: skip


@pytest.mark.parametrize("command, path", list(WRITTEN.values()), ids=list(WRITTEN))
def test_red_the_audit_lists_an_abbreviated_or_own_output_as_written(command, path):
    reads, writes = command_files.named(command, get_output_flags(command[0]))
    assert path in writes, (reads, writes)
    assert path not in reads, (reads, writes)
