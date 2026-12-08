"""run_command judges a wrapped tool's output option as it judges the bare tool's.

Behind sudo, timeout, nice, nohup, stdbuf or time, a value given to one of the
tool's own output options (tshark -w, unzip -d, log2timeline.py
--storage-file) is held to the case folder, and an option that is a switch for
the tool (strings -o) stays a switch: the wrapped command gets the bare
command's answer, refusal text included.

Nothing runs: find_binary is stubbed, execute raises, and before_run stops the
call once every check has passed.
"""

from unittest.mock import patch

import pytest
from sift_mcp.exceptions import DeniedBinaryError
from sift_mcp.security import split_wrappers
from sift_mcp.tools.generic import _path_segments, run_command


class Reached(Exception):
    """The command passed every check: it would have run."""


def _stop(_timeout=None):
    raise Reached


def judge(command: list[str], case: str) -> str:
    """'refused: <the refusal>', or 'allowed' when every check passed."""
    with (
        patch("sift_mcp.tools.generic.find_binary", return_value="/usr/bin/true"),
        patch("sift_mcp.tools.generic.execute", side_effect=AssertionError("ran")),
    ):
        try:
            run_command(command, case_dir=case, before_run=_stop)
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


# (wrapper words, the bare command with {out} for the output folder)
WRAPPED = {
    "timeout-tshark-w": (["timeout", "5"], ["tshark", "-r", "c.pcap", "-w", "{out}/x.pcap"]),
    "sudo-unzip-d": (["sudo"], ["unzip", "a.zip", "-d", "{out}"]),
    "nice-log2timeline-storage-file": (
        ["nice"],
        ["log2timeline.py", "--storage-file={out}/t.plaso", "src"],
    ),
    "nohup-hashdeep-W": (["nohup"], ["hashdeep", "-W", "{out}/h.txt", "f"]),
    "time-psort-w": (["time"], ["psort.py", "-w", "{out}/t.csv", "s.plaso"]),
    "sudo-u-timeout-tshark-w": (
        ["sudo", "-u", "root", "timeout", "-s", "KILL", "5"],
        ["tshark", "-r", "c.pcap", "-w", "{out}/x.pcap"],
    ),
}  # fmt: skip


def _fill(words: list[str], out: str) -> list[str]:
    return [w.format(out=out) for w in words]


@pytest.mark.parametrize("wrapper, bare", list(WRAPPED.values()), ids=list(WRAPPED))
def test_red_a_wrapped_tools_output_outside_the_case_is_refused_as_bare(
    wrapper, bare, where
):
    case, out = where
    want = judge(_fill(bare, out), case)
    assert want.startswith("refused: Output path"), want
    assert judge([*wrapper, *_fill(bare, out)], case) == want


@pytest.mark.parametrize("wrapper, bare", list(WRAPPED.values()), ids=list(WRAPPED))
def test_ctl_a_wrapped_tools_output_inside_the_case_runs_as_bare(wrapper, bare, where):
    case, _ = where
    assert judge(_fill(bare, case), case) == "allowed"
    assert judge([*wrapper, *_fill(bare, case)], case) == "allowed"


def test_red_a_switch_for_the_tool_stays_a_switch_behind_a_wrapper(where):
    """strings -o prints offsets: the word after it is the file it reads."""
    case, _ = where
    bare = ["strings", "-o", "/mnt/evidence/img.raw"]
    assert judge(bare, case) == "allowed"
    assert judge(["timeout", "60", *bare], case) == "allowed"


@pytest.mark.parametrize(
    "command",
    [
        ["stdbuf", "-o0", "strings", "f"],
        ["stdbuf", "-oL", "-eL", "grep", "x", "f"],
    ],
    ids=["o0", "oL-eL"],
)
def test_red_stdbufs_buffering_mode_is_no_output_path(command, where):
    """stdbuf -o takes a buffering mode (0, L, a size), not a file."""
    case, _ = where
    assert judge(command, case) == "allowed"


def test_ctl_stdbufs_mode_as_the_next_word_runs(where):
    case, _ = where
    assert judge(["stdbuf", "-o", "0", "strings", "f"], case) == "allowed"


def test_ctl_a_wrappers_own_output_option_is_held_to_the_case(where):
    """time -o names time's own report file: held to the case as before."""
    case, out = where
    got = judge(["time", "-o", f"{out}/t.txt", "true"], case)
    assert got.startswith("refused: Output path"), got


@pytest.mark.parametrize(
    "bare",
    [
        ["time", "-o", "{out}/t.txt", "true"],
        ["time", "--output={out}/t.txt", "true"],
    ],
    ids=["time-o", "time-output-eq"],
)
def test_red_a_wrapper_behind_stdbuf_keeps_its_own_output_option(bare, where):
    """stdbuf's -o is its buffering mode: time's -o behind it is still a file."""
    case, out = where
    want = judge(_fill(bare, out), case)
    assert want.startswith("refused: Output path"), want
    assert judge(["stdbuf", *_fill(bare, out)], case) == want


# stdbuf behind other wrappers: its -o is still its buffering mode
STDBUF_BEHIND = {
    "nice-stdbuf-oL": ["nice", "stdbuf", "-oL", "grep", "x", "f"],
    "sudo-stdbuf-o0": ["sudo", "stdbuf", "-o0", "strings", "f"],
    "timeout-sudo-stdbuf-oL": ["timeout", "5", "sudo", "stdbuf", "-oL", "grep", "x", "f"],
}  # fmt: skip


@pytest.mark.parametrize(
    "command", list(STDBUF_BEHIND.values()), ids=list(STDBUF_BEHIND)
)
def test_red_stdbufs_mode_is_no_output_path_behind_a_wrapper(command, where):
    """stdbuf -o is its buffering mode wherever stdbuf sits in the chain."""
    case, _ = where
    assert judge(command, case) == "allowed"


# (the words before the bare command, the bare command with {out})
STARTED_BY_STDBUF = {
    "stdbuf-oL-time-o": (["stdbuf", "-oL"], ["time", "-o", "{out}/t.txt", "true"]),
    "stdbuf-twice-time-o": (
        ["stdbuf", "-oL", "stdbuf", "-e0"], ["time", "-o", "{out}/t.txt", "true"]
    ),
    "nice-stdbuf-sort-o": (["nice", "stdbuf", "-oL"], ["sort", "-o", "{out}/s.txt", "f"]),
}  # fmt: skip


@pytest.mark.parametrize(
    "before, bare", list(STARTED_BY_STDBUF.values()), ids=list(STARTED_BY_STDBUF)
)
def test_red_stdbufs_mode_does_not_exempt_what_it_starts(before, bare, where):
    """stdbuf's mode is its own: a wrapper or tool it starts keeps its -o."""
    case, out = where
    want = judge(_fill(bare, out), case)
    assert want.startswith("refused: Output path"), want
    assert judge([*before, *_fill(bare, out)], case) == want


def test_ctl_stdbuf_twice_runs(where):
    case, _ = where
    command = ["stdbuf", "-oL", "stdbuf", "-o0", "grep", "x", "f"]
    assert judge(command, case) == "allowed"


# A long option that abbreviates an output option is that option (getopt_long
# takes --out as --output), and a getopt_long_only program's one-dash spelling
ABBREVIATED_OUTPUT = {
    "time-out": ["time", "--out", "{out}/t.txt", "true"],
    "sort-out-eq": ["sort", "--out={out}/s.txt", "f"],
    "log2timeline-storage": ["log2timeline.py", "--storage", "{out}/t.plaso", "src"],
    "timeout-sort-outp": ["timeout", "5", "sort", "--outp", "{out}/s.txt", "f"],
    "nmap-one-dash-json": ["nmap", "-json", "{out}/x.json", "h"],
}  # fmt: skip


@pytest.mark.parametrize(
    "command", list(ABBREVIATED_OUTPUT.values()), ids=list(ABBREVIATED_OUTPUT)
)
def test_red_an_abbreviated_output_option_is_held_to_the_case(command, where):
    case, out = where
    got = judge(_fill(command, out), case)
    assert got.startswith("refused: Output path"), got


@pytest.mark.parametrize(
    "command",
    [
        ["log2timeline.py", "--storage-file={out}/t.plaso", "src"],
        ["log2timeline.py", "--storage", "{out}/t.plaso", "src"],
        ["sort", "--out={out}/s.txt", "f"],
    ],
    ids=["full-name", "abbreviated", "abbreviated-eq"],
)
def test_ctl_an_output_option_inside_the_case_runs_full_or_abbreviated(command, where):
    case, _ = where
    assert judge(_fill(command, case), case) == "allowed"


# every command these tests judge, and the edges of the wrapper walk
CHAINS = {
    **{k: [*w, *b] for k, (w, b) in WRAPPED.items()},
    **{k: [*w, *b] for k, (w, b) in STARTED_BY_STDBUF.items()},
    **STDBUF_BEHIND,
    **ABBREVIATED_OUTPUT,
    "timeout-strings-o": ["timeout", "60", "strings", "-o", "/mnt/evidence/img.raw"],
    "stdbuf-o0": ["stdbuf", "-o0", "strings", "f"],
    "stdbuf-oL-eL": ["stdbuf", "-oL", "-eL", "grep", "x", "f"],
    "stdbuf-o-0": ["stdbuf", "-o", "0", "strings", "f"],
    "time-o": ["time", "-o", "{out}/t.txt", "true"],
    "stdbuf-time-o": ["stdbuf", "time", "-o", "{out}/t.txt", "true"],
    "stdbuf-time-output-eq": ["stdbuf", "time", "--output={out}/t.txt", "true"],
    "stdbuf-twice": ["stdbuf", "-oL", "stdbuf", "-o0", "grep", "x", "f"],
    "sudo-dashdash-nice": ["sudo", "--", "nice", "-n", "5", "tshark", "-w", "x.pcap"],
    "path-wrapper": ["/usr/bin/sudo", "/usr/bin/time", "-o", "t.txt", "true"],
    "wrapper-only": ["timeout", "5"],
    "sudo-abbreviated-value": ["sudo", "--us", "root", "tshark", "-w", "x.pcap"],
    "timeout-abbreviated-value": ["timeout", "--sig", "KILL", "5", "true"],
    "sudo-bound-value": ["sudo", "--us=root", "tshark", "-w", "x.pcap"],
    "bare": ["tshark", "-r", "c.pcap", "-w", "x.pcap"],
}  # fmt: skip


@pytest.mark.parametrize("command", list(CHAINS.values()), ids=list(CHAINS))
def test_ctl_the_path_check_reads_every_word_after_the_program_once(command):
    """No word goes unread or is read twice: the segments, joined in order,
    are the command after its program name."""
    segments = _path_segments(command, *split_wrappers(command))
    assert [word for words, *_ in segments for word in words] == command[1:]
