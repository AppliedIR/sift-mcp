"""run_command checks the real tool's options behind a wrapper, and abbreviations.

Behind sudo, timeout, nice, nohup, stdbuf or time, the tool-specific option
checks (find -delete, sed -i, tar -x) and the awk program-text check run on
the tool the wrapper starts, as they do on the bare command. A long option is
refused when it is a prefix of a refused one (getopt_long takes --extr as
--extract), unless it is the tool's own option of that name (tar --checkpoint).

Nothing runs: find_binary is stubbed, execute raises, and before_run stops the
call once every check has passed.
"""

from unittest.mock import patch

import pytest
from sift_mcp.exceptions import DeniedBinaryError
from sift_mcp.tools.generic import run_command


class Reached(Exception):
    """The command passed every check: it would have run."""


def _stop(_timeout=None):
    raise Reached


def judge(command: list[str]) -> str:
    """'refused: <the refusal>', or 'allowed' when every check passed."""
    with (
        patch("sift_mcp.tools.generic.find_binary", return_value="/usr/bin/true"),
        patch("sift_mcp.tools.generic.execute", side_effect=AssertionError("ran")),
    ):
        try:
            run_command(command, before_run=_stop)
        except (DeniedBinaryError, ValueError) as e:
            return f"refused: {e}"
        except Reached:
            return "allowed"
    raise AssertionError("run_command returned without running or refusing")


# (command, the tool, the refused option as the refusal names it)
WRAPPED = {
    "sudo-tar-xvf": (["sudo", "tar", "-xvf", "a.tar"], "tar", "-x"),
    "sudo-u-tar-xf": (["sudo", "-u", "root", "tar", "xf", "a.tar"], "tar", "-x"),
    "timeout-sed-i": (["timeout", "5", "sed", "-i", "s/a/b/", "f"], "sed", "-i"),
    "timeout-find-delete": (
        ["timeout", "5", "find", ".", "-delete"],
        "find",
        "-delete",
    ),
    "nice-tar-cf": (["nice", "tar", "-cf", "a.tar", "f"], "tar", "-c"),
    "nohup-sed-i-bak": (["nohup", "sed", "-i.bak", "s/a/b/", "f"], "sed", "-i"),
    "stdbuf-find-exec": (
        ["stdbuf", "-o0", "find", ".", "-exec", "true", ";"],
        "find",
        "-exec",
    ),
    "time-tar-extract": (
        ["time", "tar", "--extract", "-f", "a.tar"],
        "tar",
        "--extract",
    ),
    "sudo-timeout-sed-in-place": (
        ["sudo", "timeout", "5", "sed", "--in-place", "s/a/b/", "f"],
        "sed",
        "--in-place",
    ),
}


@pytest.mark.parametrize(
    "command, tool, flag", list(WRAPPED.values()), ids=list(WRAPPED)
)
def test_red_a_tool_option_behind_a_wrapper_is_refused(command, tool, flag):
    got = judge(command)
    assert got.startswith(f"refused: Blocked dangerous flag '{flag}'"), got
    assert got.endswith(f"for {tool}"), got


# (command, the tool, the abbreviation as the refusal names it)
ABBREVIATED = {
    "tar-extr": (["tar", "--extr", "-f", "a.tar"], "tar", "--extr"),
    "tar-to-com": (["tar", "-tf", "a.tar", "--to-com=sh"], "tar", "--to-com"),
    "tar-checkpoint-act": (
        ["tar", "-tf", "a.tar", "--checkpoint-act=exec=sh"],
        "tar",
        "--checkpoint-act",
    ),
    "sed-in-pl": (["sed", "--in-pl", "s/a/b/", "f"], "sed", "--in-pl"),
    "sed-in-pl-bak": (["sed", "--in-pl=.bak", "s/a/b/", "f"], "sed", "--in-pl"),
    "timeout-tar-extr": (
        ["timeout", "5", "tar", "--extr", "-f", "a.tar"],
        "tar",
        "--extr",
    ),
    "sudo-sed-in-pl": (["sudo", "sed", "--in-pl", "s/a/b/", "f"], "sed", "--in-pl"),
}


@pytest.mark.parametrize(
    "command, tool, flag", list(ABBREVIATED.values()), ids=list(ABBREVIATED)
)
def test_red_an_abbreviated_long_option_is_refused(command, tool, flag):
    got = judge(command)
    assert got.startswith(f"refused: Blocked dangerous flag '{flag}'"), got
    assert got.endswith(f"for {tool}"), got


AWK = {
    "timeout-awk-system": (["timeout", "5", "awk", 'BEGIN{system("true")}'], "awk"),
    "nice-gawk-getline": (["nice", "gawk", "BEGIN{getline}"], "gawk"),
    "sudo-mawk-write": (["sudo", "mawk", '{print > "x"}', "f"], "mawk"),
    "nohup-nawk-pipe": (["nohup", "nawk", '{print | "sh"}', "f"], "nawk"),
}


@pytest.mark.parametrize("command, tool", list(AWK.values()), ids=list(AWK))
def test_red_awk_program_text_behind_a_wrapper_is_refused(command, tool):
    got = judge(command)
    assert got.startswith("refused: Blocked dangerous awk construct"), got
    assert f"for {tool}:" in got, got


PLAIN = {
    "tar-xvf": (["tar", "-xvf", "a.tar"], "tar", "-x"),
    "tar-extract": (["tar", "--extract", "-f", "a.tar"], "tar", "--extract"),
    "sed-i": (["sed", "-i", "s/a/b/", "f"], "sed", "-i"),
    "sed-in-place": (["sed", "--in-place", "s/a/b/", "f"], "sed", "--in-place"),
    "find-delete": (["find", ".", "-delete"], "find", "-delete"),
}


@pytest.mark.parametrize("command, tool, flag", list(PLAIN.values()), ids=list(PLAIN))
def test_ctl_the_plain_forms_are_refused_as_before(command, tool, flag):
    got = judge(command)
    assert got.startswith(f"refused: Blocked dangerous flag '{flag}'"), got
    assert got.endswith(f"for {tool}"), got


def test_ctl_plain_awk_program_text_is_refused_as_before():
    got = judge(["awk", 'BEGIN{system("true")}'])
    assert got.startswith("refused: Blocked dangerous awk construct"), got


@pytest.mark.parametrize(
    "command",
    [
        ["tar", "-tf", "a.tar", "--checkpoint=10"],
        ["timeout", "5", "tar", "-tf", "a.tar", "--checkpoint=10"],
        ["sudo", "tar", "--list", "-f", "a.tar"],
        ["timeout", "5", "sed", "-n", "p", "f"],
        ["nice", "find", ".", "-name", "x"],
        ["stdbuf", "-o0", "awk", "{print $1}", "f"],
    ],
    ids=[
        "tar-checkpoint",
        "timeout-tar-checkpoint",
        "sudo-tar-list",
        "timeout-sed-n",
        "nice-find-name",
        "stdbuf-awk-print",
    ],
)
def test_ctl_reads_behind_a_wrapper_and_a_tools_own_long_option_still_run(command):
    assert judge(command) == "allowed"


def test_limit_behind_a_wrapper_a_tools_own_allowance_is_still_lost():
    """grep's -e is a pattern, but the wrapper's own check refuses -e."""
    assert judge(["grep", "-e", "x", "f"]) == "allowed"
    got = judge(["timeout", "5", "grep", "-e", "x", "f"])
    assert got.startswith("refused: Blocked dangerous flag '-e'"), got
    assert got.endswith("for timeout"), got
