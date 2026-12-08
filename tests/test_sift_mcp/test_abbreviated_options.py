"""run_command refuses an abbreviation of an option it refuses for every program.

A long option that is a prefix of one refused for every program (--exec,
--command, --script, --invoke) is refused for every program, as the command or
behind a wrapper: getopt_long takes --scrip as --script. A program that takes
any prefix of an option name with one dash (pwsh, powershell) has its
abbreviations of a refused one-dash option (-encodedc) refused too. A
program's own option of that exact name is that option, and runs.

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


# (command, the tool, the option as the refusal names it, the option it abbreviates)
ABBREVIATED = {
    "exe": (["prog", "--exe", "sh"], "prog", "--exe", "--exec"),
    "comm-value": (["prog", "--comm=id"], "prog", "--comm", "--command"),
    "scrip": (["prog", "--scrip", "x.lua"], "prog", "--scrip", "--script"),
    "invo": (["prog", "--invo", "x"], "prog", "--invo", "--invoke"),
    "upper-scrip": (["prog", "--SCRIP", "x.lua"], "prog", "--scrip", "--script"),
    "xmount-inv": (["xmount", "--inv", "x"], "xmount", "--inv", "--invoke"),
    "xmount-invok": (["xmount", "--invok", "x"], "xmount", "--invok", "--invoke"),
    "timeout-scrip": (["timeout", "5", "prog", "--scrip", "x"], "prog", "--scrip", "--script"),
    "sudo-exe": (["sudo", "prog", "--exe", "sh"], "prog", "--exe", "--exec"),
    "nice-xmount-invo": (["nice", "xmount", "--invo", "x"], "xmount", "--invo", "--invoke"),
    "sudo-xmount-inv": (["sudo", "xmount", "--inv", "x"], "xmount", "--inv", "--invoke"),
    # a tool's own exact option is its own in its args only, not the wrapper's
    "sudo-own-in": (["sudo", "--in", "xmount", "x"], "sudo", "--in", "--invoke"),
    "pwsh-encodedc": (["pwsh", "-encodedc", "AA"], "pwsh", "-encodedc", "-encodedcommand"),
    "powershell-mixed-case": (
        ["powershell", "-EncodedComm", "AA"], "powershell", "-encodedcomm", "-encodedcommand"
    ),
    "pwsh-en": (["pwsh", "-en", "AA"], "pwsh", "-en", "-enc"),
    "timeout-pwsh-encod": (
        ["timeout", "5", "pwsh", "-encod", "AA"], "pwsh", "-encod", "-encodedcommand"
    ),
}  # fmt: skip


@pytest.mark.parametrize(
    "command, tool, flag, full", list(ABBREVIATED.values()), ids=list(ABBREVIATED)
)
def test_red_an_abbreviation_of_a_flag_refused_for_every_program_is_refused(
    command, tool, flag, full
):
    got = judge(command)
    assert got.startswith(f"refused: Blocked dangerous flag '{flag}'"), got
    assert f"short for '{full}'" in got, got
    assert got.endswith(f"for {tool}"), got


# -EncodedCommand's documented aliases are -e and -ec, case ignored (about_pwsh)
@pytest.mark.parametrize(
    "command, tool, flag",
    [
        (["pwsh", "-ec", "AA"], "pwsh", "-ec"),
        (["pwsh", "-EC", "AA"], "pwsh", "-EC"),
        (["powershell", "-Ec", "AA"], "powershell", "-Ec"),
        (["timeout", "5", "pwsh", "-ec", "AA"], "pwsh", "-ec"),
    ],
    ids=["pwsh-ec", "pwsh-EC", "powershell-Ec", "timeout-pwsh-ec"],
)
def test_red_a_documented_alias_of_a_refused_pwsh_parameter_is_refused(
    command, tool, flag
):
    got = judge(command)
    assert got.startswith(f"refused: Blocked dangerous flag '{flag}'"), got
    assert got.endswith(f"for {tool}"), got


@pytest.mark.parametrize(
    "command",
    [
        ["xmount", "--in", "ewf", "a.E01", "/mnt/x"],
        ["sudo", "xmount", "--in", "ewf", "a.E01", "/mnt/x"],
        ["prog", "--scripts", "x"],
        ["prog", "--execute"],
        ["sudo", "--command-timeout", "5", "prog"],
        ["echo", "-en", "x"],
        ["pwsh", "-NoProfile", "-File", "s.ps1"],
    ],
    ids=[
        "xmount-in",
        "sudo-xmount-in",
        "longer-name",
        "longer-name-exec",
        "sudo-command-timeout",
        "one-dash-elsewhere",
        "pwsh-other-options",
    ],
)
def test_ctl_an_own_exact_option_or_a_longer_name_still_runs(command):
    assert judge(command) == "allowed"


@pytest.mark.parametrize(
    "command, flag",
    [
        (["prog", "--script", "x"], "--script"),
        (["pwsh", "-EncodedCommand", "AA"], "-EncodedCommand"),
        (["timeout", "5", "prog", "--exec", "sh"], "--exec"),
    ],
    ids=["script", "pwsh-encodedcommand", "timeout-exec"],
)
def test_ctl_the_full_names_are_refused_as_before(command, flag):
    got = judge(command)
    assert got.startswith(f"refused: Blocked dangerous flag '{flag}'"), got


# pwsh reads a parameter after one or two dashes, in any case, with a value
# bound by ":": (command, the tool). One that starts with a non-ASCII dash (en
# dash, em dash, horizontal bar) is refused for that, as for every tool
PWSH_SPELLINGS = {
    "two-dash-ec": (["pwsh", "--ec", "AA"], "pwsh"),
    "two-dash-prefix": (["pwsh", "--encodedc", "AA"], "pwsh"),
    "two-dash-full": (["pwsh", "--EncodedCommand", "AA"], "pwsh"),
    "colon-value": (["pwsh", "-ec:AA"], "pwsh"),
    "colon-prefix": (["powershell", "-EncodedC:AA"], "powershell"),
    "timeout-two-dash": (["timeout", "5", "pwsh", "--EncodedCommand", "AA"], "pwsh"),
    "preview": (["pwsh-preview", "-ec", "AA"], "pwsh-preview"),
    "preview-prefix": (["pwsh-preview", "-encodedc", "AA"], "pwsh-preview"),
    "lts": (["pwsh-lts", "-ec", "AA"], "pwsh-lts"),
    "lts-two-dash": (["pwsh-lts", "--encodedc", "AA"], "pwsh-lts"),
}  # fmt: skip


@pytest.mark.parametrize(
    "command, tool", list(PWSH_SPELLINGS.values()), ids=list(PWSH_SPELLINGS)
)
def test_red_another_spelling_of_a_refused_pwsh_parameter_is_refused(command, tool):
    got = judge(command)
    assert got.startswith("refused: Blocked dangerous flag '"), got
    assert got.endswith(f"for {tool}"), got


PWSH_UNICODE_DASHES = {
    "en-dash": ["pwsh", "–ec", "AA"],
    "em-dash": ["pwsh", "—EncodedCommand", "AA"],
    "two-bars": ["pwsh", "――enc", "AA"],
    "en-dash-file": ["pwsh", "–File", "s.ps1"],
}  # fmt: skip


@pytest.mark.parametrize(
    "command", list(PWSH_UNICODE_DASHES.values()), ids=list(PWSH_UNICODE_DASHES)
)
def test_a_pwsh_parameter_after_a_unicode_dash_is_refused(command):
    got = judge(command)
    assert got.startswith("refused: Blocked dangerous argument "), got
    assert "for pwsh: arguments can't start with a non-ASCII dash" in got, got


@pytest.mark.parametrize(
    "command",
    [
        ["pwsh", "--NoProfile", "-File", "s.ps1"],
        ["pwsh", "-ExecutionPolicy:Bypass", "-File", "s.ps1"],
        ["pwsh", "-File", "c:s.ps1"],
        ["pwsh", "--"],
    ],
    ids=[
        "two-dash-other",
        "colon-other",
        "colon-in-a-value",
        "dashes",
    ],
)
def test_ctl_other_pwsh_parameters_in_any_spelling_still_run(command):
    assert judge(command) == "allowed"


# A getopt_long_only program reads -script as --script, and -scrip too:
# (command, the tool, the option as the refusal names it, the option it spells)
LONG_ONLY = {
    "nmap-script": (["nmap", "-script", "x.nse", "h"], "nmap", "-script", "--script"),
    "nmap-scrip-value": (["nmap", "-scrip=x.nse", "h"], "nmap", "-scrip", "--script"),
    "gawk-exec": (["gawk", "-exec", "p.awk"], "gawk", "-exec", "--exec"),
    "awk-exec": (["awk", "-exec", "f"], "awk", "-exec", "--exec"),
    "nawk-exec": (["nawk", "-exec", "f"], "nawk", "-exec", "--exec"),
    "timeout-nmap-script": (
        ["timeout", "5", "nmap", "-script", "x.nse", "h"], "nmap", "-script", "--script"
    ),
}  # fmt: skip


@pytest.mark.parametrize(
    "command, tool, flag, full", list(LONG_ONLY.values()), ids=list(LONG_ONLY)
)
def test_red_a_one_dash_long_option_spelling_a_refused_one_is_refused(
    command, tool, flag, full
):
    got = judge(command)
    assert got.startswith(f"refused: Blocked dangerous flag '{flag}'"), got
    assert f"short for '{full}'" in got, got
    assert got.endswith(f"for {tool}"), got


@pytest.mark.parametrize(
    "command",
    [
        ["nmap", "-sC", "-sV", "-Pn", "h"],
        ["nmap", "-s", "h"],
        ["gawk", "-f", "p.awk", "f"],
        ["gawk", "-v", "x=1", "-f", "p.awk", "f"],
    ],
    ids=["nmap-short-options", "nmap-one-letter", "gawk-file", "gawk-var"],
)
def test_ctl_a_long_only_programs_other_options_still_run(command):
    """Case counts (-sC is no --script), and one letter is a short option."""
    assert judge(command) == "allowed"


# A wrapper takes an abbreviated value option's value as getopt_long does
# (sudo --us root is --user root): the program it starts is the word after
NAMED_PAST_AN_ABBREVIATION = {
    "sudo-us": ["sudo", "--us", "root", "mkfs.ext4", "/dev/x"],
    "time-outp": ["time", "--outp", "/tmp/t", "mkfs.ext4", "/dev/x"],
    "timeout-sig": ["timeout", "--sig", "KILL", "5", "mkfs.ext4", "/dev/x"],
}


@pytest.mark.parametrize(
    "command",
    list(NAMED_PAST_AN_ABBREVIATION.values()),
    ids=list(NAMED_PAST_AN_ABBREVIATION),
)
def test_red_a_denied_program_past_an_abbreviated_wrapper_option_is_refused(command):
    got = judge(command)
    assert got.startswith("refused: Binary 'mkfs.ext4'"), got


def test_ctl_a_bound_value_takes_no_next_word():
    """sudo --us=root: the next word is the program, refused by its name."""
    got = judge(["sudo", "--us=root", "mkfs.ext4", "/dev/x"])
    assert got.startswith("refused: Binary 'mkfs.ext4'"), got


# every wrapped command these tests judge
WRAPPED_CHAINS = {
    "sudo-us-ls": ["sudo", "--us", "root", "ls", "x"],
    "time-outp-true": ["time", "--outp", "t.txt", "true"],
    "timeout-sig-ls": ["timeout", "--sig", "KILL", "5", "ls", "x"],
    **{k: c for k, (c, *_) in ABBREVIATED.items() if split_wrappers(c)[0]},
    **{k: c for k, (c, _) in PWSH_SPELLINGS.items() if split_wrappers(c)[0]},
    **{k: c for k, (c, *_) in LONG_ONLY.items() if split_wrappers(c)[0]},
    "timeout-pwsh-ec": ["timeout", "5", "pwsh", "-ec", "AA"],
    "sudo-xmount-in": ["sudo", "xmount", "--in", "ewf", "a.E01", "/mnt/x"],
    "sudo-command-timeout": ["sudo", "--command-timeout", "5", "prog"],
    "timeout-exec": ["timeout", "5", "prog", "--exec", "sh"],
}


@pytest.mark.parametrize(
    "command", list(WRAPPED_CHAINS.values()), ids=list(WRAPPED_CHAINS)
)
def test_ctl_the_flag_check_and_the_path_check_split_at_the_same_word(command):
    """The args the flag check reads as the tool's (its own pass, and from
    inner_from in the wrapper's pass) are the args the path check reads with
    the tool's flags."""
    with patch("sift_mcp.tools.generic.sanitize_extra_args") as spy:
        assert judge(command) == "allowed"
    inner_pass, wrapper_pass = spy.call_args_list
    *_, (tool_words, *_) = _path_segments(command, *split_wrappers(command))
    assert inner_pass.args[0] == tool_words[1:]
    start = wrapper_pass.kwargs["inner_from"]
    assert command[1:][start:] == tool_words[1:]
