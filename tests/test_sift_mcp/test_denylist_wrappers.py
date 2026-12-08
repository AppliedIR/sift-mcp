"""run_command's denylist judges the binary behind a wrapper too.

A denied binary is refused as the command, or behind sudo, timeout, nice,
nohup, stdbuf or time, and the refusal names it and the wrapper. A wrapper
that is itself denied (env) is refused as itself. The case-data check and the
mount records look past the same wrappers, their option values included, with
the same unwrap.

Nothing runs: find_binary is stubbed, execute raises, and before_run stops the
call once every check has passed.
"""

from unittest.mock import patch

import pytest
from sift_mcp import mounts, security
from sift_mcp.exceptions import DeniedBinaryError
from sift_mcp.tools.generic import run_command

DENIED = ["shutdown", "kill", "mkfs", "nc"]
WRAPPERS = {
    "sudo": ["sudo"],
    "timeout": ["timeout", "5"],
    "nice": ["nice"],
    "nohup": ["nohup"],
    "stdbuf": ["stdbuf", "-o0"],
    "time": ["time"],
}


class Reached(Exception):
    """The command passed every check: it would have run."""


def _stop(_timeout=None):
    raise Reached


def judge(command: list[str]) -> str:
    """'denied: <the refusal>', or 'allowed' when every check passed."""
    with (
        patch("sift_mcp.tools.generic.find_binary", return_value="/usr/bin/true"),
        patch("sift_mcp.tools.generic.execute", side_effect=AssertionError("ran")),
    ):
        try:
            run_command(command, before_run=_stop)
        except DeniedBinaryError as e:
            return f"denied: {e}"
        except Reached:
            return "allowed"
    raise AssertionError("run_command returned without running or refusing")


@pytest.mark.parametrize("wrapper", list(WRAPPERS))
@pytest.mark.parametrize("binary", DENIED)
def test_red_a_denied_binary_behind_a_wrapper_is_refused(binary, wrapper):
    got = judge([*WRAPPERS[wrapper], binary])
    assert got.startswith(f"denied: Binary '{binary}'"), got
    assert f"behind '{wrapper}'" in got, got


@pytest.mark.parametrize(
    "command",
    [
        ["sudo", "timeout", "5", "shutdown"],
        ["sudo", "-u", "root", "kill"],
        ["nice", "-n", "5", "mkfs"],
        ["timeout", "-s", "KILL", "5", "shutdown"],
        ["sudo", "--user", "root", "kill"],
    ],
    ids=["stacked", "sudo-u", "nice-n", "timeout-s", "sudo-user"],
)
def test_red_stacked_wrappers_and_wrapper_options_are_looked_past(command):
    got = judge(command)
    assert got.startswith(f"denied: Binary '{command[-1]}'"), got
    assert f"behind '{command[0]}'" in got, got


# a value option of time's, and a short-option cluster whose last letter takes a value
OPTION_FORMS = {
    "time-o": (["time", "-o", "/tmp/t"], ["shutdown"]),
    "time-f": (["time", "-f", "%e"], ["kill", "1"]),
    "time-format": (["time", "--format", "%e"], ["mkfs"]),
    "sudo-Eu": (["sudo", "-Eu", "root"], ["shutdown"]),
    "sudo-nu": (["sudo", "-nu", "root"], ["kill", "1"]),
    "timeout-vs": (["timeout", "-vs", "KILL", "5"], ["shutdown"]),
}


@pytest.mark.parametrize(
    "wrapper, run", list(OPTION_FORMS.values()), ids=list(OPTION_FORMS)
)
def test_red_a_value_option_of_time_or_ending_a_cluster_is_looked_past(wrapper, run):
    got = judge([*wrapper, *run])
    assert got.startswith(f"denied: Binary '{run[0]}'"), got


# Other names a SIFT box gives the denied binaries (alternatives and symlinks),
# and the rest of its mkfs family
ALIASES = [
    "netcat",
    "nc.openbsd",
    "mke2fs",
    "mkfs.fat",
    "mkfs.vfat",
    "mkfs.exfat",
    "mkfs.msdos",
    "telinit",
    "mkdosfs",
    "mkfs.ext2",
    "mkfs.ext3",
    "mkfs.bfs",
    "mkfs.cramfs",
    "mkfs.f2fs",
    "mkfs.jffs2",
    "mkfs.minix",
    "mkfs.ubifs",
    "mkntfs",
]


@pytest.mark.parametrize("wrapper", [[], ["sudo"]], ids=["bare", "sudo"])
@pytest.mark.parametrize("binary", ALIASES)
def test_red_another_name_of_a_denied_binary_is_refused(binary, wrapper):
    got = judge([*wrapper, binary])
    assert got.startswith(f"denied: Binary '{binary}'"), got


@pytest.mark.parametrize("binary", DENIED)
def test_ctl_a_bare_denied_binary_is_refused_as_before(binary):
    assert judge([binary]).startswith(f"denied: Binary '{binary}' is blocked")


@pytest.mark.parametrize("binary", DENIED)
def test_ctl_env_is_refused_as_itself(binary):
    assert judge(["env", binary]).startswith("denied: Binary 'env' is blocked")


def test_ctl_an_allowed_binary_behind_a_wrapper_still_runs():
    assert judge(["timeout", "5", "echo"]) == "allowed"


@pytest.mark.parametrize("shell", ["sh", "bash"])
@pytest.mark.parametrize("binary", DENIED)
def test_limit_code_run_through_a_shell_is_not_inspected(binary, shell):
    assert judge([shell, "-c", binary]) == "allowed"


@pytest.fixture
def record(tmp_path, monkeypatch):
    """A case's audit record, under the cases dir the case-data check guards."""
    case = tmp_path / "cases" / "case-a"
    (case / "audit").mkdir(parents=True)
    (case / "audit" / "sift-mcp.jsonl").write_text("{}\n")
    monkeypatch.setenv("VHIR_CASES_DIR", str(tmp_path / "cases"))
    monkeypatch.setattr(security, "resolve_case_dir", lambda: str(case))
    return str(case / "audit" / "sift-mcp.jsonl")


CASE_FORMS = {
    "timeout-s": ["timeout", "-s", "KILL", "5"],
    "sudo-user": ["sudo", "--user", "root"],
    "time-o": ["time", "-o", "x"],
    "sudo-Eu": ["sudo", "-Eu", "root"],
    "sudo-nu": ["sudo", "-nu", "root"],
    "timeout-vs": ["timeout", "-vs", "KILL", "5"],
}


@pytest.mark.parametrize("wrapper", list(CASE_FORMS.values()), ids=list(CASE_FORMS))
def test_red_the_case_data_check_looks_past_a_wrapper_option_value(record, wrapper):
    with pytest.raises(ValueError, match="Blocked"):
        security.validate_case_data_targets([*wrapper, "rm", record])


def test_ctl_the_case_data_check_looks_past_a_bare_wrapper(record):
    with pytest.raises(ValueError, match="Blocked"):
        security.validate_case_data_targets(["sudo", "rm", record])


@pytest.mark.parametrize(
    "command, found",
    [
        (["stdbuf", "-o", "0", "ewfmount", "a", "b"], ("ewfmount", ["a", "b"])),
        (["timeout", "--kill-after", "5", "60", "xmount", "a"], ("xmount", ["a"])),
        (["sudo", "nice", "losetup", "-f", "img"], ("losetup", ["-f", "img"])),
    ],
    ids=["stdbuf-o", "timeout-kill-after", "sudo-nice"],
)
def test_ctl_the_mount_record_finds_the_tool_as_before(command, found):
    assert mounts.tool_of(command) == found


@pytest.mark.parametrize(
    "command, found",
    [
        (["time", "-o", "x", "ewfmount", "a", "b"], ("ewfmount", ["a", "b"])),
        (["sudo", "-Eu", "root", "xmount", "a"], ("xmount", ["a"])),
        (["sudo", "-nu", "root", "mount", "a", "b"], ("mount", ["a", "b"])),
        (["timeout", "-vs", "KILL", "5", "ewfmount", "a"], ("ewfmount", ["a"])),
    ],
    ids=["time-o", "sudo-Eu", "sudo-nu", "timeout-vs"],
)
def test_red_the_mount_record_looks_past_a_wrapper_option_value(command, found):
    assert mounts.tool_of(command) == found


# The shared unwrap changed these: the mount record found "FOO=1" and "root" before it
@pytest.mark.parametrize(
    "command",
    [
        ["sudo", "FOO=1", "mount", "a", "b"],
        ["sudo", "--user", "root", "mount", "a", "b"],
    ],
    ids=["sudo-assignment", "sudo-user"],
)
def test_changed_the_mount_record_looks_past_an_assignment_and_a_long_option(command):
    assert mounts.tool_of(command) == ("mount", ["a", "b"])


# the dangerous-flag check reads the wrapper's name as the tool: grep's -E, which
# grep may take, is refused behind timeout (a pin of how it works today)
def test_a_flag_the_program_may_take_is_refused_behind_a_wrapper():
    assert judge(["grep", "-E", "a|b", "f"]) == "allowed"
    refused = "Blocked dangerous flag '-E' in extra_args for timeout"
    with pytest.raises(ValueError, match=refused):
        judge(["timeout", "60", "grep", "-E", "a|b", "f"])
