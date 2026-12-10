"""run_command refuses by name a program that starts the program its arguments name.

Outside the six wrappers it looks past (sudo, timeout, nice, nohup, stdbuf,
time), a program that starts another (setsid, taskset, chroot, xargs, ...) is
refused by its own name, as the command or behind a wrapper, so the program it
would start can't skip the checks kept for that program.

Nothing runs: find_binary is stubbed, execute raises, and before_run stops the
call once every check has passed.
"""

import os
import subprocess
import sys
from contextlib import contextmanager
from unittest.mock import patch

import pytest
from sift_mcp import command_files
from sift_mcp.catalog import get_tool_def
from sift_mcp.exceptions import DeniedBinaryError
from sift_mcp.security import get_output_flags, is_output_flag
from sift_mcp.tools import generic
from sift_mcp.tools.generic import run_command


class Reached(Exception):
    """The command passed every check: it would have run."""


def _stop(_timeout=None):
    raise Reached


def judge(command: list[str], case: str | None = None, cwd: str | None = None) -> str:
    """'refused: <the refusal>', or 'allowed' when every check passed. ``cwd``
    is the run's folder (run_command's default, None, when not given)."""
    with (
        patch("sift_mcp.tools.generic.find_binary", return_value="/usr/bin/true"),
        patch("sift_mcp.tools.generic.execute", side_effect=AssertionError("ran")),
    ):
        try:
            run_command(command, case_dir=case, cwd=cwd, before_run=_stop)
        except (DeniedBinaryError, ValueError) as e:
            return f"refused: {e}"
        except Reached:
            return "allowed"
    raise AssertionError("run_command returned without running or refusing")


class Seen:
    """What a call's checks did: the tails they drew from its one-dash words
    (attached_paths) and the paths they checked as reads, in order."""

    def __init__(self):
        self.tails = 0
        self.reads: list[str] = []


@contextmanager
def watched():
    """A Seen for the checks run inside; each check still runs as it would."""
    seen = Seen()
    draw, check = generic.attached_paths, generic.validate_input_path

    def counted(arg):
        for tail in draw(arg):
            seen.tails += 1
            yield tail

    def recorded(path, *args, **kwargs):
        seen.reads.append(path)
        return check(path, *args, **kwargs)

    with (
        patch("sift_mcp.tools.generic.attached_paths", counted),
        patch("sift_mcp.tools.generic.validate_input_path", recorded),
    ):
        yield seen


@pytest.fixture
def where(tmp_path):
    """The case folder, and a folder outside it."""
    case, out = tmp_path / "case", tmp_path / "elsewhere"
    case.mkdir()
    out.mkdir()
    return str(case), str(out)


STARTERS = [
    # on SIFT and not used by run_command's recipes
    "setsid", "chrt", "ionice", "taskset", "flock", "nsenter", "unshare",
    "chroot", "runuser", "su", "pkexec", "sg", "setpriv", "prlimit",
    "fakeroot", "bwrap", "systemd-run", "script", "watch", "strace", "gdb",
    "perf", "busybox", "capsh", "start-stop-daemon", "setarch", "linux32",
    "linux64", "dbus-launch", "dbus-run-session", "tmux", "docker",
    "run-parts", "npx", "uv",
    # its arguments come from its input, which can't be checked
    "xargs",
    # they run a program file
    "wine", "mono",
    # not on SIFT, refused by exact name
    "doas", "numactl", "nocache", "unbuffer", "faketime", "fakechroot",
    "proot", "firejail", "parallel", "ltrace", "valgrind", "catchsegv",
    "cpulimit", "schedtool", "xvfb-run", "torsocks", "proxychains",
    "proxychains4", "sshpass", "expect", "screen", "chpst", "softlimit",
    "tini", "dumb-init", "pipx", "podman",
]  # fmt: skip


# on this box: each starts the program its arguments, or an option's value, name
SWEPT = [
    "ssh-agent", "systemd-cat", "aa-exec", "hwloc-bind", "uclampset",
    "runcon", "systemd-inhibit", "logsave", "memusage", "sotruss", "luit",
    "pasuspender", "padsp", "openvt", "gnome-session-inhibit", "debconf",
    "debconf-apt-progress", "fstab-decode", "i386", "x86_64", "winedbg",
    "msiexec", "regsvr32",
    "fcgistarter", "rotatelogs", "make-first-existing-target",
    "run-with-aspell", "stunnel3", "keyctl", "gnome-terminal",
    "x-terminal-emulator", "wpa_cli",
    "gdbtui", "runc", "rootlesskit", "dockerd-rootless.sh",
    "cautious-launcher", "kshell5", "kdeinit5_wrapper", "kwrapper5",
]  # fmt: skip


@pytest.mark.parametrize("wrapper", [[], ["timeout", "5"]], ids=["bare", "timeout"])
@pytest.mark.parametrize("name", SWEPT)
def test_red_a_starter_found_on_this_box_is_refused_by_name(name, wrapper):
    got = judge([*wrapper, name, "true"])
    assert got.startswith(f"refused: Binary '{name}'"), got
    assert "is blocked" in got, got


@pytest.mark.parametrize("name", STARTERS)
def test_red_a_program_starter_is_refused_by_name(name):
    got = judge([name, "true"])
    assert got.startswith(f"refused: Binary '{name}' is blocked"), got


@pytest.mark.parametrize("name", ["setsid", "xargs", "sshpass"])
def test_red_a_program_starter_behind_a_wrapper_is_refused_by_name(name):
    got = judge(["sudo", name, "true"])
    assert got.startswith(f"refused: Binary '{name}', run behind 'sudo',"), got


# (the starter, the command it would start with {out} for the output folder)
ROUTES = {
    "setsid-tshark-w": ["setsid", "tshark", "-r", "c.pcap", "-w", "{out}/x.pcap"],
    "setsid-pwsh-ec": ["setsid", "pwsh", "-ec", "AA"],
    "taskset-sed-i": ["taskset", "-c", "0", "sed", "-i", "s/a/b/", "f"],
    "xargs-rm": ["xargs", "rm"],
    "chroot-mkfs": ["chroot", "/", "mkfs.ext4", "x"],
    "sshpass-ssh": ["sshpass", "-p", "x", "ssh", "h"],
}  # fmt: skip


@pytest.mark.parametrize("command", list(ROUTES.values()), ids=list(ROUTES))
def test_red_a_starter_is_refused_before_what_it_starts_is_judged(command, where):
    case, out = where
    got = judge([w.format(out=out) for w in command], case)
    assert got.startswith(f"refused: Binary '{command[0]}' is blocked"), got


@pytest.mark.parametrize(
    "command",
    [
        ["nice", "-n", "5", "strings", "f"],
        ["timeout", "5", "tshark", "-r", "c.pcap"],
        ["env-parallel-not-a-name", "x"],
        ["screenshot", "x"],
    ],
    ids=["nice", "timeout", "longer-name", "name-prefix"],
)
def test_ctl_the_wrappers_and_other_names_still_run(command):
    assert judge(command) == "allowed"


# ssh, scp and sftp run, but not with an option that starts a local program:
# ProxyCommand, LocalCommand, PermitLocalCommand, KnownHostsCommand (any case,
# -o separate, attached or ending a cluster), a config file (-F), or scp's and
# sftp's -S program
SSH_HELD = {
    "ssh-o-proxycommand": ["ssh", "-o", "ProxyCommand=sh -c x", "h"],
    "ssh-o-attached": ["ssh", "-oLocalCommand=x", "h"],
    "ssh-o-space": ["ssh", "-o", "PermitLocalCommand yes", "h"],
    "ssh-o-upper": ["ssh", "-o", "KNOWNHOSTSCOMMAND=x", "h"],
    "ssh-o-lead-space": ["ssh", "-o", " proxycommand=x", "h"],
    "ssh-cluster-vo": ["ssh", "-vo", "ProxyCommand=x", "h"],
    "ssh-cluster-voattached": ["ssh", "-voProxyCommand=x", "h"],
    "ssh-F": ["ssh", "-F", "cfg", "h"],
    "ssh-cluster-vF": ["ssh", "-vFcfg", "h"],
    "scp-o": ["scp", "-o", "ProxyCommand=x", "a", "h:b"],
    "scp-F": ["scp", "-F", "cfg", "a", "h:b"],
    "scp-S": ["scp", "-S", "prog", "a", "h:b"],
    "scp-cluster-qS": ["scp", "-qS", "prog", "a", "h:b"],
    "sftp-o": ["sftp", "-oProxyCommand=x", "h"],
    "sftp-F": ["sftp", "-F", "cfg", "h"],
    "sftp-S": ["sftp", "-S", "prog", "h"],
    "timeout-ssh-o": ["timeout", "5", "ssh", "-o", "ProxyCommand=x", "h"],
}  # fmt: skip


@pytest.mark.parametrize("command", list(SSH_HELD.values()), ids=list(SSH_HELD))
def test_red_ssh_options_that_start_a_local_program_are_refused(command):
    got = judge(command)
    assert got.startswith("refused: Blocked dangerous"), got


@pytest.mark.parametrize(
    "command",
    [
        ["ssh", "-o", "StrictHostKeyChecking=no", "h"],
        ["ssh", "-lFred", "-i", "k", "h"],
        ["ssh", "-f", "-N", "h"],
        ["scp", "-P", "22", "a", "h:b"],
        ["sftp", "-P", "22", "h"],
    ],
    ids=["o-other", "l-value-F", "f-lower", "scp-P", "sftp-P"],
)
def test_ctl_ssh_scp_and_sftp_still_run(command):
    assert judge(command) == "allowed"


# ssh's -o takes a setting from a fixed set only, however it is spelled; -I (a
# provider library) is refused
SSH_NOT_ALLOWED = {
    "o-leading-eq": ["ssh", "-o", "=ProxyCommand=sh -c id", "h"],
    "o-quoted": ["ssh", "-o", '"ProxyCommand" sh -c id', "h"],
    "o-pkcs11": ["ssh", "-o", "PKCS11Provider=/x/p.so", "h"],
    "o-security-key": ["ssh", "-o", "SecurityKeyProvider=/x/k.so", "h"],
    "o-xauth": ["ssh", "-o", "XAuthLocation=/x/xauth", "h"],
    "o-off-list": ["ssh", "-o", "UserKnownHostsFile=kh", "h"],
    "scp-o-off-list": ["scp", "-o", "ControlPath=c", "a", "h:b"],
    "sftp-o-off-list": ["sftp", "-oControlMaster=yes", "h"],
    "I": ["ssh", "-I", "p.so", "h"],
    # a jump host becomes a shell ProxyCommand with the host as written
    "J": ["ssh", "-J", "h1", "h2"],
    "J-cluster": ["ssh", "-vJh1", "h2"],
    "scp-J": ["scp", "-J", "h1", "a", "h2:b"],
    "sftp-J": ["sftp", "-J", "h1", "h2"],
    "o-ProxyJump-attached": ["ssh", "-oProxyJump=h1", "h2"],
    "o-ProxyJump-spaced": ["ssh", "-o", "ProxyJump h1", "h2"],
    "o-proxyjump": ["ssh", "-oProxyJump=j", "h"],
}  # fmt: skip


@pytest.mark.parametrize(
    "command", list(SSH_NOT_ALLOWED.values()), ids=list(SSH_NOT_ALLOWED)
)
def test_red_an_ssh_setting_off_the_fixed_set_is_refused(command):
    got = judge(command)
    assert got.startswith("refused: Blocked dangerous"), got


def test_red_sshs_log_file_is_held_as_an_output(where):
    case, out = where
    got = judge(["ssh", "-E", f"{out}/log", "h"], case)
    assert got.startswith(f"refused: Output path '{out}/log'"), got
    assert judge(["ssh", "-E", f"{case}/log", "h"], case) == "allowed"


@pytest.mark.parametrize(
    "attached", ["-vE{out}/x", "-E{out}/x"], ids=["cluster", "attached"]
)
def test_sshs_attached_log_file_outside_the_case_is_refused(attached, where):
    case, out = where
    got = judge(["ssh", attached.format(out=out), "h"], case, cwd=case)
    assert got.startswith(f"refused: Output path '{out}/x'"), got


def test_sshs_attached_log_file_named_bare_lands_in_the_runs_folder(where):
    case, _ = where
    assert judge(["ssh", "-Elog", "h"], case, cwd=case) == "allowed"


# ssh's -o is a setting, not an output: it runs from a folder outside the case
SSH_O_SETTINGS = {
    "ssh-attached": ["ssh", "-oPort=22", "h"],
    "ssh-spaced": ["ssh", "-o", "Port=22", "h"],
    "scp-attached": ["scp", "-oPort=22", "a", "h:b"],
    "scp-spaced": ["scp", "-o", "Port=22", "a", "h:b"],
    "sftp-attached": ["sftp", "-oPort=22", "h"],
    "sftp-spaced": ["sftp", "-o", "Port=22", "h"],
}  # fmt: skip


@pytest.mark.parametrize(
    "command", list(SSH_O_SETTINGS.values()), ids=list(SSH_O_SETTINGS)
)
def test_ctl_an_ssh_setting_runs_from_outside_the_case(command, where):
    case, out = where
    assert judge(command, case, cwd=out) == "allowed"


@pytest.mark.parametrize(
    "command",
    [["ssh", "-oUserKnownHostsFile=kh", "h"], ["ssh", "-o", "XAuthLocation=x", "h"]],
    ids=["attached", "spaced"],
)
def test_red_an_ssh_setting_off_the_set_is_refused_from_outside_the_case(
    command, where
):
    case, out = where
    got = judge(command, case, cwd=out)
    assert got.startswith("refused: Blocked dangerous"), got


def test_ctl_ssh_settings_in_the_fixed_set_run():
    command = ["ssh", "-o", "ConnectTimeout=5", "-o", "BatchMode=yes", "h"]
    assert judge(command) == "allowed"


# ip runs, but not its subcommands that start a program (netns exec, vrf exec),
# each word spelled in full or abbreviated as ip takes it
IP_EXEC = {
    "netns-exec": ["ip", "netns", "exec", "n", "sh"],
    "net-e": ["ip", "net", "e", "n", "true"],
    "netns-exe": ["ip", "netns", "exe", "n", "true"],
    "all-netns-exec": ["ip", "-all", "netns", "exec", "true"],
    "n-netns-exec": ["ip", "-n", "a", "netns", "exec", "b", "true"],
    "vrf-exec": ["ip", "vrf", "exec", "v", "true"],
    "v-e": ["ip", "v", "e", "v", "true"],
    "sudo-netns-exec": ["sudo", "ip", "netns", "exec", "n", "true"],
    "timeout-vrf-exec": ["timeout", "5", "ip", "vrf", "exec", "v", "true"],
}  # fmt: skip


@pytest.mark.parametrize("command", list(IP_EXEC.values()), ids=list(IP_EXEC))
def test_red_ips_subcommands_that_start_a_program_are_refused(command):
    got = judge(command)
    assert got.startswith("refused: Blocked dangerous"), got


@pytest.mark.parametrize(
    "command",
    [
        ["ip", "addr"],
        ["ip", "-br", "link"],
        ["ip", "netns", "list"],
        ["ip", "netns", "identify"],
        ["ip", "vrf", "show"],
        ["ip", "n"],
        ["ip", "route", "get", "192.0.2.1"],
    ],
    ids=[
        "addr",
        "br-link",
        "netns-list",
        "netns-identify",
        "vrf-show",
        "neigh",
        "route",
    ],
)
def test_ctl_ip_still_runs(command):
    assert judge(command) == "allowed"


# a file of commands that can't be checked, or a local server program: refused
COMMAND_FILES = {
    "scp-D": ["scp", "-D", "srv", "a", "h:b"],
    "scp-cluster-qD": ["scp", "-qD", "srv", "a", "h:b"],
    "sftp-D": ["sftp", "-D", "srv", "h"],
    "sftp-b": ["sftp", "-b", "f", "h"],
    "sftp-cluster-vb": ["sftp", "-vbf", "h"],
    "ip-b": ["ip", "-b", "f"],
    "ip-bat": ["ip", "-bat", "f"],
    "ip-batch": ["ip", "-batch", "f"],
    "ip-dash-dash-batch": ["ip", "--batch", "f"],
    "ip-force-batch": ["ip", "-force", "-batch", "f"],
    "timeout-ip-batch": ["timeout", "5", "ip", "-batch", "f"],
}  # fmt: skip


@pytest.mark.parametrize(
    "command", list(COMMAND_FILES.values()), ids=list(COMMAND_FILES)
)
def test_red_a_command_file_or_local_server_is_refused(command):
    got = judge(command)
    assert got.startswith("refused: Blocked dangerous"), got


@pytest.mark.parametrize(
    "command",
    [["ip", "-br", "addr"], ["ip", "-brief", "link"], ["ip", "-B", "link"]],
    ids=["br", "brief", "B"],
)
def test_ctl_ips_brief_and_other_options_still_run(command):
    assert judge(command) == "allowed"


@pytest.fixture
def ez(tmp_path):
    """run_command's Zimmerman tools folder: MFTECmd in its own folder and flat,
    a .dll of no catalog tool, and an LECmd folder whose .dll links outside."""
    ez, outside = tmp_path / "zimmermantools", tmp_path / "x"
    (ez / "MFTECmd").mkdir(parents=True)
    (ez / "LECmd").mkdir()
    outside.mkdir()
    for dll in (
        ez / "MFTECmd" / "MFTECmd.dll",
        ez / "MFTECmd.dll",
        ez / "Foo.dll",
        outside / "LECmd.dll",
        outside / "other.dll",
    ):
        dll.write_bytes(b"")
    (ez / "LECmd" / "LECmd.dll").symlink_to(outside / "LECmd.dll")
    with patch("sift_mcp.tools.generic._EZ_TOOLS_DIR", ez):
        yield ez


# dotnet starts the .dll it is given: only an EZ tool's, in that folder
NOT_AN_EZ_TOOL = {
    "other-dll": ["dotnet", "{x}/other.dll"],
    "exec": ["dotnet", "exec", "{ez}/MFTECmd/MFTECmd.dll"],
    "link-outside": ["dotnet", "{ez}/LECmd/LECmd.dll", "-f", "f"],
    "no-catalog-tool": ["dotnet", "{ez}/Foo.dll"],
    "dot-dot-out": ["dotnet", "{ez}/MFTECmd/../../x/other.dll"],
    "no-dll": ["dotnet", "--info"],
    "nothing": ["dotnet"],
    "timeout-other-dll": ["timeout", "5", "dotnet", "{x}/other.dll"],
}  # fmt: skip


@pytest.mark.parametrize(
    "command", list(NOT_AN_EZ_TOOL.values()), ids=list(NOT_AN_EZ_TOOL)
)
def test_red_dotnet_starts_nothing_but_an_ez_tools_dll(command, ez, where):
    case, _ = where
    words = [w.format(ez=ez, x=ez.parent / "x") for w in command]
    got = judge(words, case)
    assert got.startswith("refused: dotnet runs only"), got


@pytest.mark.parametrize("wrapper", [[], ["timeout", "5"]], ids=["bare", "timeout"])
def test_red_dotnet_with_an_ez_tools_dll_is_judged_as_that_tool(wrapper, ez, where):
    """MFTECmd's own --body is held to the case, as on the bare MFTECmd."""
    case, out = where
    args = ["-f", "x", "--body", f"{out}/b"]
    want = judge(["MFTECmd", *args], case)
    assert want.startswith("refused: Output path"), want
    dll = str(ez / "MFTECmd" / "MFTECmd.dll")
    assert judge([*wrapper, "dotnet", dll, *args], case) == want


@pytest.mark.parametrize("layout", ["MFTECmd/MFTECmd.dll", "MFTECmd.dll"])
def test_ctl_dotnet_with_an_ez_tools_dll_inside_the_case_runs(layout, ez, where):
    case, _ = where
    got = judge(["dotnet", str(ez / layout), "-f", "x", "--body", f"{case}/b"], case)
    assert got == "allowed"


# a .dll named for the tool in another case is that tool, with its own checks
@pytest.mark.parametrize("stem", ["mftecmd", "MFTECMD"])
def test_red_dotnet_with_an_ez_tools_dll_in_another_case_is_that_tool(stem, ez, where):
    case, out = where
    (ez / f"{stem}.dll").write_bytes(b"")
    args = ["-f", "x", "--body", f"{out}/b"]
    want = judge(["MFTECmd", *args], case)
    assert want.startswith("refused: Output path"), want
    assert judge(["dotnet", str(ez / f"{stem}.dll"), *args], case) == want


# the run's record and its output read dotnet <Tool>.dll as Tool, as the checks do
def test_red_dotnets_ez_tool_output_is_shaped_as_that_tools(ez, where):
    case, _ = where
    with (
        patch("sift_mcp.tools.generic.find_binary", return_value="/usr/bin/true"),
        patch(
            "sift_mcp.tools.generic.execute",
            return_value={"stdout": "a,b\n", "stderr": "", "exit_code": 0},
        ),
    ):
        got = run_command(
            ["dotnet", str(ez / "MFTECmd.dll"), "-f", "x", "--csv", case],
            case_dir=case,
            cwd=case,
        )
    assert got["_output_format"] == get_tool_def("MFTECmd").output_format == "csv"


def test_red_the_audits_file_lists_read_dotnets_ez_tool_as_that_tool(ez, where):
    case, _ = where
    dll = str(ez / "MFTECmd.dll")
    command = ["dotnet", dll, "-f", "x", "--body", f"{case}/b"]
    as_checked = getattr(generic, "command_as_checked", lambda c, _cwd: c)
    checked = as_checked(command, case)
    reads, writes = command_files.named(checked, get_output_flags(checked[0]), case)
    assert f"{case}/b" in writes, (reads, writes)
    assert dll not in reads, (reads, writes)


@pytest.mark.parametrize(
    "command",
    [["dotnet", "x.dll"], ["MFTECmd", "-f", "x"], ["timeout", "5", "strings", "f"]],
    ids=["dotnet-refused", "tool", "wrapped"],
)
def test_ctl_the_audits_file_lists_read_other_commands_as_given(command, where):
    case, _ = where
    as_checked = getattr(generic, "command_as_checked", lambda c, _cwd: c)
    assert as_checked(command, case) == command


# rm's guard reads the command past its wrappers, at any depth
RM_WRAPPED = {
    "nice": ["nice", "rm", "{case}/a"],
    "timeout-rf": ["timeout", "5", "rm", "-rf", "{case}"],
    "nice-timeout": ["nice", "timeout", "5", "rm", "{case}/a"],
    "sudo-u": ["sudo", "-u", "root", "rm", "{case}/a"],
}  # fmt: skip


@pytest.mark.parametrize("command", list(RM_WRAPPED.values()), ids=list(RM_WRAPPED))
def test_red_rm_behind_a_wrapper_is_held_as_rm(command, where):
    case, _ = where
    got = judge([w.format(case=case) for w in command], case)
    assert got.startswith("refused: Blocked: rm in case directory."), got


def test_red_rm_of_the_root_behind_a_wrapper_is_refused(where):
    case, _ = where
    got = judge(["nice", "rm", "-rf", "/"], case)
    assert got.startswith("refused: Blocked: rm targeting filesystem root"), got


# an input path attached to its option (-f/etc/passwd) is checked as the
# spaced one (-f /etc/passwd) is
ATTACHED_INPUTS = {
    "grep-f": ["grep", "-f/etc/passwd", "x"],
    "grep-cluster": ["grep", "-if/etc/passwd", "x"],
    "timeout-grep-f": ["timeout", "5", "grep", "-f/etc/passwd", "x"],
    "relative": ["grep", "-f../../../../../../../../etc/passwd", "x"],
}  # fmt: skip


@pytest.mark.parametrize(
    "command", list(ATTACHED_INPUTS.values()), ids=list(ATTACHED_INPUTS)
)
def test_red_an_attached_input_path_is_checked(command, where):
    case, _ = where
    got = judge(command, case, cwd=case)
    assert got.startswith("refused: Refused (not a tool failure)"), got


@pytest.mark.parametrize(
    "command",
    [
        ["grep", "-f{case}/p", "x"],
        ["awk", "-F/", "{{print}}", "f"],
        ["sort", "-k2", "f"],
        ["grep", "-fevidence/etc/passwd", "x"],
    ],
    ids=["in-case", "awk-F-slash", "no-path", "relative-under-the-case"],
)
def test_ctl_other_attached_values_run(command, where):
    case, _ = where
    got = judge([w.format(case=case) for w in command], case, cwd=case)
    assert got == "allowed", got


# awk's input letters (-f -E -i -l) read in a cluster too, though awk reads a
# one-dash long option; and for a tool with no input letters listed, a path
# from "/", "~" or "../" in a one-dash word is checked
ATTACHED_READS = {
    "gawk-nf": ["gawk", "-nf/etc/passwd", "x"],
    "awk-E": ["awk", "-E/etc/passwd"],
    "awk-i": ["awk", "-i/etc/passwd"],
    "awk-l": ["awk", "-l/etc/passwd"],
    "tshark-r": ["tshark", "-r/etc/passwd"],
    "tar-tf": ["tar", "-tf/etc/passwd"],
    "tshark-r-eq": ["tshark", "-r/etc/name=value"],
}  # fmt: skip


@pytest.mark.parametrize(
    "command", list(ATTACHED_READS.values()), ids=list(ATTACHED_READS)
)
def test_red_an_attached_read_is_checked(command, where):
    case, _ = where
    got = judge(command, case, cwd=case)
    assert got.startswith("refused: Refused (not a tool failure)"), got


@pytest.mark.parametrize(
    "command",
    [
        ["tshark", "-r/etc/passwd"],
        ["tshark", "-r/mnt/img/etc/x"],
        ["tshark", "-r~/.ssh/known_hosts"],
    ],
    ids=["protected", "tail-of-a-longer-path", "home-tail"],
)
def test_red_a_held_attached_read_says_to_pass_it_apart(command, where):
    case, _ = where
    got = judge(command, case, cwd=case)
    assert got.startswith("refused: Refused (not a tool failure)"), got
    assert "pass the path as a separate word" in got, got


# the tool opens an attached "~" as written (the working folder's "~"), so it
# is checked so as well as expanded
@pytest.mark.parametrize(
    "link, word",
    [("/etc/passwd", "-r~"), ("/etc", "-r~/passwd")],
    ids=["a-file", "a-folder"],
)
def test_red_an_attached_home_tail_is_checked_as_written_too(link, word, where):
    case, _ = where
    os.symlink(link, os.path.join(case, "~"))
    got = judge(["tshark", word], case, cwd=case)
    assert got.startswith("refused: Refused (not a tool failure)"), got
    assert "pass the path as a separate word" in got, got


# tshark <word> judged in a child under a 1 GiB data limit: the seconds the
# checks took, the tails they drew and the paths they checked as reads, then
# the verdict (its first 300 characters)
_JUDGE_IN_A_CHILD = """
import resource, sys, time
from unittest.mock import patch
from sift_mcp.tools import generic
from sift_mcp.tools.generic import run_command
class Reached(Exception):
    pass
def stop(_timeout=None):
    raise Reached
tails, reads = [0], [0]
draw, check = generic.attached_paths, generic.validate_input_path
def counted(arg):
    for tail in draw(arg):
        tails[0] += 1
        yield tail
def recorded(*args, **kwargs):
    reads[0] += 1
    return check(*args, **kwargs)
resource.setrlimit(resource.RLIMIT_DATA, (1 << 30, 1 << 30))
case, word = sys.argv[1], sys.argv[2]
start = time.monotonic()
with (
    patch("sift_mcp.tools.generic.find_binary", return_value="/usr/bin/true"),
    patch("sift_mcp.tools.generic.attached_paths", counted),
    patch("sift_mcp.tools.generic.validate_input_path", recorded),
):
    try:
        run_command(["tshark", word], case_dir=case, cwd=case, before_run=stop)
        got = "returned"
    except Reached:
        got = "allowed"
    except ValueError as e:
        got = f"refused: {e}"
print(f"{time.monotonic() - start:.3f} {tails[0]} {reads[0]}")
print(got[:300])
"""


def judge_in_a_child(case, word: str) -> tuple[float, int, int, str] | None:
    """(seconds, tails drawn, paths checked as reads, verdict) for tshark
    <word>; None when it ran past 60 s."""
    try:
        done = subprocess.run(
            [sys.executable, "-c", _JUDGE_IN_A_CHILD, str(case), word],
            capture_output=True,
            text=True,
            timeout=60,
        )
    except subprocess.TimeoutExpired:
        return None
    assert done.returncode == 0, done.stderr[-2000:]
    counts, got = done.stdout.split("\n", 1)
    took, tails, reads = counts.split()
    return float(took), int(tails), int(reads), got.strip()


# a one-dash word over 8 KiB, for a tool with no input options listed, is
# refused before its tails are read: none drawn, none checked, none held
@pytest.mark.parametrize(
    "word", ["-r" + "/" * 65536, "-r" + "../" * 21845], ids=["slashes", "dot-dots"]
)
def test_red_a_long_attached_word_is_refused_at_once(word, where):
    case, _ = where
    done = judge_in_a_child(case, word)
    assert done is not None, "the checks ran past 60 s"
    took, tails, reads, got = done
    print(f"{len(word)} chars: took {took:.3f}s")  # recorded on a pass too (-rP)
    assert got.startswith("refused:") and "too long to check" in got, got
    assert (tails, reads) == (0, 0), (tails, reads)


# the bound is 8,192 bytes of the word as the tool gets it: a word of that
# many runs, one byte more is refused, "=" word or not, however few characters
@pytest.mark.parametrize(
    "word, held",
    [
        ("-r" + "a" * 8190, False),
        ("-r" + "a" * 8191, True),
        ("-r" + "é" * 4096, True),
        ("-rx=" + "a" * 8200, True),
    ],
    ids=["8192-bytes", "8193-bytes", "multibyte-4098-chars", "eq-word"],
)
def test_the_attached_word_bound_is_in_bytes(word, held, where):
    case, _ = where
    got = judge(["tshark", word], case, cwd=case)
    if held:
        assert got.startswith("refused:") and "too long to check" in got, got[:300]
    else:
        assert got == "allowed", got[:300]


# the tails checked for a tool with no input options listed are budgeted: at
# most 64 per word and 1,024 per call; past that the word is refused unread
@pytest.mark.parametrize(
    "words, held",
    [
        (["-r" + "/a" * 64], False),
        (["-r" + "/a" * 65], True),
        (["-r" + "/é" * 64], False),
        (["-r" + "/é" * 65], True),
        (["-r" + "/a" * 64] * 16, False),
        (["-r" + "/a" * 64] * 16 + ["-r/a"], True),
        (["-r" + "/a" * 60] * 20, True),
    ],
    ids=[
        "64-a-word",
        "65-a-word",
        "64-multibyte",
        "65-multibyte",
        "1024-a-call",
        "1025-a-call",
        "several-long-words",
    ],
)
def test_the_attached_tails_are_budgeted(words, held, where):
    case, _ = where
    got = judge(["tshark", *words], case, cwd=case)
    if held:
        assert got.startswith("refused:"), got[:300]
        assert "too many path parts to check" in got, got[:300]
    else:
        assert got == "allowed", got[:300]


def test_a_word_of_4095_tails_under_the_byte_bound_is_refused_at_once(where):
    """Refused inside its word's budget: of its 4,095 tails, one past the
    budget is drawn and at most the budget is checked. Both counts are above
    zero, so the row can't pass on a call the watch didn't see."""
    case, _ = where
    word = "-r" + "/a" * 4095  # 8,192 bytes: under the byte bound
    per_word = generic._ATTACHED_TAILS_PER_WORD
    with watched() as seen:
        got = judge(["tshark", word], case, cwd=case)
    assert got.startswith("refused:"), got[:300]
    assert "too many path parts to check" in got, got[:300]
    assert 1 <= seen.tails <= per_word + 1, seen.tails
    assert 1 <= len(seen.reads) <= per_word, len(seen.reads)


# the call's budget is one across its wrappers' words and the tool's, and
# across "=" words; each call has its own
TAIL_64 = "-r" + "/a" * 64


@pytest.mark.parametrize(
    "command",
    [
        ["timeout", *["-k" + "/a" * 64] * 8, "5", "tshark", *[TAIL_64] * 9],
        ["tshark", "-x=" + "/a" * 65],
        ["tshark", *[TAIL_64] * 16, "-x=/a"],
    ],
    ids=["wrapper-and-tool-1088", "eq-word-65", "eq-word-past-1024"],
)
def test_the_tail_budget_spans_the_call(command, where):
    case, _ = where
    got = judge(command, case, cwd=case)
    assert got.startswith("refused:"), got[:300]
    assert "too many path parts to check" in got, got[:300]


def test_a_two_dash_value_is_one_path_and_spends_no_tails(where):
    """--opt=<value> is checked as its value, one path, however many "/"."""
    case, _ = where
    value = "/a" * 4095
    with watched() as seen:
        got = judge(["tshark", "--opt=" + value], case, cwd=case)
    assert got == "allowed", got[:300]
    assert seen.tails == 0, seen.tails
    assert seen.reads == [value], [len(p) for p in seen.reads]


def test_each_call_has_its_own_tail_budget(where):
    case, _ = where
    for _ in range(2):
        got = judge(["tshark", *[TAIL_64] * 16], case, cwd=case)
        assert got == "allowed", got[:300]


# an attached "~" with no "~" in the working folder: the expanded path is what
# a protected hit would come from; elsewhere it runs. A long word with no path
# in it under the bound, or a long value as its own word, runs
@pytest.mark.parametrize(
    "command",
    [
        ["tshark", "-r~/notes.pcap"],
        ["tshark", "-Y" + "ip.len > 1 or " * 560 + "tcp"],
        ["tshark", "-Y", "ip.len > 1 or " * 700 + "tcp"],
    ],
    ids=["home-tail-no-link", "long-filter-attached", "long-filter-spaced"],
)
def test_ctl_other_attached_words_run(command, where):
    case, _ = where
    assert not os.path.lexists(os.path.join(case, "~"))
    got = judge(command, case, cwd=case)
    assert got == "allowed", got[:300]


def test_ctl_a_long_attached_value_of_a_listed_option_is_checked_as_ever(where):
    case, _ = where
    got = judge(["grep", "-f" + "a/" * 4500 + "p", "x"], case, cwd=case)
    assert got == "allowed", got[:300]


@pytest.mark.parametrize(
    "command",
    [
        ["awk", "-F/", "{{print}}", "f"],
        ["awk", "-v", "x=1", "{{print}}", "f"],
        ["tar", "-tf", "evidence/x.tar"],
        ["tshark", "-r", "/mnt/img/etc/x"],
        ["cut", "-d/", "-f1", "f"],
        ["date", "-zEurope/London"],
    ],
    ids=["awk-F-slash", "awk-v", "tar-tf-spaced", "mnt-spaced", "cut-d", "date-z"],
)
def test_ctl_other_reads_run(command, where):
    case, _ = where
    got = judge([w.format(case=case) for w in command], case, cwd=case)
    assert got == "allowed", got


# the whole rest after the input option's letter is the path, as it is for an
# output (-fsub/x is sub/x, not /x)
@pytest.mark.parametrize(
    "attached", ["-fpatterns.txt", "-fsub/x"], ids=["bare-name", "subfolder"]
)
def test_red_the_whole_attached_input_is_checked(attached, where):
    case, _ = where
    name = attached[2:]
    os.makedirs(os.path.join(case, os.path.dirname(name)), exist_ok=True)
    os.symlink("/etc/passwd", os.path.join(case, name))
    got = judge(["grep", attached, "x"], case, cwd=case)
    assert got.startswith("refused: Refused (not a tool failure)"), got


# a long option that takes a value takes the next word as it, whatever it
# looks like (sed --expression -l: "-l" is the script), so the word after it
# is read as an option, not as -l's value
LONG_VALUES = {
    "sed-expression-i": (["sed", "--expression", "-l", "-i", "s/a/b/", "f"], "-i"),
    "sed-expression-in-place": (
        ["sed", "--expression", "-l", "--in-place", "s/a/b/", "f"],
        "--in-place",
    ),
    "sed-file-i": (["sed", "--file", "-l", "-i", "f"], "-i"),
    "timeout-sed-expression-i": (
        ["timeout", "5", "sed", "--expression", "-l", "-i", "s/a/b/", "f"],
        "-i",
    ),
    "tar-exclude-to-command": (
        ["tar", "--exclude", "-f", "--to-command=sh", "-t", "a.tar"],
        "--to-command",
    ),
}  # fmt: skip


@pytest.mark.parametrize(
    "command, flag", list(LONG_VALUES.values()), ids=list(LONG_VALUES)
)
def test_red_a_long_options_value_word_is_its_value(command, flag, where):
    case, _ = where
    got = judge(command, case, cwd=case)
    assert got.startswith(f"refused: Blocked dangerous flag '{flag}'"), got


# an abbreviation of a long option that takes a value is refused: whether the
# next word is its value is getopt's prefix match
@pytest.mark.parametrize(
    "command, flag",
    [
        (["sed", "--expr", "-l", "-i", "s/a/b/", "f"], "--expr"),
        (["tar", "--excl", "-f", "--to-command=sh", "-t", "a.tar"], "--excl"),
    ],
    ids=["sed-expr", "tar-excl"],
)
def test_red_an_abbreviated_long_option_that_takes_a_value_is_refused(
    command, flag, where
):
    case, _ = where
    got = judge(command, case, cwd=case)
    assert got.startswith(f"refused: Blocked dangerous flag '{flag}'"), got
    assert "spell the option in full" in got, got


@pytest.mark.parametrize(
    "command",
    [
        ["sed", "--expression", "p", "f"],
        ["sed", "--expression=p", "f"],
        ["sed", "--expr=p", "f"],
        ["tar", "--exclude", "x*", "-tf", "a.tar"],
    ],
    ids=["spaced", "attached", "abbreviated-attached", "tar"],
)
def test_ctl_a_long_options_value_runs(command, where):
    case, _ = where
    got = judge(command, case, cwd=case)
    assert got == "allowed", got


def test_red_a_long_options_value_is_not_read_as_an_option(where):
    """sed --expression -i f: "-i" is the script, and nothing is edited."""
    case, _ = where
    got = judge(["sed", "--expression", "-i", "f"], case, cwd=case)
    assert got == "allowed", got


# tar takes only its list mode's options; any other, however spelled, is
# refused: its compress program (-I), its update and concatenate modes, its
# volume script (-F), and a long option not spelled in full
TAR_OFF_THE_LIST = {
    "I-spaced": (["tar", "-tf", "a.tar", "-I", "sh"], "-I"),
    "I-attached": (["tar", "-tIsh", "-f", "a.tar"], "-I"),
    "u": (["tar", "-uf", "a.tar", "f"], "-u"),
    "u-old-style": (["tar", "uf", "a.tar", "f"], "-u"),
    "update": (["tar", "--update", "-f", "a.tar", "f"], "--update"),
    "A": (["tar", "-Af", "a.tar", "b.tar"], "-A"),
    "catenate": (["tar", "--catenate", "-f", "a.tar", "b.tar"], "--catenate"),
    "concatenate": (["tar", "--concatenate", "-f", "a.tar", "b.tar"], "--concatenate"),
    "F": (["tar", "-tf", "a.tar", "-F", "sh"], "-F"),
    "li": (["tar", "--li", "-f", "a.tar"], "--li"),
    "timeout-I": (["timeout", "5", "tar", "-tf", "a.tar", "-I", "sh"], "-I"),
}  # fmt: skip


@pytest.mark.parametrize(
    "command, flag", list(TAR_OFF_THE_LIST.values()), ids=list(TAR_OFF_THE_LIST)
)
def test_red_a_tar_option_off_its_list_is_refused(command, flag, where):
    case, _ = where
    got = judge(command, case, cwd=case)
    assert got.startswith(f"refused: Blocked dangerous flag '{flag}'"), got
    assert "not one of tar's allowed options" in got, got
    assert got.endswith("for tar"), got


# an archive named host:file (a ":" before any "/") is read from that host
# over rsh or ssh, unless --force-local is in the command
TAR_HOST_ARCHIVE = {
    "f-spaced": ["tar", "-tf", "host:a.tar"],
    "f-attached": ["tar", "-tfhost:a.tar"],
    "old-style": ["tar", "tf", "host:a.tar"],
    "file-eq": ["tar", "-t", "--file=host:a.tar"],
    "file-spaced": ["tar", "-t", "--file", "host:a.tar"],
    "user-host-path": ["tar", "-tf", "u@host:/x.tar"],
}  # fmt: skip


@pytest.mark.parametrize(
    "command", list(TAR_HOST_ARCHIVE.values()), ids=list(TAR_HOST_ARCHIVE)
)
def test_red_a_tar_archive_on_another_host_is_refused(command, where):
    case, _ = where
    got = judge(command, case, cwd=case)
    assert got.startswith("refused: Blocked"), got
    assert "--force-local" in got, got


@pytest.mark.parametrize(
    "command",
    [
        ["tar", "-tf", "host:a.tar", "--force-local"],
        ["tar", "-t", "--force-local", "-f", "host:a.tar"],
        ["tar", "-tf", "evidence/a:b.tar"],
        ["tar", "-tzvf", "x.tgz"],
        ["tar", "tvf", "x.tar"],
        ["tar", "-tf", "-"],
        ["tar", "--list", "--file", "a.tar", "--exclude=x*", "--wildcards"],
        ["tar", "-t", "-v", "--full-time", "--utc", "-f", "a.tar"],
        ["tar", "-tf", "a.tar", "-T", "names.txt", "-X", "excl.txt"],
        ["tar", "-tf", "a.tar", "-C", "d"],
    ],
    ids=[
        "force-local",
        "force-local-first",
        "colon-after-a-slash",
        "gzip-verbose",
        "old-style",
        "stdin",
        "long-list",
        "listing-options",
        "name-lists",
        "directory",
    ],
)
def test_ctl_tars_list_mode_runs(command, where):
    case, _ = where
    got = judge(command, case, cwd=case)
    assert got == "allowed", got


# an attached input is checked before an output is looked for in its word:
# sed -fout/p reads out/p (-f takes the rest), though -o<path> would be "ut/p"
@pytest.mark.parametrize(
    "word, link",
    [
        ("-fout/p", "out/p"),
        ("-nfout/p", "out/p"),
        ("-fout/p=1", "out/p=1"),
    ],
    ids=["f", "cluster", "eq-word"],
)
def test_red_an_attached_input_is_checked_before_an_output(word, link, where):
    case, _ = where
    os.makedirs(os.path.join(case, "out"), exist_ok=True)
    os.symlink("/etc/passwd", os.path.join(case, link))
    got = judge(["sed", word, "f"], case, cwd=case)
    assert got.startswith("refused: Refused (not a tool failure)"), got
    # the input named as given (out/p), never where its link leads
    assert f"path '{link}'" in got, got
    assert "/etc/passwd" not in got, got


def test_ctl_an_attached_input_in_the_case_runs(where):
    case, _ = where
    os.makedirs(os.path.join(case, "out"))
    with open(os.path.join(case, "out", "p"), "w") as f:
        f.write("p\n")
    got = judge(["sed", "-fout/p", "f"], case, cwd=case)
    assert got == "allowed", got


# tshark's filter options (-Y, -R, -f) take a filter, never a path: their value,
# attached or the next word, isn't read as one
URI = 'http.request.uri == "/etc/passwd"'
FILTERS = {
    "Y-attached": ["tshark", "-r", "f", "-Y" + URI],
    "Y-attached-proc": ["tshark", "-r", "f", '-Yframe contains "/proc/1"'],
    "R-attached": ["tshark", "-r", "f", "-2", "-R" + URI],
    "f-attached": ["tshark", "-i", "eth0", "-f/etc/passwd"],
    "Y-spaced-slash": ["tshark", "-r", "f", "-Y", "/etc/passwd"],
    "display-filter-spaced": ["tshark", "-r", "f", "--display-filter", "/etc/passwd"],
    "read-filter-eq": ["tshark", "-r", "f", "-2", "--read-filter=/etc/passwd"],
}  # fmt: skip


@pytest.mark.parametrize("command", list(FILTERS.values()), ids=list(FILTERS))
def test_red_a_tshark_filter_is_no_path(command, where):
    case, _ = where
    got = judge(command, case, cwd=case)
    assert got == "allowed", got


@pytest.mark.parametrize(
    "command",
    [
        ["tshark", "-r", "f", "-Y", URI],
        ["tshark", "-r", "f", "-Y", 'frame contains "/proc/1"'],
        ["tshark", "-r", "f", "-2", "-R", URI],
        ["tshark", "-i", "eth0", "-f", "not net 10.0.0.0/8"],
    ],
    ids=["Y-spaced", "Y-spaced-proc", "R-spaced", "f-spaced"],
)
def test_ctl_a_spaced_tshark_filter_runs(command, where):
    case, _ = where
    got = judge(command, case, cwd=case)
    assert got == "allowed", got


# its reads stay checked, attached or spaced; a filter letter later in a
# cluster is read as a cluster (over-hold only)
@pytest.mark.parametrize(
    "command",
    [
        ["tshark", "-r/etc/passwd"],
        ["tshark", "-rx/etc/passwd"],
        ["tshark", "-r", "/etc/passwd"],
        ["tshark", "-qY/etc/passwd", "-r", "f"],
        ["tshark", "-Y", URI, "-r", "/etc/passwd"],
    ],
    ids=["r-attached", "r-attached-tail", "r-spaced", "cluster", "after-a-filter"],
)
def test_ctl_tsharks_reads_are_still_checked(command, where):
    case, _ = where
    got = judge(command, case, cwd=case)
    assert got.startswith("refused: Refused (not a tool failure)"), got


# tshark writes into --export-objects <protocol>,<folder>'s folder and into
# --temp-dir's: each is held as an output, as -w's file is
TSHARK_FOLDERS_OUT = {
    "export-objects": ["tshark", "-r", "f", "--export-objects", "http,{out}/objs"],
    "export-objects-eq": ["tshark", "-r", "f", "--export-objects=http,{out}/objs"],
    "export-obj": ["tshark", "-r", "f", "--export-obj", "smb,{out}/objs"],
    "temp-dir": ["tshark", "-r", "f", "--temp-dir", "{out}"],
    "temp-dir-eq": ["tshark", "-r", "f", "--temp-dir={out}"],
    "temp": ["tshark", "-r", "f", "--temp", "{out}"],
    "timeout-export-objects": [
        "timeout", "5", "tshark", "-r", "f", "--export-objects", "http,{out}/objs",
    ],
}  # fmt: skip


@pytest.mark.parametrize(
    "command", list(TSHARK_FOLDERS_OUT.values()), ids=list(TSHARK_FOLDERS_OUT)
)
def test_red_tsharks_output_folders_outside_the_case_are_refused(command, where):
    case, out = where
    got = judge([w.format(out=out) for w in command], case, cwd=case)
    assert got.startswith("refused:"), got
    assert "outside the case directory" in got, got


@pytest.mark.parametrize(
    "command",
    [
        ["tshark", "-r", "f", "--export-objects", "http,{case}/objs"],
        ["tshark", "-r", "f", "--export-objects=http,objs"],
        ["tshark", "-r", "f", "--temp-dir", "{case}/tmp"],
        ["tshark", "-r", "f", "--temp-dir=tmp"],
    ],
    ids=["export-objects", "export-objects-relative", "temp-dir", "temp-dir-relative"],
)
def test_ctl_tsharks_output_folders_in_the_case_run(command, where):
    case, _ = where
    got = judge([w.format(case=case) for w in command], case, cwd=case)
    assert got == "allowed", got


# a two-dash filter option with "=" and nothing after it takes its (empty)
# value there: getopt doesn't take the next word, so that word is read as the
# option it is
EMPTY_FILTER_THEN = {
    "display-filter-eq-w": ["tshark", "-r", "f", "--display-filter=", "-w{out}/x"],
    "display-filter-eq-export-objects": [
        "tshark", "-r", "f", "--display-filter=", "--export-objects", "http,{out}/objs",
    ],
    "display-filter-eq-temp-dir": [
        "tshark", "-r", "f", "--display-filter=", "--temp-dir={out}",
    ],
    "read-filter-eq-w": ["tshark", "-r", "f", "-2", "--read-filter=", "-w{out}/x"],
}  # fmt: skip


@pytest.mark.parametrize(
    "command", list(EMPTY_FILTER_THEN.values()), ids=list(EMPTY_FILTER_THEN)
)
def test_red_the_word_after_an_empty_eq_filter_is_checked(command, where):
    case, out = where
    got = judge([w.format(out=out) for w in command], case, cwd=case)
    assert got.startswith("refused:"), got
    assert "outside the case directory" in got, got


# only the bare filter option, a whole word, takes the next word as its text;
# with "=", whatever follows it, the next word is read as usual
@pytest.mark.parametrize(
    "command",
    [
        ["tshark", "-r", "f", "-Y", URI],
        ["tshark", "-r", "f", "--display-filter=" + URI],
        ["tshark", "-r", "f", "--display-filter=" + URI, "-w", "out.pcap"],
    ],
    ids=["bare-Y", "display-filter-eq", "display-filter-eq-then-w"],
)
def test_ctl_a_filter_given_bare_or_with_eq_runs(command, where):
    case, _ = where
    got = judge(command, case, cwd=case)
    assert got == "allowed", got


# a word after an option that may take a value (-r, -H, or one tshark's help
# doesn't list as a switch) may be that option's value: it is checked as any
# word is, though it starts like a filter option
AFTER_A_VALUE_OPTION = {
    "r-then-Y": ["tshark", "-r", "-Y/../../../../../../etc/passwd"],
    "H-then-Y": ["tshark", "-H", "-Y/etc/passwd", "-r", "f"],
    "unlisted-then-f": ["tshark", "-K", "-f/etc/passwd", "-r", "f"],
    "r-then-bare-Y": ["tshark", "-r", "-Y", "/etc/passwd"],
}  # fmt: skip


@pytest.mark.parametrize(
    "command", list(AFTER_A_VALUE_OPTION.values()), ids=list(AFTER_A_VALUE_OPTION)
)
def test_red_a_value_options_value_is_checked_though_it_looks_like_a_filter(
    command, where
):
    case, _ = where
    got = judge(command, case, cwd=case)
    assert got.startswith("refused: Refused (not a tool failure)"), got


@pytest.mark.parametrize(
    "command",
    [
        ["tshark", "-r", "f", "-V", "-Y" + URI],
        ["tshark", "-qV", "-Y" + URI, "-r", "f"],
        ["tshark", "--color", "-Y", URI, "-r", "f"],
    ],
    ids=["after-a-switch", "after-a-switch-cluster", "after-a-long-switch"],
)
def test_ctl_a_filter_after_a_switch_runs(command, where):
    case, _ = where
    got = judge(command, case, cwd=case)
    assert got == "allowed", got


# --export-objects takes <protocol>,<folder>: one with no folder is refused
@pytest.mark.parametrize(
    "command",
    [
        ["tshark", "-r", "f", "--export-objects", "http,"],
        ["tshark", "-r", "f", "--export-objects=http,"],
        ["tshark", "-r", "f", "--export-objects=http"],
        ["tshark", "-r", "f", "--export-objects="],
    ],
    ids=["spaced-empty", "eq-empty", "no-comma", "no-value"],
)
def test_red_an_export_with_no_folder_is_refused(command, where):
    case, _ = where
    got = judge(command, case, cwd=case)
    assert got.startswith("refused: Refused (not a tool failure)"), got
    assert "names no folder" in got, got


def test_ctl_the_word_after_a_filter_with_eq_is_checked(where):
    case, out = where
    got = judge(
        ["tshark", "-r", "f", "--display-filter=tcp", f"-w{out}/x"], case, cwd=case
    )
    assert "outside the case directory" in got, got


# rm takes every word after "--" as a file, and "-" alone as one too: a file
# named "-x" in the run's folder is a target, checked as any is
RM_DASH_OPERANDS = {
    "dashdash-x": ["rm", "--", "-x"],
    "f-dashdash-rf": ["rm", "-f", "--", "-rf"],
    "dashdash-dashdash": ["rm", "--", "--"],
    "lone-dash": ["rm", "-"],
    "timeout-dashdash-x": ["timeout", "5", "rm", "--", "-x"],
}  # fmt: skip


@pytest.mark.parametrize(
    "command", list(RM_DASH_OPERANDS.values()), ids=list(RM_DASH_OPERANDS)
)
def test_red_rms_dash_named_targets_in_the_case_are_refused(command, where):
    case, _ = where
    got = judge(command, case, cwd=case)
    assert got.startswith("refused: Blocked: rm in case directory."), got


@pytest.mark.parametrize(
    "command", list(RM_DASH_OPERANDS.values()), ids=list(RM_DASH_OPERANDS)
)
def test_red_rms_dash_named_targets_in_a_protected_folder_are_refused(
    command, where, tmp_path, monkeypatch
):
    case, _ = where
    monkeypatch.setenv("VHIR_CASES_DIR", str(tmp_path / "cases"))
    other = tmp_path / "cases" / "OTHER"
    other.mkdir(parents=True)
    got = judge(command, case, cwd=str(other))
    assert got.startswith("refused: Blocked: rm in protected directory"), got


@pytest.mark.parametrize(
    "command",
    [["rm", "--", "-x"], ["rm", "-f", "-"], ["rm", "-rf", "--", "-d"]],
    ids=["dashdash-x", "lone-dash", "rf-dashdash-d"],
)
def test_ctl_rms_dash_named_targets_elsewhere_run(command, where):
    case, out = where
    got = judge(command, case, cwd=out)
    assert got == "allowed", got


# an input option's value is a file name, whole: one that starts with "-" and
# holds "=" (-link=x) is that file, never read again as an option and its value
DASH_EQ_FILE_NAMES = {
    "grep-if-cluster": ["grep", "-if-link=x", "p"],
    "grep-f-attached": ["grep", "-f-link=x", "p"],
    "grep-file-eq": ["grep", "--file=-link=x", "p"],
    "sed-f-attached": ["sed", "-f-link=x", "f"],
}  # fmt: skip


@pytest.mark.parametrize(
    "command", list(DASH_EQ_FILE_NAMES.values()), ids=list(DASH_EQ_FILE_NAMES)
)
def test_red_an_input_file_named_like_an_option_is_checked_whole(command, where):
    case, _ = where
    os.symlink("/etc/passwd", os.path.join(case, "-link=x"))
    with open(os.path.join(case, "x"), "w") as f:
        f.write("x\n")
    got = judge(command, case, cwd=case)
    assert got.startswith("refused: Refused (not a tool failure)"), got


# so is one given in its own word after the option (-f -link=x)
@pytest.mark.parametrize(
    "command",
    [
        ["grep", "-f", "-link=x", "p"],
        ["grep", "--file", "-link=x", "p"],
        ["sed", "-f", "-link=x", "f"],
    ],
    ids=["grep-f-spaced", "grep-file-spaced", "sed-f-spaced"],
)
def test_red_a_spaced_input_file_named_like_an_option_is_checked_whole(command, where):
    case, _ = where
    os.symlink("/etc/passwd", os.path.join(case, "-link=x"))
    with open(os.path.join(case, "x"), "w") as f:
        f.write("x\n")
    got = judge(command, case, cwd=case)
    assert got.startswith("refused: Refused (not a tool failure)"), got


# and one with no "=" in its name (-lnk), given in its own word
def test_red_a_spaced_input_file_named_like_a_switch_is_checked(where):
    case, _ = where
    os.symlink("/etc/passwd", os.path.join(case, "-lnk"))
    got = judge(["grep", "-f", "-lnk", "p"], case, cwd=case)
    assert got.startswith("refused: Refused (not a tool failure)"), got


def test_ctl_a_spaced_input_file_named_like_a_switch_in_the_case_runs(where):
    case, _ = where
    with open(os.path.join(case, "-pats"), "w") as f:
        f.write("p\n")
    got = judge(["grep", "-f", "-pats", "p"], case, cwd=case)
    assert got == "allowed", got


@pytest.mark.parametrize(
    "command",
    [["grep", "-f-pats=1", "p"], ["grep", "--file=-pats=1", "p"]],
    ids=["attached", "file-eq"],
)
def test_ctl_an_input_file_named_like_an_option_in_the_case_runs(command, where):
    case, _ = where
    with open(os.path.join(case, "-pats=1"), "w") as f:
        f.write("p\n")
    got = judge(command, case, cwd=case)
    assert got == "allowed", got


# GNU awk's -e is its program text (awk and nawk are gawk on SIFT): it runs, and
# the text is scanned as an inline program is
GAWK_E = {
    "gawk": ["gawk", "-e", "{print}", "f"],
    "awk": ["awk", "-e", "{print}", "f"],
    "nawk": ["nawk", "-e", "{print}", "f"],
    "gawk-two": ["gawk", "-e", "{print}", "-e", "END{print NR}", "f"],
}  # fmt: skip


@pytest.mark.parametrize("command", list(GAWK_E.values()), ids=list(GAWK_E))
def test_red_gawks_e_program_text_runs(command, where):
    case, _ = where
    got = judge(command, case, cwd=case)
    assert got == "allowed", got


# gawk's -E names its program file, as -f does: allowed as an option, its
# value is checked as an input (a path refusal, not a refused flag)
@pytest.mark.parametrize(
    "command",
    [
        ["gawk", "-E", "/etc/passwd", "f"],
        ["gawk", "-E/etc/passwd", "f"],
        ["gawk", "-E", "./prog", "f"],
    ],
    ids=["spaced", "attached", "spaced-link"],
)
def test_ctl_gawks_E_program_file_is_checked_as_an_input(command, where):
    case, _ = where
    os.symlink("/etc/passwd", os.path.join(case, "prog"))
    got = judge(command, case, cwd=case)
    assert got.startswith("refused: Refused (not a tool failure)"), got


def test_ctl_gawks_E_program_file_in_the_case_runs(where):
    case, _ = where
    with open(os.path.join(case, "prog.awk"), "w") as f:
        f.write("{print}\n")
    got = judge(["gawk", "-E", "prog.awk", "f"], case, cwd=case)
    assert got == "allowed", got


def test_limit_behind_a_wrapper_gawks_e_is_still_refused(where):
    """The wrapper's own check refuses -e, as for timeout 5 grep -e
    (test_wrapped_options.py)."""
    case, _ = where
    got = judge(["timeout", "5", "gawk", "-e", "{print}", "f"], case, cwd=case)
    assert got.startswith("refused: Blocked dangerous flag '-e'"), got
    assert got.endswith("for timeout"), got


@pytest.mark.parametrize(
    "command",
    [
        ["gawk", "-e", 'BEGIN{system("id")}', "f"],
        ["awk", "-e", '{print | "sh"}', "f"],
    ],
    ids=["gawk-system", "awk-pipe"],
)
def test_red_gawks_e_program_text_is_scanned(command, where):
    case, _ = where
    got = judge(command, case, cwd=case)
    assert got.startswith("refused: Blocked dangerous awk construct"), got


# every program text gawk runs is scanned: -e's or --source's, spaced,
# attached (-e<text>) or after "=" (--source=, -source=), whatever its first
# character
SYSTEM = '{system("id")}'
PROGRAM_TEXTS = {
    "e-spaced-dash": ["gawk", "-e", "-1" + SYSTEM, "f"],
    "e-attached": ["gawk", "-e" + SYSTEM, "f"],
    "e-attached-dash": ["gawk", "-e-1" + SYSTEM, "f"],
    "source-eq": ["gawk", "--source=" + SYSTEM, "f"],
    "source-one-dash-eq": ["gawk", "-source=" + SYSTEM, "f"],
    "source-spaced-dash": ["gawk", "--source", "-1" + SYSTEM, "f"],
    "awk-e-attached-pipe": ["awk", '-e{print | "sh"}', "f"],
}  # fmt: skip


@pytest.mark.parametrize(
    "command", list(PROGRAM_TEXTS.values()), ids=list(PROGRAM_TEXTS)
)
def test_red_every_gawk_program_text_is_scanned(command, where):
    case, _ = where
    got = judge(command, case, cwd=case)
    assert got.startswith("refused: Blocked dangerous awk construct"), got


@pytest.mark.parametrize(
    "command",
    [
        ["gawk", "-e", "-1{print}", "f"],
        ["gawk", "-e{print}", "f"],
        ["gawk", "--source={print}", "f"],
        ["gawk", "-source={print}", "f"],
        ["gawk", "--source", "{print}", "f"],
    ],
    ids=["e-spaced-dash", "e-attached", "source-eq", "source-one-dash-eq", "source"],
)
def test_ctl_a_plain_gawk_program_text_runs(command, where):
    case, _ = where
    got = judge(command, case, cwd=case)
    assert got == "allowed", got


# mawk (1.3.4) has its own options, not gawk's: -F, -f, -v, -- and -W. It has no
# -e, so that stays refused, and it reads a file only by -f (and -W exec, whose
# file is the next word): -E, -i and -l are no input letters for it
def test_red_mawk_reads_only_its_own_input_option():
    from sift_mcp.security import get_input_flags

    assert get_input_flags("mawk") == frozenset({"-f"})
    assert get_input_flags("gawk") == frozenset({"-f", "-E", "-i", "-l"})


@pytest.mark.parametrize(
    "command",
    [
        ["mawk", "-Fi/etc/x", "{print}", "f"],
        ["mawk", "-FE/etc/x", "{print}", "f"],
        ["mawk", "-Fl/etc/x", "{print}", "f"],
    ],
    ids=["F-i", "F-E", "F-l"],
)
def test_red_a_mawk_field_separator_is_no_input(command, where):
    case, _ = where
    got = judge(command, case, cwd=case)
    assert got == "allowed", got


_HELD = "refused: Refused (not a tool failure)"


@pytest.mark.parametrize(
    "command, refused",
    [
        (["mawk", "-e", "{print}", "f"], "refused: Blocked dangerous flag '-e'"),
        (["mawk", "-f/etc/passwd", "f"], _HELD),
        (["mawk", "-W", "exec", "/etc/passwd"], _HELD),
    ],
    ids=["e", "f-attached", "W-exec"],
)
def test_ctl_mawks_e_stays_refused_and_its_reads_checked(command, refused, where):
    case, _ = where
    got = judge(command, case, cwd=case)
    assert got.startswith(refused), got


# a "~" value after an option's "=" is checked as expanded too, as an attached
# one is (tshark -r~/x), besides as written
HOME_EQ_VALUES = {
    "grep-file-eq": ["grep", "--file=~/.ssh/id_ed25519", "p"],
    "sed-file-eq": ["sed", "--file=~/.ssh/id_ed25519", "f"],
    "gawk-one-dash-file-eq": ["gawk", "-file=~/.ssh/id_ed25519", "x"],
    "tshark-read-file-eq": ["tshark", "--read-file=~/.ssh/known_hosts"],
}  # fmt: skip


@pytest.mark.parametrize(
    "command", list(HOME_EQ_VALUES.values()), ids=list(HOME_EQ_VALUES)
)
def test_red_a_home_value_after_eq_is_checked_as_expanded(command, where):
    case, _ = where
    got = judge(command, case, cwd=case)
    assert got.startswith("refused: Refused (not a tool failure)"), got


def test_ctl_a_home_value_after_eq_is_still_checked_as_written(where):
    case, _ = where
    os.symlink("/etc", os.path.join(case, "~"))
    got = judge(["grep", "--file=~/passwd", "p"], case, cwd=case)
    assert got.startswith("refused: Refused (not a tool failure)"), got


# a refusal names the path as given, never where a link in it leads
@pytest.mark.parametrize(
    "link, to, command, hidden",
    [
        ("lnk", "/etc/passwd", ["cat", "./lnk"], "/etc/passwd"),
        ("d", "/etc", ["cat", "d/passwd"], "/etc/passwd"),
        ("lnk", "/etc/passwd", ["grep", "-f./lnk", "p"], "/etc/passwd"),
        ("o", "{out}", ["sort", "-o", "o/x", "f"], "{out}"),
        ("h", "{home}/.config", ["sort", "-o", "h/x", "f"], "{home}/.config/x"),
    ],
    ids=[
        "input-file",
        "input-folder",
        "input-attached",
        "output-outside",
        "output-home",
    ],
)
def test_red_a_refusal_names_the_path_as_given(link, to, command, hidden, where):
    case, out = where
    home = os.path.realpath(os.path.expanduser("~"))
    fill = {"out": os.path.realpath(out), "home": home}
    os.symlink(to.format(**fill), os.path.join(case, link))
    got = judge(command, case, cwd=case)
    assert got.startswith("refused:"), got
    assert hidden.format(**fill) not in got, got


@pytest.mark.parametrize(
    "to, hidden",
    [("/var/tmp", "/var/tmp"), ("/opt", "/opt/x")],
    ids=["blocked", "other"],
)
def test_red_a_refusal_with_no_case_names_the_path_as_given(to, hidden, where):
    from sift_mcp.security import validate_output_path

    _, out = where
    os.symlink(to, os.path.join(out, "v"))
    with pytest.raises(ValueError) as e:
        validate_output_path("v/x", base=out, case_dir="")
    assert "'v/x'" in str(e.value), e.value
    assert hidden not in str(e.value), e.value


# an option's value is a file, whatever its name: one named "--" (grep -f --,
# tar -C --) is that file, checked as any is; only a "--" no option takes
# ends the options
DASHDASH_VALUES = {
    "grep-f": (["grep", "-f", "--", "p"], "/etc/passwd"),
    "grep-file": (["grep", "--file", "--", "p"], "/etc/passwd"),
    "sed-f": (["sed", "-f", "--", "f"], "/etc/passwd"),
    "tar-f": (["tar", "-tf", "--"], "/etc/passwd"),
    "tar-C": (["tar", "-tf", "a.tar", "-C", "--"], "/etc"),
}  # fmt: skip


@pytest.mark.parametrize(
    "command, to", list(DASHDASH_VALUES.values()), ids=list(DASHDASH_VALUES)
)
def test_red_an_option_value_named_dashdash_is_checked(command, to, where):
    case, _ = where
    os.symlink(to, os.path.join(case, "--"))
    got = judge(command, case, cwd=case)
    assert got.startswith("refused: Refused (not a tool failure)"), got
    assert "path '--'" in got, got


@pytest.mark.parametrize(
    "command",
    [
        ["grep", "--", "p", "f"],
        ["grep", "-f", "pats", "--", "p", "f"],
        ["sort", "--", "f"],
        ["tar", "-tf", "a.tar", "--"],
    ],
    ids=["grep", "grep-f-then", "sort", "tar"],
)
def test_ctl_an_end_of_options_dashdash_runs(command, where):
    case, _ = where
    got = judge(command, case, cwd=case)
    assert got == "allowed", got


def test_ctl_an_option_value_named_dashdash_in_the_case_runs(where):
    case, _ = where
    with open(os.path.join(case, "--"), "w") as f:
        f.write("p\n")
    got = judge(["grep", "-f", "--", "p"], case, cwd=case)
    assert got == "allowed", got


# an input named "--" is read as a bare name is: one outside the case that
# leads to no protected path runs
@pytest.mark.parametrize("name", ["--", "lnk"], ids=["dashdash", "bare-name"])
def test_ctl_an_input_named_dashdash_outside_the_case_runs(name, where):
    case, out = where
    with open(os.path.join(out, "pats"), "w") as f:
        f.write("p\n")
    os.symlink(os.path.join(out, "pats"), os.path.join(case, name))
    got = judge(["grep", "-f", name, "p"], case, cwd=case)
    assert got == "allowed", got


# an output option's value is where it writes, whatever its name: one that
# starts with "-" (sort -o -dest, tshark --temp-dir -x) is held as an output,
# as ./-dest is
DASH_OUTPUT_VALUES = {
    "sort-o": (["sort", "-o", "-dest", "f"], "-dest", "{out}/x"),
    "sort-output": (["sort", "--output", "-dest", "f"], "-dest", "{out}/x"),
    "tshark-temp-dir": (["tshark", "-r", "f", "--temp-dir", "-x"], "-x", "{out}"),
}  # fmt: skip


@pytest.mark.parametrize(
    "command, link, to", list(DASH_OUTPUT_VALUES.values()), ids=list(DASH_OUTPUT_VALUES)
)
def test_red_a_dash_named_output_value_is_held_as_an_output(command, link, to, where):
    case, out = where
    os.symlink(to.format(out=out), os.path.join(case, link))
    got = judge(command, case, cwd=case)
    assert got.startswith("refused:"), got
    assert "outside the case directory" in got, got


def test_red_a_dash_named_output_value_into_home_settings_is_refused(where):
    case, _ = where
    home = os.path.realpath(os.path.expanduser("~"))
    os.symlink(f"{home}/.dotfile-probe", os.path.join(case, "-dest"))
    got = judge(["sort", "-o", "-dest", "f"], case, cwd=case)
    assert got.startswith("refused:"), got
    assert "a dot-file or dot-folder in the home folder" in got, got


# with a case but no run folder (cwd None) the value lands in the process's
# folder, outside the case: refused, as a bare output name is
def test_red_a_dash_named_output_value_with_no_run_folder_is_refused(where):
    case, _ = where
    got = judge(["sort", "-o", "-dest", "f"], case)
    assert got.startswith("refused:"), got
    assert "outside the case directory" in got, got


@pytest.mark.parametrize(
    "command",
    [
        ["sort", "-o", "./-dest", "f"],
        ["sort", "-o", "-dest", "f"],
        ["tshark", "-r", "f", "--temp-dir", "-x"],
    ],
    ids=["sort-o-dot-slash", "sort-o", "tshark-temp-dir"],
)
def test_ctl_a_dash_named_output_value_in_the_case_runs(command, where):
    case, _ = where
    os.mkdir(os.path.join(case, "-x"))
    got = judge(command, case, cwd=case)
    assert got == "allowed", got


# "-" alone after an output option is the standard output: it runs
@pytest.mark.parametrize(
    "command",
    [["sort", "-o", "-", "f"], ["tshark", "-r", "f", "-w", "-"]],
    ids=["sort-o", "tshark-w"],
)
def test_ctl_a_lone_dash_output_value_runs(command, where):
    case, _ = where
    got = judge(command, case, cwd=case)
    assert got == "allowed", got


# tshark's -w is in its catalogued output options: the tshark-w row above runs
# as an output written to the standard stream, not as a word left unchecked
def test_tshark_dash_w_is_an_output_flag():
    flags = get_output_flags("tshark")
    assert "-w" in flags, sorted(flags)
    assert is_output_flag("-w", flags, "tshark")


# behind a wrapper too: the output option's value is held as an output
def test_a_dash_named_output_value_behind_a_wrapper_is_held(where):
    case, out = where
    os.symlink(f"{out}/x", os.path.join(case, "-dest"))
    got = judge(["timeout", "5", "sort", "-o", "-dest", "f"], case, cwd=case)
    assert got.startswith("refused:"), got
    assert "outside the case directory" in got, got


# a link straight to a home dot-file (~/.x itself, not a file under it) is
# refused naming the path as given; the home entry it leads under is named too
@pytest.mark.parametrize(
    "command, to",
    [
        (["sort", "-o", "h", "f"], ".dotfile-probe"),
        (["sort", "-oh", "f"], ".dotfile-probe"),
        (["cat", "h"], ".claude.json"),
    ],
    ids=["write-spaced", "write-attached", "read-protected"],
)
def test_red_a_home_dotfile_refusal_names_the_path_as_given(command, to, where):
    case, _ = where
    home = os.path.realpath(os.path.expanduser("~"))
    os.symlink(f"{home}/{to}", os.path.join(case, "h"))
    got = judge(command, case, cwd=case)
    assert got.startswith("refused: Refused (not a tool failure)"), got
    assert "path 'h' leads under" in got, got
