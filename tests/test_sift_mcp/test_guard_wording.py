"""run_command's denylist is an accident guard on the program name.

It checks the name only and doesn't limit what an allowed program does, so
the refusal and the docstrings say that, and claim no security policy. The
instructions sift-mcp serves don't claim that only a few programs are blocked.
"""

from __future__ import annotations

import pytest
from sift_mcp.exceptions import DeniedBinaryError
from sift_mcp.tools import generic

GUARD = "accident guard on the program name"
CLAIMS = ("security policy", "cannot be overridden")


def _refusal() -> str:
    with pytest.raises(DeniedBinaryError, match="blocked") as exc_info:
        generic.run_command(["mkfs", "/dev/sda1"])
    return str(exc_info.value)


def _server_doc() -> str:
    from sift_mcp.server import create_server

    return create_server()._tool_manager._tools["run_command"].fn.__doc__


@pytest.mark.parametrize(
    "text",
    [
        lambda: generic.__doc__,
        lambda: generic.run_command.__doc__,
        _refusal,
        _server_doc,
    ],
    ids=["generic-module", "generic-run_command", "refusal", "server-run_command"],
)
def test_the_guard_is_described_as_an_accident_guard(text):
    got = text()
    assert GUARD in got, got
    assert [c for c in CLAIMS if c in got] == [], got


# --- sift-mcp's served instructions drop the "Only ..." claim ---

TODAY_LEN = 208  # the AVAILABLE TOOLS line at v0.6.6.2; the served text is over its cap


def test_the_served_tools_line_drops_the_only_blocked_claim():
    from sift_common.instructions import SIFT_MCP

    (line,) = [x for x in SIFT_MCP.splitlines() if x.startswith("AVAILABLE TOOLS:")]
    assert "Only mkfs" not in line and "are blocked" not in line, line
    assert len(line) <= TODAY_LEN, (len(line), line)


# --- the served instructions name no blocked programs, and say the scope ---

# The tools line as served at the base: it named five of the refused programs
OLD_TOOLS_LINE = (
    "AVAILABLE TOOLS: Most forensic tools run via run_command (curl, wget, dd, "
    "fdisk, python3, Unix tools). An accident guard refuses a few programs by "
    "name (mkfs, shutdown, kill, env, nc); the VM is the boundary."
)
SCOPE_LINE = "run_command checks program names, options and argument paths."
BLOCKED = (
    "mkfs",
    "shutdown",
    "reboot",
    "kill",
    "pkill",
    "printenv",
    "ncat",
    "netcat",
)


def test_the_served_tools_text_names_no_blocked_program_and_says_its_scope():
    """Clients cut long server instructions, and a list of names goes stale,
    so the tools text says only that some programs are blocked (the refusal
    names the program), and what run_command checks. Only this text changed
    from the base, so the served instructions grow by no more than the scope
    line."""
    import re

    from sift_common.instructions import SIFT_MCP

    lines = SIFT_MCP.splitlines()
    (at,) = [i for i, x in enumerate(lines) if x.startswith("AVAILABLE TOOLS:")]
    tools = lines[at]
    assert "refuses some programs by name" in tools, tools
    assert "refusal names the program" in tools, tools
    assert lines[at + 1] == SCOPE_LINE, lines[at : at + 2]
    assert [x for x in lines if x.startswith("BLOCKED PROGRAMS:")] == []
    text = f"{tools}\n{SCOPE_LINE}"
    named = [n for n in BLOCKED if re.search(rf"\b{re.escape(n)}\b", text)]
    assert named == [], text
    assert "Only mkfs" not in SIFT_MCP
    assert len(text) <= len(OLD_TOOLS_LINE) + 1 + len(SCOPE_LINE), len(text)
