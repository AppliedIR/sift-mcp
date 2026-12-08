"""setup-sift.sh lets vhir setup client ask only the user at a terminal.

vhir asks before changing a user's own Claude files, and only when stdin is
a terminal. The installer ran it with -y and stdin inherited (under
`curl | bash`, the script itself). Now -y gives it /dev/null (no consent),
and otherwise it gets the installer's terminal.
The block is taken from the script and run under its own shell options
with a stub vhir.
"""

import subprocess
from pathlib import Path

import pytest

SCRIPT = (Path(__file__).parent.parent / "setup-sift.sh").read_text()
# From the optional comment through the failure branch's closing fi.
_call = SCRIPT.index('"$VENV_DIR/bin/vhir" setup client')
_start = max(
    SCRIPT.rfind("# vhir setup client -y changes", 0, _call),
    SCRIPT.rfind("# vhir asks before changing", 0, _call),
)
_start = _start if _start != -1 else SCRIPT.rfind("\n", 0, _call) + 1
_end = SCRIPT.index("\n", SCRIPT.index("Client configuration failed", _call)) + 1
_end = SCRIPT.index("\nfi\n", _end - 1) + 4
CLIENT = SCRIPT[_start:_end]


def _bash(snippet, home, stdin=None, **env):
    prologue = 'set -euo pipefail\nwarn() { echo "WARN $*"; }\nBOLD=; NC=\n'
    return subprocess.run(
        ["bash", "-c", prologue + snippet],
        env={"PATH": "/usr/bin:/bin", "HOME": str(home), **env},
        stdin=stdin,
        capture_output=True,
        text=True,
        check=True,
    ).stdout


@pytest.fixture
def stub(tmp_path):
    def make(says="", rc=0):
        vhir = tmp_path / "venv" / "bin" / "vhir"
        vhir.parent.mkdir(parents=True, exist_ok=True)
        vhir.write_text(
            f'#!/bin/bash\necho "STDIN=$(readlink /proc/self/fd/0)"\necho "ARGS=$*"\necho "{says}"\nexit {rc}\n'
        )
        vhir.chmod(0o755)
        tty = tmp_path / "fake-tty"
        tty.write_text("")
        return tty

    return make


def _install(tmp_path, tty, auto_yes="false", read_from=None):
    env = dict(
        AUTO_YES=auto_yes,
        READ_FROM=read_from or str(tty),
        VENV_DIR=str(tmp_path / "venv"),
        CLIENT="claude-code",
        SIFT_URL="http://x",
    )
    with open(tty) as terminal:  # the installer's own stdin is the terminal
        return _bash(CLIENT, tmp_path, stdin=terminal, **env)


@pytest.mark.parametrize(
    "auto_yes,read_from,expected",
    [
        ("true", None, "/dev/null"),
        ("false", None, "TTY"),
        ("false", "/nonexistent", "/dev/null"),
    ],
    ids=["-y", "terminal", "no-terminal"],
)
def test_client_setup_gets_a_terminal_only_without_y(
    stub, tmp_path, auto_yes, read_from, expected
):
    tty = stub()
    out = _install(tmp_path, tty, auto_yes, read_from)
    assert f"STDIN={tty if expected == 'TTY' else expected}" in out, out
    # -y always (the wizard defaults); asking about user files only without -y
    assert " -y" in out and ("--ask-user-files" in out) is (auto_yes == "false")


def test_the_dead_deployed_block_is_gone_and_its_neighbours_stay():
    # vhir prints "deployed globally.", never the colon line it grepped for
    assert "Forensic controls deployed" not in SCRIPT
    assert "Type /welcome inside Claude Code for an introduction." in SCRIPT
    assert "# vhir's undo block" in SCRIPT


def test_no_test_feeds_the_colon_line_vhir_never_prints():
    colon = "Forensic controls deployed" + ":"
    tests = Path(__file__).parent.rglob("*.py")
    hits = [p.name for p in tests if colon in p.read_text()]
    assert hits == []
