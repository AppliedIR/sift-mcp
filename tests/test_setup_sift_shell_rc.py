"""setup-sift.sh leaves the shell files to `vhir setup client`'s one managed block.

Its install steps write no vhir line (the tab-completion line stays), its
uninstall [5] removes the block and an older install's lines from every
candidate file, whatever their order, keeping a user's own lines and a linked
file a link, and a failed client step prints the lines to add by hand. These
run the installer's own steps in a scratch HOME, never the installer or a real rc.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

SCRIPT = (Path(__file__).parent.parent / "setup-sift.sh").read_text()


def _part(start: str, end: str) -> str:
    i = SCRIPT.index(start) + len(start)
    return SCRIPT[i : SCRIPT.index(end, i)]


EXAMINER = _part(
    'chmod 600 "$VHIR_CONFIG"\nfi\n', "# --- Signing passphrase and key ---"
)
PATH_PHASE = _part("# Phase 12: Add venv to PATH", "# Phase 13:")
UNINSTALL = _part("    # [5] Shell profile", "    # [6] Gateway config")
CLIENT_STEP = _part("CLIENT_LOG=$(mktemp)\n", "# vhir's undo block")

PRELUDE = """set -euo pipefail
ok() { echo "OK $*"; }; info() { echo "INFO $*"; }; warn() { echo "WARN $*"; }
prompt_yn_strict() { return 0; }  # the user's "y"
BOLD=; NC=
VENV_DIR="$HOME/.vhir/venv"; VHIR_BIN="$VENV_DIR/bin"
CASE_DIR="${CASE_DIR:-$HOME/cases}"
EXAMINER_NAME="${EXAMINER_NAME:-alice}"
CLIENT=codex; SIFT_URL=http://127.0.0.1:4508; ASK_USER_FILES=; CLIENT_IN=/dev/null
CLIENT_LOG=$(mktemp)
"""

BEGIN = "# BEGIN Valhuntir managed block (vhir setup client)"
END = "# END Valhuntir managed block"
SKEL = "# ~/.bashrc: executed by bash(1) for non-login shells.\n[ -z \"$PS1\" ] && return\nalias ll='ls -l'\n"
ZSHRC = "export USER_ZSH_LINE=1\n"
COMP = 'eval "$(register-python-argcomplete vhir)"\n'
OLD = (  # an older install's lines, and one with no "Valhuntir" text
    '\n# Valhuntir Platform\nexport VHIR_EXAMINER="old"\n'
    'export PATH="/opt/old/bin:$PATH"  # vhir-path\nexport VHIR_CASES_DIR="/old/cases"\n'
    + COMP
    + "export CODEX_CA_CERTIFICATE=/old/ca.pem  # vhir-gateway-ca\n"
)
OLD_BARE = "export CODEX_CA_CERTIFICATE=/old/ca.pem  # vhir-gateway-ca\nexport VHIR_EXAMINER=ex1\n"
NASTY = "a b$c'd\"e`touch {home}/pwned`"
VHIR = ("VHIR_", "CODEX_CA", "vhir-path", "vhir-gateway-ca", "Valhuntir", "ValiHuntIR")


def _run(home: Path, text: str, **env: str) -> subprocess.CompletedProcess:
    bin_dir = home / "stub-bin"
    bin_dir.mkdir(exist_ok=True)
    stub = bin_dir / "register-python-argcomplete"
    stub.write_text("#!/bin/sh\n")
    stub.chmod(0o755)
    out = subprocess.run(
        ["/bin/bash", "-c", PRELUDE + text],
        env={"HOME": str(home), "PATH": f"{bin_dir}:/usr/bin:/bin", **env},
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert out.returncode == 0, out.stdout + out.stderr
    return out


def _vhir_lines(home: Path) -> list[str]:
    files = [home / n for n in (".bashrc", ".zshrc", ".zshenv")]
    return [
        x
        for f in files
        if f.exists()
        for x in f.read_text().splitlines()
        if any(v in x for v in VHIR) or x in (BEGIN, END)
    ]


@pytest.fixture
def home(tmp_path):
    h = tmp_path / "home"
    h.mkdir()
    return h


@pytest.mark.parametrize("cases", ["{home}/cases", NASTY], ids=["003o", "003s"])
def test_the_install_steps_write_no_vhir_line(home, cases):
    rc, zshrc = home / ".bashrc", home / ".zshrc"
    rc.write_text(SKEL)
    zshrc.write_text(ZSHRC)
    _run(home, EXAMINER + PATH_PHASE, CASE_DIR=cases.format(home=home))
    assert rc.read_text() == SKEL + COMP and zshrc.read_text() == ZSHRC
    assert not (home / ".zshenv").exists() and not (home / "pwned").exists()


ORDERS = [(".bashrc", ".zshrc", ".zshenv"), (".zshrc", ".zshenv", ".bashrc"),
          (".zshenv", ".bashrc", ".zshrc")]  # fmt: skip
CA = "export CODEX_CA_CERTIFICATE='/h/.vhir/tls/ca-cert.pem'\n"


@pytest.mark.parametrize("ca", [CA, ""], ids=["003f-skip1", "003f-with1"])
@pytest.mark.parametrize(
    "order,link", [(o, False) for o in ORDERS] + [(ORDERS[0], True)]
)
def test_uninstall_removes_every_vhir_line_from_every_file(
    home, ca, order, link
):  # 003p-S5
    block = f"{BEGIN}\nexport VHIR_EXAMINER='ex1'\n{ca}{END}\n"
    want = {".bashrc": SKEL, ".zshrc": ZSHRC, ".zshenv": ""}
    for name in order:
        before = {".bashrc": block + SKEL + OLD, ".zshrc": ZSHRC + OLD_BARE}
        (home / name).write_text(before.get(name, block))
    if link:
        (home / "dot-zshrc").write_text((home / ".zshrc").read_text())
        (home / ".zshrc").unlink()
        (home / ".zshrc").symlink_to("dot-zshrc")
    _run(home, UNINSTALL)
    assert _vhir_lines(home) == [] and (home / ".zshrc").is_symlink() == link
    for name, text in want.items():
        assert (home / name).read_text().strip("\n") == text.strip("\n")
    assert (home / ".bashrc").read_text() == SKEL


USER = (  # a user's own lines: kept by uninstall
    'export PATH="$HOME/.vhir/venv/bin:$HOME/go/bin:$PATH"\n'
    'export PATH="$HOME/.vhir/venv/bin:$PATH"\n'
    "alias cases='cd \"$VHIR_CASES_DIR\"'\n"
    'if [ -n "${SUDO_USER:-}" ]; then\n    export VHIR_EXAMINER="$SUDO_USER"\nfi\n'
    'export VHIR_EXAMINER="${SUDO_USER:-}"\n'  # at column 0 too
)


def test_uninstall_keeps_the_users_own_lines(home):
    rc = home / ".bashrc"
    old = OLD + OLD  # a copied old line goes too
    rc.write_text(f"{BEGIN}\nexport VHIR_EXAMINER='ex1'\n{END}\n" + USER + old)
    _run(home, UNINSTALL)
    assert rc.read_text().strip("\n") == USER.strip("\n")
    syntax = subprocess.run(["bash", "-n", str(rc)], capture_output=True, text=True)
    assert syntax.returncode == 0, syntax.stderr


def test_a_begin_with_no_end_leaves_that_file_and_warns(home):
    # the user's lines after it would go with it: nothing in that file changes
    rc, zshrc = home / ".bashrc", home / ".zshrc"
    broken = SKEL + f"{BEGIN}\nexport VHIR_EXAMINER='ex1'\n" + USER + OLD
    rc.write_text(broken)
    zshrc.write_text(f"{BEGIN}\nexport VHIR_EXAMINER='ex1'\n{END}\n" + ZSHRC)
    out = _run(home, UNINSTALL).stdout.splitlines()
    assert rc.read_text() == broken
    assert zshrc.read_text() == ZSHRC  # a whole block elsewhere still goes
    line = SKEL.count("\n") + 1
    msg = "has no END line: this file is left unchanged; remove the block by hand"
    want = f"WARN {rc} line {line}: '{BEGIN[:31]}' {msg}"
    assert [x for x in out if x.startswith("WARN ")] == [want], out


def test_a_whole_block_then_one_with_no_end_leaves_the_file_and_warns(home):
    # the warning names the BEGIN left open, not the whole block's before it
    rc = home / ".bashrc"
    whole = f"{BEGIN}\nexport VHIR_EXAMINER='ex1'\n{END}\n"
    broken = whole + SKEL + f"{BEGIN}\nexport VHIR_EXAMINER='ex2'\n" + USER
    rc.write_text(broken)
    out = _run(home, UNINSTALL).stdout.splitlines()
    assert rc.read_bytes() == broken.encode()
    line = (whole + SKEL).count("\n") + 1
    msg = "has no END line: this file is left unchanged; remove the block by hand"
    want = f"WARN {rc} line {line}: '{BEGIN[:31]}' {msg}"
    assert [x for x in out if x.startswith("WARN ")] == [want], out


@pytest.mark.parametrize("code", [1, 0], ids=["003t-ii-a", "003t-ii-b"])
def test_a_failed_client_step_prints_the_lines_to_add(home, code):
    vhir = home / ".vhir" / "venv" / "bin" / "vhir"
    vhir.parent.mkdir(parents=True)
    vhir.write_text(f"#!/bin/sh\nexit {code}\n")
    vhir.chmod(0o755)
    (home / ".bashrc").write_text(SKEL)
    (home / ".zshrc").write_text(ZSHRC)
    out = _run(home, CLIENT_STEP).stdout.splitlines()
    warned = [x for x in out if "Client configuration failed" in x]
    exports = [x.strip() for x in out if x.strip().startswith("export ")]
    names = sorted(x.split("=")[0] for x in exports)
    want = ["export PATH", "export VHIR_CASES_DIR", "export VHIR_EXAMINER"]
    assert (len(warned), names) == ((1, want) if code else (0, []))
    assert _vhir_lines(home) == []
