"""A system Python without pip or venv gets them from apt, as bubblewrap and socat do.

A stock Ubuntu's Python has neither, and the installer stopped at "pip not found".
These run the installer's own lines from the Python it picked to its "[OK] Python"
line, with that Python, sudo and apt-get stubbed, never the installer.
"""

from __future__ import annotations

import subprocess
import sys

import pytest
from setup_sift_script import SCRIPT, apt_helpers

TEXT = SCRIPT.read_text()
_start = TEXT.index("    PYTHON=$PC_PYTHON\n")
_end = TEXT.index('    ok "Python $PYTHON"\n', _start)
BLOCK = TEXT[_start : TEXT.index("\n", _end) + 1]

VENV = "python{}.{}-venv".format(*sys.version_info[:2])
APT = "apt-get -o DPkg::Lock::Timeout=600 install -y"

PYTHON = f"""#!/bin/bash
echo "python $*" >> "$STATE/calls"
if [[ "$1 $2" == "-m pip" ]]; then [[ -e "$STATE/pip" ]]; exit; fi
if [[ "$1 $2" == "-c import ensurepip" ]]; then [[ -e "$STATE/venv" ]]; exit; fi
exec "{sys.executable}" -I "$@"
"""
STUBS = {
    "sudo": 'echo "sudo $*" >> "$STATE/calls"\nexec "$@"\n',
    "apt-get": """echo "apt-get $*" >> "$STATE/calls"
pkg=${!#}
[[ -e "$STATE/apt-fails-$pkg" ]] && { echo "E: Unable to locate package $pkg"; exit 100; }
case $pkg in python3-pip) touch "$STATE/pip" ;; *-venv) touch "$STATE/venv" ;; esac
""",
}


def _run(tmp_path, *, pip=True, venv=True, kind="system", fails=()):
    state = tmp_path / "state"
    stubs = tmp_path / "stubs"
    state.mkdir()
    stubs.mkdir()
    for name, body in STUBS.items():
        (stubs / name).write_text("#!/bin/bash\n" + body)
        (stubs / name).chmod(0o755)
    python = stubs / "python3.x"
    python.write_text(PYTHON)
    python.chmod(0o755)
    for have, name in ((pip, "pip"), (venv, "venv")):
        if have:
            (state / name).touch()
    for pkg in fails:
        (state / f"apt-fails-{pkg}").touch()
    harness = "\n".join(
        [
            "set -euo pipefail",
            'info(){ echo "[INFO] $*"; }; ok(){ echo "[OK] $*"; }',
            'warn(){ echo "[WARN] $*"; }; err(){ echo "[ERROR] $*"; }',
            apt_helpers(),
            f"PC_KIND={kind}; PC_PYTHON={python}",
            "if true; then",  # the block's own indentation: it sits in an if
            BLOCK,
            "fi",
            'echo "CONTINUED"',
        ]
    )
    out = subprocess.run(
        ["bash", "-c", harness],
        env={"PATH": f"{stubs}:/usr/bin:/bin", "STATE": str(state)},
        capture_output=True,
        text=True,
        timeout=60,
    )
    log = state / "calls"
    calls = log.read_text().splitlines() if log.exists() else []
    apt = [c for c in calls if c.startswith("apt-get")]
    return out.returncode, out.stdout.splitlines(), apt, python


def test_without_pip_python3_pip_is_installed_and_setup_goes_on(tmp_path):
    rc, lines, apt, python = _run(tmp_path, pip=False)
    assert rc == 0, lines
    assert apt == [f"{APT} python3-pip"]
    assert "[OK] python3-pip installed" in lines
    assert f"[OK] Python {python}" in lines and lines[-1] == "CONTINUED"
    assert not [ln for ln in lines if "pip not found" in ln]


def test_when_pip_wont_install_setup_stops_and_names_the_package(tmp_path):
    rc, lines, apt, python = _run(tmp_path, pip=False, fails=["python3-pip"])
    assert rc == 1, lines
    assert apt == [f"{APT} python3-pip"]
    assert "E: Unable to locate package python3-pip" in lines  # apt's last lines
    assert lines[-2:] == [
        f"[ERROR] pip not found for {python}",
        "  Install: sudo apt install python3-pip",
    ]


def test_without_venv_the_pythons_own_venv_package_is_installed(tmp_path):
    rc, lines, apt, python = _run(tmp_path, venv=False)
    assert rc == 0, lines
    assert apt == [f"{APT} {VENV}"]
    assert f"[OK] {VENV} installed" in lines
    assert lines[-1] == "CONTINUED"


def test_when_venv_wont_install_it_is_named_and_setup_goes_on(tmp_path):
    rc, lines, apt, python = _run(tmp_path, venv=False, fails=[VENV])
    assert rc == 0, lines
    assert f"[WARN] Could not install {VENV}." in lines
    assert f"  Install manually: sudo apt install {VENV}" in lines
    assert lines[-1] == "CONTINUED"


def test_a_stock_ubuntu_python_gets_both(tmp_path):
    rc, lines, apt, python = _run(tmp_path, pip=False, venv=False)
    assert rc == 0, lines
    assert apt == [f"{APT} python3-pip", f"{APT} {VENV}"]
    assert lines[-1] == "CONTINUED"


@pytest.mark.parametrize(
    "kind, pip, venv",
    [("system", True, True), ("managed", False, False)],
    ids=["system python with both", "private python"],
)
def test_anchor_nothing_is_installed_when_nothing_is_missing(tmp_path, kind, pip, venv):
    # the private Python comes with its own pip and venv: apt is never asked
    rc, lines, apt, python = _run(tmp_path, pip=pip, venv=venv, kind=kind)
    assert rc == 0, lines
    assert apt == []
    assert f"[OK] Python {python}" in lines and lines[-1] == "CONTINUED"
