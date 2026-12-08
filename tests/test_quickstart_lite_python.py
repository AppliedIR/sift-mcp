"""quickstart-lite builds a new venv on deps/python-choice.sh's pick, and both
installers need uv 0.8.0 (the first with `python install --no-bin`).

Lite keeps an existing venv as it is in this release (a lite re-run that
rebuilds one comes later). The real steps run sourced with the stand-ins of
tests/python_fakes.py; the tree is a test folder with the real helper and
/usr/bin replaced by a test folder.
"""

from __future__ import annotations

import importlib.util
import subprocess
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location(
    "python_fakes", Path(__file__).parent / "python_fakes.py"
)
fakes_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fakes_mod)

ROOT = Path(__file__).parent.parent
LITE = (ROOT / "quickstart-lite.sh").read_text()
SETUP = fakes_mod.SETUP.read_text()
STEP_START = "# The venv's interpreter"
STEP_END = 'ok "Venv exists at $VENV_DIR"\nfi\n'
FLOOR_START = "# Older uv installs"
DONE = "Downloaded a private Python 3.12 for Valhuntir"


def _step():
    """Lite's venv step, from its first comment line to the end of its if."""
    assert STEP_START in LITE, f"quickstart-lite.sh has no {STEP_START!r} step"
    s = LITE.index(STEP_START)
    assert STEP_END in LITE[s:], f"quickstart-lite.sh's venv step has no {STEP_END!r}"
    return LITE[s : LITE.index(STEP_END, s) + len(STEP_END)]


def _floor(text):
    """An installer's uv floor check, from its comment line to the end of its if."""
    assert FLOOR_START in text, f"the installer has no {FLOOR_START!r} check"
    s = text.index(FLOOR_START)
    assert "\nfi\n" in text[s:], "the installer's uv floor check has no closing fi"
    return text[s : text.index("\nfi\n", s) + 4]


@pytest.fixture
def f(tmp_path):
    fk = fakes_mod.Fakes(tmp_path)
    tree = tmp_path / "tree"
    (tree / "deps").mkdir(parents=True)
    helper = fakes_mod.HELPER.read_text() if fakes_mod.HELPER.exists() else ""
    (tree / "deps" / "python-choice.sh").write_text(
        helper.replace("PC_SYSTEM_DIR=/usr/bin\n", f'PC_SYSTEM_DIR="{fk.system}"\n')
    )
    fk.tree = tree
    fk.venv = fk.home / ".vhir" / "venv"
    return fk


def _lite(f, **env):
    script = (
        "set -euo pipefail\n"
        'fail() { echo "FAIL $*"; exit 1; }; ok() { echo "OK $*"; }\n'
        'warn() { echo "WARN $*"; }\n'
        f'SCRIPT_DIR="{f.tree}"; VENV_DIR="{f.venv}"\n'
        'VENV_PYTHON="$VENV_DIR/bin/python"\n' + _step() + 'echo "END"\n'
    )
    p = subprocess.run(
        ["/bin/bash", "-c", script],
        env=f.env(**env),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=60,
    )
    return p.returncode, p.stdout


def _uv_venvs(f):
    return [c for c in f.uv_calls() if c.startswith("uv venv")]


def test_lite_builds_a_new_venv_on_a_usr_bin_3_12(f):
    py = f.python(f.system / "python3", "3.12.3")
    rc, out = _lite(f)
    assert rc == 0 and "END" in out, out
    calls = _uv_venvs(f)
    assert len(calls) == 1, (calls, out)
    [call] = calls
    assert f"--python {py}" in call and "--no-python-downloads" in call, call
    assert DONE not in out


def test_lite_builds_a_new_venv_on_a_private_3_12_and_says_so_once(f):
    f.python(f.system / "python3", "3.10.12")
    rc, out = _lite(f)
    assert rc == 0 and "END" in out, out
    calls = _uv_venvs(f)
    assert len(calls) == 1, (calls, out)
    [call] = calls
    assert f"--python {f.home / '.vhir' / 'python'}/" in call, call
    assert out.count(DONE) == 1, out


def test_lite_never_builds_on_a_newer_python_first_on_path(f):
    f.python(f.stub / "python3", "3.13.1")
    f.python(f.system / "python3", "3.10.12")
    rc, out = _lite(f)
    calls = _uv_venvs(f)
    assert len(calls) == 1, (calls, out)
    [call] = calls
    assert rc == 0 and str(f.stub) not in call, call


def test_lite_builds_a_new_venv_on_a_3_12_when_usr_bin_python3_is_3_13(f):
    f.python(f.system / "python3", "3.13.1")
    rc, out = _lite(f)
    assert rc == 0 and "END" in out, out
    calls = _uv_venvs(f)
    assert len(calls) == 1, (calls, out)
    [call] = calls
    assert f"--python {f.home / '.vhir' / 'python'}/" in call, call


def test_lite_fails_with_nothing_made_when_the_pick_fails(f):
    f.python(f.system / "python3", "3.10.12")
    rc, out = _lite(f, STUB_UV_FAIL_INSTALL="1")
    assert rc != 0 and "FAIL" in out and "END" not in out, out
    assert not f.venv.exists() and _uv_venvs(f) == []


def test_lite_keeps_an_existing_venv(f):
    f.python(f.venv / "bin" / "python", "3.12.3")
    rc, out = _lite(f)
    assert rc == 0 and "Venv exists" in out and _uv_venvs(f) == [], out


# --- uv 0.8.0 in both installers ---------------------------------------------------------


@pytest.mark.parametrize("name", ["setup", "lite"])
@pytest.mark.parametrize(
    "version,passes",
    [
        ("0.7.22", False),
        ("0.6.9", False),
        ("0.8.0", True),  # guard: passes at r1 by design
        ("0.9.2", True),  # guard: passes at r1 by design
        ("1.0.0", True),  # guard: passes at r1 by design
    ],
)
def test_both_installers_need_uv_0_8_0(f, name, version, passes):
    step = _floor(SETUP if name == "setup" else LITE)
    script = (
        "set -euo pipefail\n"
        'fail() { echo "FAIL $*"; exit 1; }; err() { echo "ERR $*"; }\n'
        + step
        + 'echo "END"\n'
    )
    p = subprocess.run(
        ["/bin/bash", "-c", script],
        env=f.env(STUB_UV_VERSION=version),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=30,
    )
    assert (p.returncode == 0 and "END" in p.stdout) is passes, p.stdout
    if not passes:
        assert "older than 0.8.0" in p.stdout, p.stdout
