"""deps/python-choice.sh: the one place that chooses the venv's interpreter.

`pick` takes a final Python 3.11 or 3.12, the ones this release is tested on,
from /usr/bin (python3, else a python3.1x), never one that is only first on
PATH and never a pre-release; otherwise it installs a private uv-managed 3.12
into ~/.vhir/python, with no links in ~/.local/bin and never as uv's default.
It prints one line, "<interpreter> system|managed". `check <venv>` passes a
venv whose python is final and 3.11 or later, so a 3.13 venv is kept, and
pc_untested gives the line that says such a venv isn't tested. The rebuild's
record (~/.vhir/python-rebuild.json) is JSON whatever its paths hold, and a
resume reads it back.

The helper is sourced into bash with a stand-in uv first on PATH, stand-in
interpreters (tests/python_fakes.py) and /usr/bin replaced by a test folder.
"""

from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import time
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location(
    "python_fakes", Path(__file__).parent / "python_fakes.py"
)
fakes_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fakes_mod)
HELPER = fakes_mod.HELPER

PC_LINE = (
    "Downloading a private Python 3.12 for Valhuntir (about 30-40 MB, once; about"
    " 100 MB installed). It is used only by Valhuntir's own environment; the"
    " system python3 is not changed."
)
PC_DONE_LINE = PC_LINE.replace("Downloading", "Downloaded", 1)
# The same line as vhir update's for a venv it keeps on an untested Python.
UNTESTED = "This install uses Python {}, which this release isn't tested on."


@pytest.fixture
def f(tmp_path):
    return fakes_mod.Fakes(tmp_path)


def _sh(f, script, timeout=60, **env):
    """Source the helper as setup does (set -euo pipefail), point its system
    folder at the test's, then run `script`: (rc, stdout, stderr)."""
    prologue = f'set -euo pipefail\nsource "{HELPER}"\nPC_SYSTEM_DIR="{f.system}"\n'
    p = subprocess.run(
        ["/bin/bash", "-c", prologue + script],
        env=f.env(**env),
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    return p.returncode, p.stdout, p.stderr


def _pick(f, **env):
    return _sh(f, "pc_main pick\n", **env)


def _installs(f):
    return [c for c in f.uv_calls() if c.startswith("uv python install")]


# --- system interpreters -------------------------------------------------------


def test_a_final_usr_bin_python3_at_3_12_is_picked(f):
    py = f.python(f.system / "python3", "3.12.3")
    rc, out, err = _pick(f)
    assert rc == 0 and out == f"{py} system\n", (out, err)
    assert _installs(f) == []


def test_a_newer_python_first_on_path_is_never_picked(f):
    f.python(f.stub / "python3", "3.13.1")
    f.python(f.stub / "python3.13", "3.13.1")
    f.python(f.system / "python3", "3.10.12")
    rc, out, err = _pick(f)
    assert rc == 0, err
    words = out.split()
    assert len(words) == 2, (out, err)
    picked, kind = words
    assert kind == "managed" and not picked.startswith(str(f.stub)), out


@pytest.mark.parametrize("name", ["python3", "python3.11"])
def test_a_pre_release_in_usr_bin_is_never_picked(f, name):
    f.python(f.system / "python3", "3.10.12")
    f.python(f.system / name, "3.11.0", "candidate")
    rc, out, err = _pick(f)
    words = out.split()
    assert rc == 0 and len(words) == 2, (out, err)
    assert words[1] == "managed", (out, err)


def test_a_usr_bin_python3_12_is_picked_when_python3_is_3_10(f):
    f.python(f.system / "python3", "3.10.12")
    py = f.python(f.system / "python3.12", "3.12.3")
    rc, out, err = _pick(f)
    assert rc == 0 and out == f"{py} system\n", (out, err)
    assert _installs(f) == []


def test_a_final_usr_bin_python3_at_3_11_is_picked(f):
    py = f.python(f.system / "python3", "3.11.9")
    rc, out, err = _pick(f)
    assert rc == 0 and out == f"{py} system\n", (out, err)
    assert _installs(f) == []


def test_a_usr_bin_python3_at_3_13_gives_the_private_3_12(f):
    """3.13 is newer than this release is tested on: a new venv isn't built on
    it."""
    f.python(f.system / "python3", "3.13.1")
    f.python(f.system / "python3.13", "3.13.1")
    rc, out, err = _pick(f)
    words = out.split()
    assert rc == 0 and len(words) == 2, (out, err)
    picked, kind = words
    private = f.home / ".vhir" / "python"
    assert kind == "managed" and picked.startswith(f"{private}/"), out


def test_a_usr_bin_python3_12_is_picked_when_python3_is_3_13(f):
    f.python(f.system / "python3", "3.13.1")
    py = f.python(f.system / "python3.12", "3.12.3")
    rc, out, err = _pick(f)
    assert rc == 0 and out == f"{py} system\n", (out, err)
    assert _installs(f) == []


def test_a_usr_bin_python3_10_is_never_picked(f):
    f.python(f.system / "python3", "3.10.12")
    f.python(f.system / "python3.10", "3.10.12")
    rc, out, err = _pick(f)
    words = out.split()
    assert rc == 0 and len(words) == 2, (out, err)
    assert words[1] == "managed", (out, err)


# --- the private managed 3.12 ---------------------------------------------------


def test_the_managed_pick_is_a_private_3_12_in_vhir_python(f):
    f.python(f.system / "python3", "3.10.12")
    rc, out, err = _pick(f)
    assert rc == 0, err
    words = out.split()
    assert len(words) == 2, (out, err)
    picked, kind = words
    private = f.home / ".vhir" / "python"
    assert kind == "managed" and picked.startswith(f"{private}/"), out
    installs = _installs(f)
    assert len(installs) == 1, (installs, out, err)
    [install] = installs
    assert re.search(r"\b3\.12\b", install) and "--no-bin" in install, install
    assert "--default" not in install, install
    for call in f.uv_calls():  # every uv call carries the two variables
        assert call.endswith(f"| DIR={private} BIN=0"), call
    assert not list((f.home / ".local" / "bin").glob("python*"))
    assert not (f.home / ".local" / "share" / "uv").exists()


def test_a_private_3_12_already_there_is_used_without_a_download(f):
    have = f.private()
    rc, out, err = _pick(f)
    assert rc == 0 and out == f"{have} managed\n", (out, err)
    assert _installs(f) == []


def test_a_failed_download_fails_the_pick_and_prints_no_interpreter(f):
    rc, out, err = _pick(f, STUB_UV_FAIL_INSTALL="1")
    assert rc != 0 and out == "", out
    assert not list((f.home / ".vhir").glob("python/cpython-*"))


def test_a_download_that_hangs_is_cut_off(f):
    """The install runs under a 70 s limit (here 2 s)."""
    t0 = time.monotonic()
    rc, out, _ = _sh(
        f, "PC_INSTALL_TIMEOUT=2\npc_main pick\n", STUB_UV_INSTALL_SLEEP="40"
    )
    assert rc != 0 and out == "" and time.monotonic() - t0 < 30
    assert re.search(r"^PC_INSTALL_TIMEOUT=70$", HELPER.read_text(), re.M)


def test_pick_prints_one_line_when_it_downloads(f):
    rc, out, err = _pick(f)
    assert rc == 0 and len(out.splitlines()) == 1, (out, err)
    assert out.endswith(" managed\n")


# --- the download line -------------------------------------------------------------


def test_the_download_line_is_owed_once_after_a_download(f):
    """Off a terminal, pick says nothing; finish (or lite) prints it once, in
    the past tense."""
    rc, out, err = _sh(f, "pc_pick\npc_download_note\npc_download_note\n")
    assert rc == 0, err
    said = out + err
    assert said.count(PC_DONE_LINE) == 1 and PC_LINE not in said, said


def test_no_download_line_when_nothing_was_downloaded(f):
    f.private()
    rc, out, err = _sh(f, "pc_pick\npc_download_note\n")
    assert rc == 0 and "Downloaded" not in out + err, out + err


def test_no_download_line_for_a_system_pick(f):
    f.python(f.system / "python3", "3.12.3")
    rc, out, err = _sh(f, "pc_pick\npc_download_note\n")
    assert rc == 0 and "Download" not in out + err, out + err


def test_the_lines_are_the_spec_s_words(f):
    rc, out, _ = _sh(f, 'printf "%s\\n%s\\n" "$PC_LINE" "$PC_DONE_LINE"\n')
    assert rc == 0 and out == f"{PC_LINE}\n{PC_DONE_LINE}\n"


# --- the rebuild record ----------------------------------------------------------------

ODD = 'vh "q" \\ x\tl\nn'  # a quote, a backslash, a tab and a newline
OLD = "venv.old-py310-20261202T000000Z"
SET = "PC_VENV=$T_VENV PC_OLD=$T_OLD PC_PYTHON=$T_PY PC_STOPPED={}\n_pc_record\n"


def test_the_rebuild_record_is_json_whatever_the_paths_hold(f):
    venv = f.root / ODD / "venv"
    want = {
        "old": f"{venv.parent}/{OLD}",
        "venv": str(venv),
        "python": f"{venv.parent}/py",
    }
    paths = {"T_VENV": want["venv"], "T_OLD": want["old"], "T_PY": want["python"]}
    rc, out, err = _sh(f, SET.format("true"), **paths)
    assert rc == 0, (out, err)
    text = (f.home / ".vhir" / "python-rebuild.json").read_text()
    assert len(text.splitlines()) == 1, text
    assert json.loads(text) == {**want, "gateway_stopped": True}, text


def test_a_resume_puts_back_an_old_venv_whose_path_needs_escaping(f):
    venv = f.root / ODD / "venv"
    old = venv.parent / OLD
    (old / "bin").mkdir(parents=True)
    (old / "bin" / "kept").write_text("old\n")
    (venv / "bin").mkdir(parents=True)  # the part-built new venv
    script = SET.format("false") + 'PC_VENV="" PC_OLD=""\npc_resume "$T_VENV"\n'
    rc, out, err = _sh(f, script, T_VENV=str(venv), T_OLD=str(old), T_PY=str(f.py312))
    assert rc == 0, (out, err)
    kept = venv / "bin" / "kept"
    assert kept.is_file() and kept.read_text() == "old\n", (out, err)
    assert not old.exists(), (out, err)
    assert not (f.home / ".vhir" / "python-rebuild.json").exists()


# --- check ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "version,level,rc",
    [
        ("3.13.1", "final", 0),  # kept: the pick's ceiling isn't the check's
        ("3.12.8", "final", 0),
        ("3.11.9", "final", 0),
        ("3.10.12", "final", 1),
        ("3.11.0", "candidate", 1),
        (None, None, 1),  # no python in the venv
    ],
    ids=["3.13", "3.12", "3.11", "3.10", "3.11rc", "none"],
)
def test_check_passes_only_a_final_3_11_or_later(f, version, level, rc):
    venv = f.home / ".vhir" / "venv"
    (venv / "bin").mkdir(parents=True)
    if version:
        f.python(venv / "bin" / "python", version, level)
    got, out, err = _sh(f, f'pc_main check "{venv}"\n')
    assert (got == 0) == (rc == 0), (got, out, err)


@pytest.mark.parametrize(
    "version,level,line",
    [
        ("3.13.1", "final", UNTESTED.format("3.13")),
        ("3.14.0", "final", UNTESTED.format("3.14")),
        ("3.12.8", "final", ""),
        ("3.11.9", "final", ""),
        ("3.10.12", "final", ""),  # rebuilt, not kept
        ("3.13.0", "candidate", ""),  # rebuilt, not kept
        (None, None, ""),  # no python in the venv
    ],
    ids=["3.13", "3.14", "3.12", "3.11", "3.10", "3.13rc", "none"],
)
def test_only_a_kept_venv_past_3_12_gets_the_untested_line(f, version, level, line):
    venv = f.home / ".vhir" / "venv"
    (venv / "bin").mkdir(parents=True)
    if version:
        f.python(venv / "bin" / "python", version, level)
    rc, out, err = _sh(f, f'pc_untested "{venv}"\nprintf "%s\\n" "$REPLY"\n')
    assert rc == 0 and out == f"{line}\n", (rc, out, err)


# --- every uv venv in the installers (O9) ------------------------------------------


def _commands(text):
    """Shell lines with their backslash continuations joined, comments out."""
    joined = re.sub(r"\\\n\s*", " ", text)
    return [x for x in joined.splitlines() if not x.lstrip().startswith("#")]


@pytest.mark.parametrize("name", ["setup-sift.sh", "quickstart-lite.sh", "deps/python-choice.sh"])  # fmt: skip
def test_every_uv_venv_names_its_python_and_no_downloads(name):
    text = (Path(__file__).parent.parent / name).read_text()
    venvs = [x for x in _commands(text) if re.search(r'(^|[\s;&|(])"?uv"?\s+venv\s', x)]
    assert venvs, name  # the installers make their venvs
    for line in venvs:
        assert "--python " in line and "--no-python-downloads" in line, line
