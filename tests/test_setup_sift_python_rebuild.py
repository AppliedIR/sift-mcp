"""setup-sift.sh's venv block: a venv on Python 3.10 (or a pre-release) is
rebuilt at the same path on the picked interpreter, behind four guards. A venv
on 3.13 or later is kept, with one line saying this release isn't tested on it.

1. ~/.vhir/install.lock, held for the rest of setup's run; held -> exit 1,
   nothing moved.
2. ~/.vhir/python-rebuild.json, written before the gateway stops or anything
   moves; a setup started with it present restores first, with no network.
3. A process check after the gateway stops: any process whose argv[0..1]
   names a path under the venv, or whose maps map one, stops the rebuild,
   named (pid, unit, argv[0]); the gateway is started again, nothing moved.
4. From the rename to `finish`, INT, HUP and TERM restore and exit 130, and a
   failed install or --final (an exit) restores with one line.

A rebuilt venv gets opencti-mcp again when the old one had it, with no
question (setup's OpenCTI step, run after the block). The old one's dist-info
says it had it: its python may not run.

The real steps (the venv's Python, then the venv up to VENV_PYTHON=, without
the lock step between them) run sourced under set -euo pipefail with
stand-ins for uv, systemctl and the interpreters (tests/python_fakes.py). Their
tree is a test folder holding the real deps/python-choice.sh with /usr/bin
replaced by a test folder.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shlex
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location(
    "python_fakes", Path(__file__).parent / "python_fakes.py"
)
fakes_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fakes_mod)

SCRIPT = fakes_mod.SETUP.read_text()
_END = 'VENV_PYTHON="$VENV_DIR/bin/python"\n'
_p = SCRIPT.find("# --- The venv's Python ---")
_l = SCRIPT.find("# Every third-party package is installed", _p)
_v = SCRIPT.find("# --- Virtual environment ---", _l)
_e = SCRIPT.find(_END, _v)
# The Python step, then the venv step; the lock step between them is left out.
BLOCK = SCRIPT[_p:_l] + SCRIPT[_v : _e + len(_END)] if min(_p, _l, _v, _e) >= 0 else ""
_o = SCRIPT.find("# --- OpenCTI (optional) ---")
_d = SCRIPT.find("# --- Dependency check", _o)
OPENCTI = SCRIPT[_o:_d] if min(_o, _d) >= 0 else ""
# setup's own line that keeps the arguments it was given, for its re-run.
_a = SCRIPT.find("\nSETUP_ARGS=") + 1
ARGS_LINE = SCRIPT[_a : SCRIPT.index("\n", _a) + 1] if _a > 0 else ""
SYSTEM_LINE = "PC_SYSTEM_DIR=/usr/bin"
# Rev 5: the same text as vhir update's and check-lock.py's, ending with the
# running setup's own re-run (its path and the arguments it was given).
LOCK_HELD = (
    "Another Valhuntir install or update is running (~/.vhir/install.lock)."
    " Let it finish, then re-run: {}"
)
# Rev 5: the process check's refusal ends with the same re-run.
STOP_THESE = "Stop these, then re-run: {}"
# A kept venv on a Python this release isn't tested on: vhir update's words.
UNTESTED = "This install uses Python {}, which this release isn't tested on."
# A custom setup's arguments: a bare re-run of it would install to the defaults.
CUSTOM_ARGS = [
    "--custom",
    "--venv={venv}",
    "--port=5000",
    "--examiner=alice",
    "--cases-dir=/srv/my cases",
]
OLD = re.compile(r"^venv\.old-py310-\d{8}T\d{6}Z$")


@pytest.fixture
def f(tmp_path):
    fk = fakes_mod.Fakes(tmp_path)
    tree = tmp_path / "tree"
    (tree / "deps").mkdir(parents=True)
    helper = fakes_mod.HELPER.read_text() if fakes_mod.HELPER.exists() else ""
    assert not helper or helper.count(f"{SYSTEM_LINE}\n") == 1
    (tree / "deps" / "python-choice.sh").write_text(
        helper.replace(f"{SYSTEM_LINE}\n", f'PC_SYSTEM_DIR="{fk.system}"\n')
    )
    (tree / "deps" / "vhir.lock").write_text("# the dependency lock\n")
    fk.tree = tree
    fk.venv = fk.home / ".vhir" / "venv"
    fk.record = fk.home / ".vhir" / "python-rebuild.json"
    fk.lock = fk.home / ".vhir" / "install.lock"
    fk.new = fk.private()
    return fk


def _venv(f, version="3.10.12", level="final"):
    """An installed venv: its python, pyvenv.cfg and a package file."""
    f.python(f.venv / "bin" / "python", version, level)
    (f.venv / "pyvenv.cfg").write_text(f"version = {version}\n")
    pkg = f.venv / "lib" / "python3.10" / "site-packages" / "kept.py"
    pkg.parent.mkdir(parents=True)
    pkg.write_text("# the old venv's package\n")
    return _listing(f.venv)


def _listing(root):
    return sorted(
        (str(p.relative_to(root)), p.read_bytes() if p.is_file() else b"")
        for p in root.rglob("*")
    )


def _olds(f):
    return sorted(p.name for p in f.venv.parent.glob("venv.old-*"))


def _script(f, after, before=""):
    return (
        "set -euo pipefail\n"
        'err() { echo "ERR $*"; }; ok() { echo "OK $*"; }\n'
        'info() { echo "INFO $*"; }; warn() { echo "WARN $*"; }\n'
        + before
        + BLOCK
        + after
    )


def _env(f, **extra):
    return f.env(
        VENV_DIR=str(f.venv),
        INSTALL_DIR=str(f.tree),
        STUB_RECORD=str(f.record),
        **extra,
    )


def _block(f, after='echo "END"\n', timeout=60, before="", args=(), **extra):
    """Run the venv block (`before` it, then `after`), with `args` as "$@":
    (rc, stdout and stderr in order)."""
    p = subprocess.run(
        ["/bin/bash", "-c", _script(f, after, before), "setup-sift.sh", *args],
        env=_env(f, **extra),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
    )
    return p.returncode, p.stdout


def _uv_venvs(f):
    return [c for c in f.uv_calls() if c.startswith("uv venv")]


# --- rebuild, keep, fresh ----------------------------------------------------------


def test_a_3_10_venv_is_rebuilt_at_the_same_path_on_the_picked_python(f):
    _venv(f)
    rc, out = _block(f)
    assert rc == 0 and out.rstrip().endswith("END"), out
    assert (f.venv / "bin" / "python").read_text() == f.new.read_text()
    calls = _uv_venvs(f)
    assert len(calls) == 1, (calls, out)
    [call] = calls
    assert call.startswith(f"uv venv {f.venv} ") and f"--python {f.new}" in call
    assert "--no-python-downloads" in call, call
    olds = _olds(f)
    assert len(olds) == 1, (olds, out)
    [old] = olds
    assert OLD.match(old), old
    kept = f.venv.parent / old / "lib" / "python3.10" / "site-packages" / "kept.py"
    assert kept.is_file()  # the old venv waits for finish
    assert json.loads(f.record.read_text())["old"].endswith(old)


def test_a_pre_release_venv_is_rebuilt_too(f):
    f.python(f.venv / "bin" / "python", "3.11.0", "candidate")
    (f.venv / "pyvenv.cfg").write_text("version = 3.11.0rc1\n")
    rc, out = _block(f)
    assert rc == 0 and len(_uv_venvs(f)) == 1, out
    assert [x for x in _olds(f) if x.startswith("venv.old-py311-")], _olds(f)


def test_a_3_12_venv_is_kept(f):
    before = _venv(f, "3.12.3")
    f.gw.write_text("active")
    rc, out = _block(f)
    assert rc == 0 and "END" in out, out
    assert _listing(f.venv) == before and _olds(f) == [] and not f.record.exists()
    assert _uv_venvs(f) == []
    assert not [c for c in f.systemctl_calls() if " stop " in f" {c} "]


def test_a_3_13_venv_is_kept_and_setup_says_it_isn_t_tested(f):
    """The pick's ceiling isn't the check's: a working 3.13 venv is kept, and
    setup says so once, in the same words as vhir update."""
    before = _venv(f, "3.13.1")
    rc, out = _block(f)
    assert rc == 0 and "END" in out, out
    assert out.count(UNTESTED.format("3.13")) == 1, out
    assert _listing(f.venv) == before and _olds(f) == [] and _uv_venvs(f) == []


@pytest.mark.parametrize("version", ["3.11.9", "3.12.3"])
def test_a_kept_3_11_or_3_12_venv_gets_no_untested_line(f, version):
    _venv(f, version)
    rc, out = _block(f)
    assert rc == 0 and "END" in out and "isn't tested" not in out, out


def test_with_no_venv_and_a_3_13_python3_the_venv_is_made_on_a_3_12(f):
    f.python(f.system / "python3", "3.13.1")
    rc, out = _block(f)
    assert rc == 0 and "END" in out and "isn't tested" not in out, out
    calls = _uv_venvs(f)
    assert len(calls) == 1, (calls, out)
    [call] = calls
    assert f"--python {f.new}" in call, call


def test_with_no_venv_one_is_made_on_the_picked_python(f):
    rc, out = _block(f)
    assert rc == 0 and "END" in out, out
    calls = _uv_venvs(f)
    assert len(calls) == 1, (calls, out)
    [call] = calls
    assert f"--python {f.new}" in call and "--no-python-downloads" in call, call
    assert not f.record.exists() and _olds(f) == []


def test_with_no_usable_python_the_block_picks_a_private_3_12(f):
    """Phase 1 found no final 3.11+ in /usr/bin: uv exists only from Phase 4,
    so the managed pick happens here."""
    f.python(f.system / "python3", "3.10.12")
    f.new.unlink()
    rc, out = _block(f)
    assert rc == 0 and "END" in out, out
    calls = _uv_venvs(f)
    assert len(calls) == 1, (calls, out)
    [call] = calls
    private = f.home / ".vhir" / "python"
    assert f"--python {private}/" in call and "--no-python-downloads" in call, call


def test_a_3_10_python_in_usr_bin_is_not_used_for_the_venv(f):
    old_py = f.python(f.system / "python3", "3.10.12")
    rc, out = _block(f)
    assert rc == 0, out
    calls = _uv_venvs(f)
    assert len(calls) == 1, (calls, out)
    [call] = calls
    assert f"--python {old_py}" not in call, call


def test_a_failed_pick_moves_nothing(f):
    before = _venv(f)
    f.new.unlink()
    rc, out = _block(f, STUB_UV_FAIL_INSTALL="1")
    assert rc != 0 and "END" not in out, out
    assert _listing(f.venv) == before and _olds(f) == [] and not f.record.exists()


def test_a_folder_that_is_not_a_venv_stops_setup_before_any_pick(f):
    """--venv on a folder that isn't a venv stops on that error first: no
    Python is looked for or downloaded, and the folder is kept."""
    f.venv.mkdir(parents=True)
    (f.venv / "notes.txt").write_text("mine\n")
    f.python(f.system / "python3", "3.10.12")
    before = _listing(f.venv)
    rc, out = _block(f)
    assert rc == 1 and "exists and is not a virtual environment" in out, out
    assert [c for c in f.uv_calls() if c.startswith("uv python")] == [], out
    assert _listing(f.venv) == before


def test_the_not_a_venv_check_gates_the_pick_above_the_lock_step():
    """The Python step sets NOT_A_VENV and skips the pick on it, and that step
    sits above the lock step. With the venv step's own check ahead of a pick
    below the lock step, the row above passes too: this one doesn't."""
    check = SCRIPT.find("\n    NOT_A_VENV=true\n")
    gate = SCRIPT.find("\nif [[ $NOT_A_VENV == false ]]")
    pick = SCRIPT.find("pc_pick")  # the first pick in setup
    lock = SCRIPT.find("# Every third-party package is installed")
    assert 0 <= check < gate < pick < lock, (check, gate, pick, lock)


def test_a_missing_dependency_lock_stops_setup_before_any_pick(f):
    """No dependency lock: setup stops on that error first: no Python is looked
    for or downloaded, and the venv is not rebuilt."""
    before = _venv(f)
    (f.tree / "deps" / "vhir.lock").unlink()
    f.python(f.system / "python3", "3.10.12")
    rc, out = _block(f)
    assert rc == 1 and "Dependency lock not found" in out, out
    assert f.uv_calls() == [], out
    assert _listing(f.venv) == before and _olds(f) == [] and not f.record.exists()


# --- a rebuild keeps opencti-mcp ------------------------------------------------------


_OPENCTI_AFTER = (
    "INSTALL_OPENCTI=false\nLOCKED=()\n" + OPENCTI + 'echo "END $INSTALL_OPENCTI"\n'
)


def _dist_info(f):
    """The record uv leaves in the venv for an installed opencti-mcp."""
    site = f.venv / "lib" / "python3.10" / "site-packages"
    d = site / "opencti_mcp-0.6.6.dist-info"
    d.mkdir(parents=True)
    (d / "METADATA").write_text("Metadata-Version: 2.1\nName: opencti-mcp\n")


def _opencti(f, had, version="3.10.12"):
    """A venv (with opencti-mcp or without) through the venv block, then
    setup's OpenCTI step with no --opencti: (rc, output)."""
    assert OPENCTI, "setup-sift.sh has no OpenCTI step"
    _venv(f, version)
    if had:  # what the fake uv answers for this venv, and what is on disk
        (f.venv / ".stub-pkgs").mkdir()
        (f.venv / ".stub-pkgs" / "opencti-mcp").write_text("")
        _dist_info(f)
    return _block(f, after=_OPENCTI_AFTER, STUB_UV_TRACK="1")


def _opencti_installs(f):
    python = f.venv / "bin" / "python"
    return [
        c
        for c in f.uv_calls()
        if c.startswith(f"uv pip install --python {python} ")
        and f"-e {f.tree}/packages/opencti " in c
    ]


def test_a_rebuild_keeps_opencti_mcp_with_no_question(f):
    """gateway.yaml's threatintel backend runs <venv>/bin/python -m
    opencti_mcp, and setup's merge keeps that entry: the new venv at the same
    path has the package again, from this tree, and setup asks nothing (no
    OpenCTI URL or token)."""
    rc, out = _opencti(f, had=True)
    assert rc == 0 and out.rstrip().endswith("END false"), out
    assert len(_olds(f)) == 1, out  # it was rebuilt
    assert (f.venv / ".stub-pkgs" / "opencti-mcp").exists(), (f.uv_calls(), out)
    assert len(_opencti_installs(f)) == 1, f.uv_calls()


def test_a_rebuild_of_a_venv_without_opencti_mcp_doesn_t_add_it(f):
    rc, out = _opencti(f, had=False)
    assert rc == 0 and out.rstrip().endswith("END false"), out
    assert len(_olds(f)) == 1, out
    assert not (f.venv / ".stub-pkgs").exists() and not _opencti_installs(f)


def test_a_kept_venv_with_opencti_mcp_still_reinstalls_it(f):
    rc, out = _opencti(f, had=True, version="3.12.3")
    assert rc == 0 and out.rstrip().endswith("END false"), out
    assert _olds(f) == [] and len(_opencti_installs(f)) == 1, f.uv_calls()


def test_a_venv_whose_python_is_gone_still_gets_opencti_mcp_again(f):
    """An OS upgrade that removes python3.10 leaves the venv's bin/python a
    dangling link, which can't be asked what is installed: opencti-mcp is found
    by its dist-info before the broken venv is removed, and the new venv at the
    same path gets it again."""
    assert OPENCTI, "setup-sift.sh has no OpenCTI step"
    (f.venv / "bin").mkdir(parents=True)
    (f.venv / "bin" / "python").symlink_to(f.home / "gone" / "python3.10")
    (f.venv / "pyvenv.cfg").write_text("version = 3.10.12\n")
    _dist_info(f)
    rc, out = _block(f, after=_OPENCTI_AFTER, STUB_UV_TRACK="1")
    assert rc == 0 and out.rstrip().endswith("END false"), out
    assert "Broken virtual environment" in out, out  # the venv step remade it
    assert (f.venv / ".stub-pkgs" / "opencti-mcp").exists(), (f.uv_calls(), out)
    assert len(_opencti_installs(f)) == 1, f.uv_calls()


# --- guard 1: the lock --------------------------------------------------------------


def _lock_held(f, **kw):
    """The venv block run while another process holds install.lock."""
    holder = subprocess.Popen(["flock", str(f.lock), "sleep", "60"])
    try:
        for _ in range(100):  # until flock has it
            if f.lock.exists():
                break
            time.sleep(0.05)
        time.sleep(0.2)
        return _block(f, **kw)
    finally:
        holder.kill()
        holder.wait()


def test_a_held_lock_stops_the_block_and_moves_nothing(f):
    before = _venv(f)
    rc, out = _lock_held(f)
    rerun = shlex.quote(f"{f.tree}/setup-sift.sh")
    assert rc != 0 and LOCK_HELD.format(rerun) in out and "END" not in out, out
    assert _listing(f.venv) == before and _olds(f) == [] and not f.record.exists()
    assert f.uv_calls() == []


def test_a_held_lock_on_a_custom_venv_and_port_setup_names_its_own_re_run(f):
    """A bare re-run of a custom-venv setup would install to the defaults: the
    text names the setup that was run, with the arguments it was given."""
    args = [a.format(venv=f.venv) for a in CUSTOM_ARGS]
    before = _venv(f)
    rc, out = _lock_held(f, before=f"SETUP_ARGS=({shlex.join(args)})\n")
    rerun = shlex.join([f"{f.tree}/setup-sift.sh", *args])
    assert rc != 0 and LOCK_HELD.format(rerun) in out and "END" not in out, out
    assert _listing(f.venv) == before and _olds(f) == [] and f.uv_calls() == []


def test_a_word_with_a_quote_in_it_comes_back_whole_from_the_re_run(f):
    """A ' in a word is written '"'"', as shlex.quote does: the printed re-run
    splits back into the words setup was given."""
    args = ["--examiner=o'brien", "--cases-dir=/srv/bob's cases"]
    _venv(f)
    rc, out = _lock_held(f, before=f"SETUP_ARGS=({shlex.join(args)})\n")
    words = [f"{f.tree}/setup-sift.sh", *args]
    assert rc != 0 and LOCK_HELD.format(shlex.join(words)) in out, out
    line = next(x for x in out.splitlines() if "then re-run: " in x)
    assert shlex.split(line.split("then re-run: ", 1)[1]) == words, out


@pytest.mark.parametrize(
    "given",
    [[], [*CUSTOM_ARGS, "--examiner=o'brien", "*", ""]],
    ids=["none", "custom-quote-glob-empty"],
)
def test_setup_s_own_args_line_keeps_every_word_for_the_re_run(f, given):
    """setup-sift.sh's own SETUP_ARGS line, run with the arguments setup was
    given (the rows above set the array themselves): each word comes back whole,
    a space, a quote, a glob or an empty word included; none gives the bare
    re-run."""
    assert SCRIPT.count("\nSETUP_ARGS=") == 1, "setup-sift.sh keeps no arguments"
    args = [a.format(venv=f.venv) for a in given]
    _venv(f)
    rc, out = _lock_held(f, before=ARGS_LINE, args=args)
    words = [f"{f.tree}/setup-sift.sh", *args]
    assert rc != 0 and LOCK_HELD.format(shlex.join(words)) in out, out
    line = next(x for x in out.splitlines() if "then re-run: " in x)
    assert shlex.split(line.split("then re-run: ", 1)[1]) == words, out
    assert "END" not in out and f.uv_calls() == []


def test_the_lock_is_held_for_the_rest_of_the_run(f):
    """After the block, another taker of install.lock is refused."""
    rc, out = _block(f, after=f'flock -n "{f.lock}" true && echo FREE || echo HELD\n')
    assert rc == 0 and out.rstrip().endswith("HELD"), out


def test_the_holder_s_pid_is_exported_for_its_children(f):
    rc, out = _block(f, after='echo "PID=$VHIR_INSTALL_LOCK_PID SELF=$$"\n')
    m = re.search(r"PID=(\d+) SELF=(\d+)", out)
    assert rc == 0 and m and m[1] == m[2], out


# --- guard 2: the process check -----------------------------------------------------


def _unit(pid):
    lines = Path(f"/proc/{pid}/cgroup").read_text().splitlines()
    return lines[-1].rsplit("/", 1)[-1]


def _holder(f, how):
    if how == "argv0":
        return subprocess.Popen(
            [str(f.venv / "bin" / "python"), "60"], executable="/bin/sleep"
        ), "python"
    if how == "argv1":
        script = f.venv / "bin" / "vhir-held"
        script.write_text("#!/bin/bash\nsleep 60\nexit 0\n")
        return subprocess.Popen(["/bin/bash", str(script)]), "bash"
    lib = f.venv / "lib" / "libheld.so"
    lib.write_bytes(b"\0" * 4096)
    code = (
        "import mmap, sys, time\n"
        "f = open(sys.argv[1], 'rb')\n"
        "m = mmap.mmap(f.fileno(), 0, prot=mmap.PROT_READ)\n"
        "f.close()\n"
        "print('mapped', flush=True)\n"
        "time.sleep(60)\n"
    )
    p = subprocess.Popen(
        [sys.executable, "-I", "-c", code, str(lib)], stdout=subprocess.PIPE
    )
    assert p.stdout.readline() == b"mapped\n"
    return p, Path(sys.executable).name


@pytest.mark.parametrize("how", ["argv0", "argv1", "maps"])
def test_a_process_running_from_the_venv_stops_the_rebuild_named(f, how):
    _venv(f)
    holder, name = _holder(f, how)
    before = _listing(f.venv)
    f.gw.write_text("active")
    try:
        time.sleep(0.2)
        rc, out = _block(f)
        unit = _unit(holder.pid)
    finally:
        holder.kill()
        holder.wait()
    assert rc == 1 and "END" not in out, out
    named = [x for x in out.splitlines() if f"pid {holder.pid}" in x]
    assert named and unit in named[0] and name in named[0], out
    assert STOP_THESE.format(shlex.quote(f"{f.tree}/setup-sift.sh")) in out, out
    assert _listing(f.venv) == before and _olds(f) == [] and not f.record.exists()
    assert _uv_venvs(f) == []
    assert f.gw.read_text().strip() == "active"  # started again
    calls = f.systemctl_calls()
    stop = [i for i, c in enumerate(calls) if " stop " in f" {c} "]
    start = [i for i, c in enumerate(calls) if " start " in f" {c} "]
    assert stop and start and stop[0] < start[-1], calls


def test_the_refusal_doesn_t_start_a_gateway_it_didn_t_stop(f):
    _venv(f)
    holder, _ = _holder(f, "argv0")
    try:
        time.sleep(0.2)
        rc, out = _block(f)
    finally:
        holder.kill()
        holder.wait()
    assert rc == 1, out
    assert not [c for c in f.systemctl_calls() if " start " in f" {c} "]


def test_a_custom_setup_s_refused_rebuild_names_its_own_re_run(f):
    args = [a.format(venv=f.venv) for a in CUSTOM_ARGS]
    _venv(f)
    holder, _ = _holder(f, "argv0")
    try:
        time.sleep(0.2)
        rc, out = _block(f, before=f"SETUP_ARGS=({shlex.join(args)})\n")
    finally:
        holder.kill()
        holder.wait()
    rerun = shlex.join([f"{f.tree}/setup-sift.sh", *args])
    assert rc == 1 and STOP_THESE.format(rerun) in out, out
    assert "re-run setup-sift.sh" not in out and _uv_venvs(f) == []


def test_setup_s_own_args_reach_the_process_check_s_refusal(f):
    """setup-sift.sh's own SETUP_ARGS line, run with the arguments setup was
    given (the row above sets the array itself): the refusal names the process
    found, then the re-run with each word whole."""
    assert SCRIPT.count("\nSETUP_ARGS=") == 1, "setup-sift.sh keeps no arguments"
    args = [a.format(venv=f.venv) for a in CUSTOM_ARGS] + ["--examiner=o'brien", ""]
    before = _venv(f)
    holder, name = _holder(f, "argv0")
    try:
        time.sleep(0.2)
        rc, out = _block(f, before=ARGS_LINE, args=args)
        unit = _unit(holder.pid)
    finally:
        holder.kill()
        holder.wait()
    words = [f"{f.tree}/setup-sift.sh", *args]
    assert rc == 1 and "END" not in out, out
    assert f"These run from {f.venv}:" in out, out
    named = f"  pid {holder.pid} ({unit or 'no unit'}): {name}"
    assert named in out.splitlines(), out
    assert STOP_THESE.format(shlex.join(words)) in out, out
    line = next(x for x in out.splitlines() if "then re-run: " in x)
    assert shlex.split(line.split("then re-run: ", 1)[1]) == words, out
    assert _listing(f.venv) == before and _olds(f) == [] and _uv_venvs(f) == []


def test_a_refused_rebuild_after_a_resume_names_the_setup_s_re_run(f):
    """A rebuild left part-way is put back first (its record read, then
    removed); the 3.10 venv it restores is then refused by a process running
    from it. The text ends with the setup's re-run, not a path from the record."""
    before = _interrupted(f, "3.10.12", stopped=False)
    holder, _ = _holder(f, "argv0")
    try:
        time.sleep(0.2)
        rc, out = _block(f)
    finally:
        holder.kill()
        holder.wait()
    assert rc == 1 and "END" not in out, out
    assert STOP_THESE.format(shlex.quote(f"{f.tree}/setup-sift.sh")) in out, out
    assert STOP_THESE.format(f.venv) not in out, out
    assert _listing(f.venv) == before and _olds(f) == [] and not f.record.exists()
    assert _uv_venvs(f) == []


# --- guard 2b: the record before anything stops or moves ------------------------------


def test_the_record_exists_before_the_gateway_stops(f):
    _venv(f)
    f.gw.write_text("active")
    rc, out = _block(f)
    assert rc == 0, out
    calls = f.systemctl_calls()
    assert any(" stop " in f" {c} " for c in calls), (calls, out)
    i = next(i for i, c in enumerate(calls) if " stop " in f" {c} ")
    assert calls[i + 1 : i + 2] == ["record-present"], calls  # the stub's note


def test_a_kill_at_uv_venv_leaves_a_record_naming_the_old_venv(f):
    """A kill -9 (or power loss) mid-rebuild: the record says where the old
    venv is and that setup stopped the gateway."""
    _venv(f)
    f.gw.write_text("active")
    rc, out = _block(f, STUB_UV_KILL_PARENT_ON_VENV="1")
    assert rc != 0 and "END" not in out, out
    olds = _olds(f)
    assert len(olds) == 1, (olds, out)
    [old] = olds
    record = json.loads(f.record.read_text())
    assert record["old"] == str(f.venv.parent / old), record
    assert record["venv"] == str(f.venv) and record["gateway_stopped"] is True
    assert record["python"] == str(f.new), record


# --- guard 4: resume ------------------------------------------------------------------


def _interrupted(f, old_version="3.12.3", stopped=True, python_key=True):
    """What a kill -9 after the rename leaves: the old venv moved aside, a
    partial venv at the path, and the record."""
    before = _venv(f, old_version)
    old = f.venv.parent / "venv.old-py310-20261202T000000Z"
    f.venv.rename(old)
    (f.venv / "bin").mkdir(parents=True)
    (f.venv / "pyvenv.cfg").write_text("partial\n")
    record = {"old": str(old), "venv": str(f.venv), "gateway_stopped": stopped}
    if python_key:
        record["python"] = str(f.new)
    f.record.write_text(json.dumps(record))
    f.gw.write_text("inactive")
    return before


def test_a_resume_restores_first_with_no_network(f):
    before = _interrupted(f)
    rc, out = _block(f)
    assert rc == 0 and "END" in out, out
    assert _listing(f.venv) == before and _olds(f) == [] and not f.record.exists()
    assert f.uv_calls() == []  # the restored venv passes check: no uv at all
    assert f.gw.read_text().strip() == "active"


def test_a_resume_with_a_3_10_python_and_no_network_ends_as_it_began(f):
    """BR-c3: the record has no python key; /usr/bin has only 3.10 and every
    download fails. The old venv is back, nothing else is left."""
    before = _interrupted(f, "3.10.12", stopped=False, python_key=False)
    f.python(f.system / "python3.10", "3.10.12")
    f.new.unlink()
    rc, out = _block(f, STUB_UV_FAIL_INSTALL="1", STUB_UV_FAIL_PIP="1")
    assert rc != 0, out
    assert _listing(f.venv) == before and _olds(f) == [] and not f.record.exists()
    assert _uv_venvs(f) == []


def test_a_resume_doesn_t_start_a_gateway_it_didn_t_stop(f):
    _interrupted(f, stopped=False)
    rc, out = _block(f)
    assert rc == 0, out
    assert not [c for c in f.systemctl_calls() if " start " in f" {c} "]


def test_a_record_naming_an_old_path_outside_the_venv_s_moves_nothing(f):
    _venv(f, "3.12.3")
    elsewhere = f.root / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "keep.txt").write_text("mine\n")
    f.record.write_text(
        json.dumps(
            {"old": str(elsewhere), "venv": str(f.venv), "gateway_stopped": False}
        )
    )
    before = _listing(f.venv)
    rc, out = _block(f)
    assert rc == 0, out
    assert (elsewhere / "keep.txt").read_text() == "mine\n"
    assert _listing(f.venv) == before and not f.record.exists()


def test_with_no_record_a_finished_rebuild_s_part_removed_old_venv_goes(f):
    """finish removes the record, then the old venv: a stop between the two
    leaves part of venv.old-py* and no record. The next run removes it, and
    nothing that isn't this venv's old-py* folder."""
    before = _venv(f, "3.12.3")
    left = f.venv.parent / "venv.old-py310-20261202T000000Z"
    (left / "lib").mkdir(parents=True)
    (left / "lib" / "half.py").write_text("# part-removed\n")
    others = [f.venv.parent / "venv.older", f.venv.parent / "venv2.old-py310-x"]
    for d in others:
        d.mkdir()
    rc, out = _block(f)
    assert rc == 0 and "END" in out, out
    assert _olds(f) == [] and not left.exists(), _olds(f)
    assert all(d.is_dir() for d in others)
    assert _listing(f.venv) == before and f.uv_calls() == []


# --- guard 3: signals and failures after the rename ----------------------------------


@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGHUP, signal.SIGTERM])
def test_a_signal_during_the_install_restores_and_exits_130(f, sig):
    before = _venv(f)
    f.gw.write_text("active")
    mark = f.root / "pip-started"
    after = 'uv pip install --python "$VENV_PYTHON" --quiet x\necho "END"\n'
    p = subprocess.Popen(
        ["/bin/bash", "-c", _script(f, after)],
        env=_env(f, STUB_UV_MARK=str(mark), STUB_UV_PIP_SLEEP="600"),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        start_new_session=True,
    )

    def installing():
        # The fake uv (its pid in the mark, in this run's group) has become
        # `sleep 600`: the traps were set before it started, and it lasts
        # until the signal however late that comes.
        try:
            pid = int(mark.read_text())
            return os.getpgid(pid) == p.pid and (
                Path(f"/proc/{pid}/cmdline").read_bytes() == b"sleep\x00600\x00"
            )
        except (OSError, ValueError):
            return False

    try:
        deadline = time.monotonic() + 60
        while not installing() and time.monotonic() < deadline:
            time.sleep(0.05)
        if not installing():  # stop it, to show what it printed instead
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:  # it had already ended
                pass
            out, _ = p.communicate(timeout=30)
        assert installing(), f"the install never started: {out.strip()[-2000:]}"
        os.killpg(p.pid, sig)
        out, _ = p.communicate(timeout=30)
    finally:
        if p.poll() is None:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
    assert p.returncode == 130 and "END" not in out, out
    assert _listing(f.venv) == before and _olds(f) == [] and not f.record.exists()
    assert f.gw.read_text().strip() == "active"


def test_a_failure_after_the_rename_restores_with_one_line(f):
    """An install or --final that fails exits 1: the old venv is back."""
    before = _venv(f)
    f.gw.write_text("active")
    rc, out = _block(f, after='echo "END"\nfalse\necho "NOT REACHED"\n')
    assert rc == 1 and "END" in out and "NOT REACHED" not in out, out
    assert _listing(f.venv) == before and _olds(f) == [] and not f.record.exists()
    assert f.gw.read_text().strip() == "active"
    tail = out[out.index("END") :].splitlines()[1:]
    assert len([x for x in tail if x.strip()]) == 1, tail


def test_finish_removes_the_old_venv_and_the_record_and_drops_the_traps(f):
    _venv(f)
    rc, out = _block(f, after='pc_finish\necho "END"\nfalse\n')
    assert rc == 1 and "END" in out, out
    assert (f.venv / "bin" / "python").read_text() == f.new.read_text()
    assert _olds(f) == [] and not f.record.exists()


def test_finish_says_the_download_line_once_when_the_rebuild_downloaded(f):
    _venv(f)
    f.python(f.system / "python3", "3.10.12")
    f.new.unlink()
    rc, out = _block(f, after='pc_finish\necho "END"\n')
    assert rc == 0, out
    assert out.count("Downloaded a private Python 3.12 for Valhuntir") == 1, out


# --- where setup calls the helper -----------------------------------------------------


def test_setup_finishes_after_final_and_before_its_gateway_restart():
    final = SCRIPT.find('check-lock.py" --final')
    assert final >= 0, "setup-sift.sh never runs check-lock.py --final"
    finish = SCRIPT.find("pc_finish", final)
    restart = SCRIPT.find("systemctl --user restart", final)
    assert final < finish < restart, (final, finish, restart)


def test_setup_s_direct_gateway_start_doesn_t_inherit_the_lock():
    """A gateway started with & would hold install.lock after setup exits."""
    starts = [x for x in SCRIPT.splitlines() if re.search(r"\s&\s*$", x)]
    gw = [x for x in starts if "gateway" in x]
    assert gw and all("{PC_LOCK_FD}>&-" in x for x in gw), gw


def test_the_manifest_records_the_venv_s_python():
    start = SCRIPT.find("\nmanifest = {")
    assert start >= 0, "setup-sift.sh builds no manifest"
    made = SCRIPT[start:]
    assert re.search(r'\nmanifest\["python"\] = \{', made), "no python in the manifest"


# --- uninstall [7] keeps the private python with a kept venv -------------------------


_u = SCRIPT.index("        EXCLUDE_ARGS=()")
EXCLUDE = SCRIPT[
    _u : SCRIPT.index("\n", SCRIPT.index("EXCLUDE_ARGS+=(! -name gateway.yaml", _u)) + 1
]


@pytest.mark.parametrize("kept", [True, False])
def test_uninstall_keeps_the_private_python_only_with_the_venv(tmp_path, kept):
    vhir = tmp_path / ".vhir"
    for name in ("venv", "python", "src", "hooks"):
        (vhir / name).mkdir(parents=True)
    script = (
        "set -euo pipefail\n"
        f"KEPT_VENV={'true' if kept else 'false'}; KEPT_SRC=true\n"
        f'VHIR_DIR="{vhir}"\n'
        + EXCLUDE
        + 'find "$VHIR_DIR" -mindepth 1 -maxdepth 1 "${EXCLUDE_ARGS[@]}"\n'
    )
    p = subprocess.run(
        ["/bin/bash", "-c", script],
        env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)},
        capture_output=True,
        text=True,
        timeout=30,
    )
    listed = {Path(x).name for x in p.stdout.split()}
    assert p.returncode == 0, p.stderr
    assert ("python" in listed) is not kept and ("venv" in listed) is not kept
    assert "hooks" in listed
