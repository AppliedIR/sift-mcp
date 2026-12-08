"""deps/check-lock.py --installed on a venv this release can't run on.

Every released `vhir update` runs the pulled check-lock.py --installed with
the venv's python before it installs anything, and stops when that fails. On
a venv older than Python 3.11 or on a pre-release, or while another install or
update holds ~/.vhir/install.lock, it fails there at once: no uv runs, the
venv is left as it was, and it prints what finishes the update, with the
install's own choices (never -y).

quickstart-lite.sh runs it too, with --lite, on a venv it keeps: the refusal
then names Lite's own way to a new venv.

The script is loaded into this process, so the interpreter it sees can be
stood in for; HOME is the test's.
"""

from __future__ import annotations

import collections
import fcntl
import importlib.util
import json
import os
import platform
import re
import shlex
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

CHECK = Path(__file__).parent.parent / "deps" / "check-lock.py"
TREE = CHECK.resolve().parent.parent

VersionInfo = collections.namedtuple(
    "VersionInfo", "major minor micro releaselevel serial"
)
PY310 = (VersionInfo(3, 10, 12, "final", 0), "3.10.12")
PY311RC = (VersionInfo(3, 11, 0, "candidate", 1), "3.11.0rc1")
PY312 = (VersionInfo(3, 12, 3, "final", 0), "3.12.3")

LOCK = "starlette==1.7.0 \\\n    --hash=sha256:aaaa\n"
LOCK_HELD = (
    "Another Valhuntir install or update is running (~/.vhir/install.lock)."
    " Let it finish, then re-run: {}"
)
# With no manifest the re-run is this tree's setup-sift.sh.
TREE_LOCK_HELD = LOCK_HELD.format(f"{TREE}/setup-sift.sh")
# The Python refusal's own exit code: its caller adds nothing to its text
REFUSED = 3


def _refusal(version, rerun):
    """vhir update's own stop text minus its first sentence ("The update
    stopped."): quickstart-lite runs this on a venv it kept, with no update.
    An older update runs this check after it pulled the new code, so that
    code is already on this venv's old Python: the text is true either way."""
    return (
        f"This environment runs Python {version}, and Valhuntir now needs a"
        " released Python 3.11 or later. Stop using Valhuntir until setup-sift.sh"
        " has run: its tools would start the new code on the old Python. Don't"
        " restart the gateway or reboot meanwhile. Re-run setup-sift.sh, which"
        f" sets that up: {rerun}"
    )


def _lite_refusal(version, venv, stamp, rerun):
    """quickstart-lite.sh keeps an existing venv: Lite's text has this one
    moved aside under a name with the time in it, then Lite run again."""
    aside = f"{venv}.py{version}-{stamp}"
    return (
        f"This environment runs Python {version}, and Valhuntir Lite now needs a"
        " released Python 3.11 or later. Stop using Valhuntir Lite until"
        " quickstart-lite.sh has made a new environment: a new Claude Code session"
        " would start its tools with the new code on the old Python. Move this"
        " environment aside and re-run quickstart-lite.sh, which makes a new one on"
        f" a released Python 3.11 or later: mv {shlex.quote(venv)}"
        f" {shlex.quote(aside)} && {rerun}"
    )


def _assert_lite(err, version, venv, rerun, t0, t1):
    """Lite's text is one line of `err`, its aside name stamped (UTC) while
    the check ran."""
    stamp = re.compile(re.escape(f"{venv}.py{version}-") + r"(\d{8}T\d{6}Z)")
    found = [m.group(1) for line in err for m in [stamp.search(line)] if m]
    assert len(found) == 1, err
    when = datetime.strptime(found[0], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
    assert t0 - 1 <= when.timestamp() <= t1 + 1, (found, t0, t1)
    assert _lite_refusal(version, venv, found[0], rerun) in err, err
    assert not [x for x in err if "setup-sift.sh" in x], err


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".vhir").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("VHIR_INSTALL_LOCK_PID", raising=False)
    return home


@pytest.fixture
def check():
    spec = importlib.util.spec_from_file_location("check_lock_under_test", CHECK)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _site(tmp_path, dists, editable=()):
    site = tmp_path / "site"
    for name, version in dists.items():
        info = site / f"{name}-{version}.dist-info"
        info.mkdir(parents=True)
        (info / "METADATA").write_text(f"Name: {name}\nVersion: {version}\n")
        if name in editable:
            url = {"url": "file:///src", "dir_info": {"editable": True}}
            (info / "direct_url.json").write_text(json.dumps(url))
    return site


def _tree(root):
    return sorted(
        (str(p.relative_to(root)), p.read_bytes() if p.is_file() else b"")
        for p in root.rglob("*")
    )


def _install(
    home,
    *,
    source=None,
    tier=None,
    torch=None,
    examiner=None,
    quoted=True,
    venv=None,
    port=None,
):
    """What setup-sift.sh leaves: the manifest, and config.yaml's examiner."""
    manifest = {"version": "1.0", "venv": venv or str(home / ".vhir" / "venv")}
    recorded = {
        "source": source,
        "tier": tier,
        "torch_variant": torch,
        "gateway_port": port,
    }
    for key, value in recorded.items():
        if value:
            manifest[key] = value
    (home / ".vhir" / "manifest.json").write_text(json.dumps(manifest, indent=2))
    if examiner:
        value = f'"{examiner}"' if quoted else examiner
        (home / ".vhir" / "config.yaml").write_text(
            f"# Valhuntir examiner configuration\nexaminer: {value}\n"
        )


def _lite_install(home, torch=None):
    """What quickstart-lite.sh leaves: lite-install.json, with the PyTorch
    build when one was chosen (macOS records none)."""
    marker = {"version": "0.6.6.2", "rag": True, "triage": True}
    if torch:
        marker["torch_variant"] = torch
    (home / ".vhir" / "lite-install.json").write_text(json.dumps(marker, indent=2))


def _installed(check, tmp_path, monkeypatch, capsys, py=PY312, site=None, lite=False):
    """--installed as the venv's python `py` runs it (with --lite as
    quickstart-lite.sh does): (rc, stdout, stderr lines stripped). Any process
    it starts is recorded and refused."""
    lock = tmp_path / "vhir.lock"
    lock.write_text(LOCK)
    site = site or _site(tmp_path, {"starlette": "1.7.0"})
    before = _tree(site)
    started = []

    def no_process(*args, **kwargs):
        started.append(args)
        raise OSError("no process may start here")

    info, version = py
    with monkeypatch.context() as m:
        for name in ("run", "Popen", "call", "check_call", "check_output"):
            m.setattr(subprocess, name, no_process)
        m.setattr(sys, "version_info", info)
        m.setattr(platform, "python_version", lambda: version)
        t0 = time.monotonic()
        argv = ["--installed", "--lock", str(lock), "--site", str(site)]
        rc = check.main(argv + ["--lite"] * lite)
        elapsed = time.monotonic() - t0
    out = capsys.readouterr()
    assert not started, started  # no uv, nothing else either
    assert _tree(site) == before
    assert elapsed < 10
    return rc, out.out, [x.strip() for x in out.err.splitlines()]


# --- A venv this release can't run on ---------------------------------------


@pytest.mark.parametrize("py", [PY310, PY311RC], ids=["3.10.12", "3.11.0rc1"])
def test_an_old_or_pre_release_python_stops_naming_the_setup_re_run(
    tmp_path, monkeypatch, capsys, home, check, py
):
    _install(home, source="/opt/vh/src/sift-mcp", tier="recommended", torch="cpu",
             examiner="alice")  # fmt: skip
    site = _site(tmp_path, {"starlette": "1.7.0", "opensearch-mcp": "0.6.6.2"},
                 editable={"opensearch-mcp"})  # fmt: skip
    rc, out, err = _installed(check, tmp_path, monkeypatch, capsys, py, site)
    assert rc == REFUSED and out == "", out
    rerun = (
        "/opt/vh/src/sift-mcp/setup-sift.sh --recommended --examiner=alice"
        " --install-dir=/opt/vh/src/sift-mcp"
    )
    assert _refusal(py[1], rerun) in err, err


def test_the_re_run_carries_a_custom_tier_and_leaves_the_gpu_build_to_setup(
    tmp_path, monkeypatch, capsys, home, check
):
    _install(home, source="/home/u/vh/sift-mcp", tier="custom", torch="gpu",
             examiner="bob", quoted=False)  # fmt: skip
    rc, _, err = _installed(check, tmp_path, monkeypatch, capsys, PY310)
    rerun = (
        "/home/u/vh/sift-mcp/setup-sift.sh --custom --examiner=bob"
        " --install-dir=/home/u/vh/sift-mcp"
    )
    assert rc == REFUSED and _refusal("3.10.12", rerun) in err, err


def test_a_quick_install_s_re_run_keeps_its_tier_and_examiner_only(
    tmp_path, monkeypatch, capsys, home, check
):
    """Setup asks the tier (default Recommended) and the examiner (default the
    login name) again; it finds the PyTorch build and opensearch-mcp itself."""
    _install(home, source="/opt/vh/src/sift-mcp", tier="quick", torch="cpu",
             examiner="carol")  # fmt: skip
    site = _site(tmp_path, {"starlette": "1.7.0", "opensearch-mcp": "0.6.6.2"},
                 editable={"opensearch-mcp"})  # fmt: skip
    rc, _, err = _installed(check, tmp_path, monkeypatch, capsys, PY310, site)
    rerun = (
        "/opt/vh/src/sift-mcp/setup-sift.sh --quick --examiner=carol"
        " --install-dir=/opt/vh/src/sift-mcp"
    )
    assert rc == REFUSED and _refusal("3.10.12", rerun) in err, err


def test_the_re_run_leaves_out_what_the_install_never_recorded(
    tmp_path, monkeypatch, capsys, home, check
):
    _install(home, source="/opt/vh/src/sift-mcp", tier="quick")
    rc, _, err = _installed(check, tmp_path, monkeypatch, capsys, PY310)
    rerun = (
        "/opt/vh/src/sift-mcp/setup-sift.sh --quick --install-dir=/opt/vh/src/sift-mcp"
    )
    assert rc == REFUSED and _refusal("3.10.12", rerun) in err, err


def test_the_re_run_carries_a_custom_install_dir_venv_and_port_quoted(
    tmp_path, monkeypatch, capsys, home, check
):
    """The same re-run vhir update's stop texts print: --install-dir, --venv
    and --port when the install recorded other than setup-sift.sh's defaults."""
    _install(home, source="/opt/vh src/sift-mcp", tier="custom", examiner="alice",
             venv="/opt/vh venv", port=4600)  # fmt: skip
    rc, _, err = _installed(check, tmp_path, monkeypatch, capsys, PY310)
    rerun = (
        "'/opt/vh src/sift-mcp/setup-sift.sh' --custom --examiner=alice"
        " '--install-dir=/opt/vh src/sift-mcp' '--venv=/opt/vh venv' --port=4600"
    )
    assert rc == REFUSED and _refusal("3.10.12", rerun) in err, err


def test_the_re_run_names_no_path_or_port_the_install_left_at_its_default(
    tmp_path, monkeypatch, capsys, home, check
):
    source = home / ".vhir" / "src" / "sift-mcp"
    _install(home, source=str(source), tier="recommended", examiner="alice",
             port=4508)  # fmt: skip
    rc, _, err = _installed(check, tmp_path, monkeypatch, capsys, PY310)
    rerun = f"{shlex.quote(f'{source}/setup-sift.sh')} --recommended --examiner=alice"
    assert rc == REFUSED and _refusal("3.10.12", rerun) in err, err


def test_with_no_manifest_the_re_run_is_this_tree_s_setup_sift(
    tmp_path, monkeypatch, capsys, home, check
):
    rc, _, err = _installed(check, tmp_path, monkeypatch, capsys, PY310)
    assert rc == REFUSED and _refusal("3.10.12", f"{TREE}/setup-sift.sh") in err, err


@pytest.mark.parametrize("py", [PY310, PY311RC], ids=["3.10.12", "3.11.0rc1"])
def test_a_venv_with_neither_packaging_nor_pip_still_gets_the_refusal(
    tmp_path, monkeypatch, capsys, home, py
):
    """A venv setup-sift.sh didn't make (no --seed) can hold neither: the
    check runs before either is imported, so the user sees the text, not a
    traceback."""
    for name in (
        "packaging",
        "packaging.markers",
        "pip",
        "pip._vendor",
        "pip._vendor.packaging",
        "pip._vendor.packaging.markers",
    ):
        monkeypatch.setitem(sys.modules, name, None)  # importing it fails
    spec = importlib.util.spec_from_file_location("check_lock_bare_venv", CHECK)
    bare = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bare)
    rc, out, err = _installed(bare, tmp_path, monkeypatch, capsys, py)
    assert rc == REFUSED and out == "", out
    assert _refusal(py[1], f"{TREE}/setup-sift.sh") in err, err


def test_a_final_3_12_venv_is_listed_as_before(
    tmp_path, monkeypatch, capsys, home, check
):
    _install(home, source="/opt/vh/src/sift-mcp", tier="recommended")
    rc, out, err = _installed(check, tmp_path, monkeypatch, capsys, PY312)
    assert rc == 0 and out == "starlette\n", err


# --- quickstart-lite.sh's venv (--lite) ---------------------------------------


def _lite_run(check, tmp_path, monkeypatch, capsys, py, venv, site=None):
    """--installed --lite in the venv at `venv`: (rc, stdout, stderr lines,
    the time before, the time after)."""
    monkeypatch.setattr(sys, "prefix", venv)
    t0 = time.time()
    rc, out, err = _installed(
        check, tmp_path, monkeypatch, capsys, py, site=site, lite=True
    )
    return rc, out, err, t0, time.time()


@pytest.mark.parametrize("torch", ["cpu", "gpu"])
@pytest.mark.parametrize("py", [PY310, PY311RC], ids=["3.10.12", "3.11.0rc1"])
def test_lite_moves_an_old_venv_aside_and_re_runs_lite_with_its_build(
    tmp_path, monkeypatch, capsys, home, check, py, torch
):
    """quickstart-lite.sh keeps an existing venv: the text has it moved aside
    under a name with the time in it, so the name can't exist already, and
    Lite run again with the PyTorch build lite-install.json records. This venv
    has no OpenCTI: no --opencti."""
    _lite_install(home, torch=torch)
    venv = "/opt/vh lite/venv"
    rc, out, err, t0, t1 = _lite_run(check, tmp_path, monkeypatch, capsys, py, venv)
    assert rc == REFUSED and out == "", out
    rerun = f"{shlex.quote(f'{TREE}/quickstart-lite.sh')} --{torch}"
    _assert_lite(err, py[1], venv, rerun, t0, t1)


@pytest.mark.parametrize("marker", ["no marker", "no build"])
def test_lite_names_no_build_the_install_never_recorded(
    tmp_path, monkeypatch, capsys, home, check, marker
):
    if marker == "no build":
        _lite_install(home)
    venv = str(home / ".vhir" / "venv")
    rc, _, err, t0, t1 = _lite_run(check, tmp_path, monkeypatch, capsys, PY310, venv)
    assert rc == REFUSED, err
    rerun = shlex.quote(f"{TREE}/quickstart-lite.sh")
    _assert_lite(err, "3.10.12", venv, rerun, t0, t1)


def test_lite_re_runs_with_opencti_when_the_venv_has_it(
    tmp_path, monkeypatch, capsys, home, check
):
    """A new venv gets OpenCTI's packages only when asked; its .mcp.json entry
    stays either way. opencti-mcp is an editable install."""
    _lite_install(home, torch="gpu")
    site = _site(tmp_path, {"starlette": "1.7.0", "opencti-mcp": "0.6.6.2"},
                 editable={"opencti-mcp"})  # fmt: skip
    venv = str(home / ".vhir" / "venv")
    rc, _, err, t0, t1 = _lite_run(
        check, tmp_path, monkeypatch, capsys, PY310, venv, site
    )
    assert rc == REFUSED, err
    rerun = f"{shlex.quote(f'{TREE}/quickstart-lite.sh')} --gpu --opencti"
    _assert_lite(err, "3.10.12", venv, rerun, t0, t1)


def test_without_lite_a_lite_install_still_gets_the_setup_sift_text(
    tmp_path, monkeypatch, capsys, home, check
):
    _lite_install(home, torch="cpu")
    site = _site(tmp_path, {"starlette": "1.7.0", "opencti-mcp": "0.6.6.2"},
                 editable={"opencti-mcp"})  # fmt: skip
    rc, out, err = _installed(check, tmp_path, monkeypatch, capsys, PY310, site)
    assert rc == REFUSED and out == "", out
    assert _refusal("3.10.12", f"{TREE}/setup-sift.sh") in err, err
    assert not [x for x in err if "quickstart-lite.sh" in x], err


LITE_STEP = "# Packages already in the venv that the lock names"
LITE_STEP_END = 'read -ra LOCK_HELD <<< "$LOCK_HELD_LIST"\n'


def _lite_step():
    """quickstart-lite.sh's check-lock.py --installed step, from its comment
    to the line that reads its list."""
    lite = (TREE / "quickstart-lite.sh").read_text()
    assert lite.count(LITE_STEP) == 1, "quickstart-lite.sh's --installed step"
    s = lite.index(LITE_STEP)
    return lite[s : lite.index(LITE_STEP_END, s) + len(LITE_STEP_END)]


@pytest.mark.parametrize(
    "check_rc", [REFUSED, 1, 0], ids=["python-refused", "other-failure", "passes"]
)
def test_quickstart_lite_adds_nothing_to_the_python_refusal(tmp_path, check_rc):
    """quickstart-lite.sh runs check-lock.py --installed --lite. On the Python
    refusal's own exit code it stops with check-lock's text alone; any other
    failure keeps its "Cannot read" line."""
    args = tmp_path / "args"
    python = tmp_path / "python"
    python.write_text(
        "#!/bin/sh\n"
        f'echo "$@" > "{args}"\n'
        f'if [ {check_rc} = 0 ]; then echo "setuptools packaging"; exit 0; fi\n'
        'echo "CHECK-LOCK TEXT" >&2\n'
        f"exit {check_rc}\n"
    )
    python.chmod(0o755)
    lock = tmp_path / "vhir.lock"
    script = (
        "set -euo pipefail\n"
        'fail() { echo "FAIL $1"; exit 1; }\n'
        f'VENV_PYTHON="{python}"; SCRIPT_DIR="{TREE}"; LOCK="{lock}"\n'
        + _lite_step()
        + 'echo "END ${LOCK_HELD[*]}"\n'
    )
    p = subprocess.run(
        ["/bin/bash", "-c", script],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=30,
    )
    assert args.read_text().split() == [
        f"{TREE}/deps/check-lock.py", "--installed", "--lite", "--lock", str(lock)
    ]  # fmt: skip
    cannot = "FAIL Cannot read the venv's packages against the dependency lock."
    if check_rc == 0:
        assert p.returncode == 0 and "END setuptools packaging" in p.stdout, p.stdout
        return
    assert p.returncode == 1 and "END" not in p.stdout, p.stdout
    assert "CHECK-LOCK TEXT" in p.stdout, p.stdout
    assert (cannot in p.stdout) is (check_rc != REFUSED), p.stdout


# --- ~/.vhir/install.lock -----------------------------------------------------


@pytest.fixture
def held(home):
    """Another install or update holding the lock (an exclusive flock)."""
    fd = os.open(home / ".vhir" / "install.lock", os.O_WRONLY | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    yield
    os.close(fd)


def test_a_held_lock_stops_it_naming_the_lock(
    tmp_path, monkeypatch, capsys, home, check, held
):
    rc, out, err = _installed(check, tmp_path, monkeypatch, capsys, PY312)
    assert rc == 1 and out == "" and TREE_LOCK_HELD in err, err


def test_a_held_lock_on_a_custom_venv_and_port_install_names_its_own_re_run(
    tmp_path, monkeypatch, capsys, home, check, held
):
    """The same re-run vhir update's lock text prints: the install's own
    source dir, venv and port, never setup-sift.sh's defaults."""
    _install(home, source="/opt/vh src/sift-mcp", tier="custom", examiner="alice",
             venv="/opt/vh venv", port=4600)  # fmt: skip
    rc, out, err = _installed(check, tmp_path, monkeypatch, capsys, PY312)
    rerun = (
        "'/opt/vh src/sift-mcp/setup-sift.sh' --custom --examiner=alice"
        " '--install-dir=/opt/vh src/sift-mcp' '--venv=/opt/vh venv' --port=4600"
    )
    assert rc == 1 and out == "" and LOCK_HELD.format(rerun) in err, err


@pytest.mark.parametrize("holder", ["self", "parent"])
def test_the_lock_s_own_holder_and_its_children_go_on(
    tmp_path, monkeypatch, capsys, home, check, held, holder
):
    """setup-sift.sh and 0.6.6.3's update run --installed under the lock they
    hold: the holder's pid, in VHIR_INSTALL_LOCK_PID, is this process or an
    ancestor of it."""
    pid = os.getpid() if holder == "self" else os.getppid()
    monkeypatch.setenv("VHIR_INSTALL_LOCK_PID", str(pid))
    rc, out, err = _installed(check, tmp_path, monkeypatch, capsys, PY312)
    assert rc == 0 and out == "starlette\n", err


def test_a_holder_pid_that_is_not_an_ancestor_doesn_t_let_it_through(
    tmp_path, monkeypatch, capsys, home, check, held
):
    other = subprocess.Popen(["sleep", "60"])
    try:
        monkeypatch.setenv("VHIR_INSTALL_LOCK_PID", str(other.pid))
        rc, _, err = _installed(check, tmp_path, monkeypatch, capsys, PY312)
    finally:
        other.kill()
        other.wait()
    assert rc == 1 and TREE_LOCK_HELD in err, err


def test_a_lock_file_nobody_holds_doesn_t_stop_it(
    tmp_path, monkeypatch, capsys, home, check
):
    (home / ".vhir" / "install.lock").write_text("")
    rc, out, err = _installed(check, tmp_path, monkeypatch, capsys, PY312)
    assert rc == 0 and out == "starlette\n", err


def test_no_lock_file_is_made_by_the_check(tmp_path, monkeypatch, capsys, home, check):
    rc, _, err = _installed(check, tmp_path, monkeypatch, capsys, PY312)
    assert rc == 0, err
    assert not (home / ".vhir" / "install.lock").exists()
