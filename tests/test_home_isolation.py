"""The suite never touches the HOME it was started with.

Each row starts a child pytest on this file with HOME set to a scratch
directory standing in for the real one, runs one probe there, and checks the
scratch directory afterwards. The probes run only in that child.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from importlib.util import find_spec
from pathlib import Path

import pytest

# Imported at collection, as test modules import them, so a redirect that runs
# later than collection (a fixture) is seen too late — as it would be.
from case_mcp import server as case_server
from forensic_mcp.case import manager
from report_mcp import server as report_server
from sift_gateway import join

_PROBE = os.environ.get("HOME_ISOLATION_PROBE")
_ROOT = Path(__file__).parent.parent


def _child(tmp_path: Path, *probes: str, **env_extra: str) -> tuple[Path, dict]:
    original = tmp_path / "original-home"
    (original / ".vhir").mkdir(parents=True)
    (original / ".vhir" / "active_case").write_text("/the/original/case\n")
    out = tmp_path / "probe.json"
    env = {
        **os.environ,
        "HOME": str(original),
        "HOME_ISOLATION_PROBE": str(out),
        **env_extra,
    }
    run = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-p",
            "no:cacheprovider",
            "-q",
            *(f"{__file__}::{probe}" for probe in probes),
        ],
        cwd=_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert run.returncode == 0, run.stdout[-3000:]
    return original, json.loads(out.read_text())


def _in_scratch_home(path: Path, original: Path) -> bool:
    """Under the child's temporary HOME (tests/conftest.py's
    sift-mcp-tests-home-*), not under the HOME it was started with."""
    homes = [p for p in path.parents if p.name.startswith("sift-mcp-tests-home-")]
    return bool(homes) and not path.is_relative_to(original)


def test_activating_a_case_leaves_the_original_pointer(tmp_path):
    original, probe = _child(tmp_path, "test_probe_activate_a_case")
    assert "active_case" in probe, probe
    assert _in_scratch_home(Path(probe["active_case"]), original), probe
    assert (original / ".vhir" / "active_case").read_text() == "/the/original/case\n"


def test_module_level_paths_are_not_under_the_original_home(tmp_path):
    original, paths = _child(tmp_path, "test_probe_module_paths")
    assert paths and not [p for p in paths.values() if p.startswith(str(original))], (
        paths
    )


@pytest.mark.skipif(not _PROBE, reason="runs only in the child started above")
def test_probe_activate_a_case(tmp_path):
    from vhir_cli.main import _case_activate_data

    cases = tmp_path / "cases"
    (cases / "CASE-P").mkdir(parents=True)
    (cases / "CASE-P" / "CASE.yaml").write_text("case_id: CASE-P\n")
    _case_activate_data("CASE-P", cases_dir=str(cases))
    # the pointer as the call resolves it, holding the case it activated
    pointer = Path.home() / ".vhir" / "active_case"
    assert pointer.read_text() == str((cases / "CASE-P").resolve())
    Path(_PROBE).write_text(json.dumps({"active_case": str(pointer)}))


def test_a_case_one_test_activated_is_not_active_in_the_next(tmp_path):
    """The suite's HOME is shared: a pointer one test leaves would put every
    later run_command in that case, and its stdout in the case's files."""
    _, seen = _child(tmp_path, "test_probe_activate_a_case", "test_probe_case_dir")
    assert seen == {"case_dir": ""}, seen


@pytest.mark.skipif(not _PROBE, reason="runs only in the child started above")
def test_probe_case_dir():
    from sift_common import resolve_case_dir

    Path(_PROBE).write_text(json.dumps({"case_dir": resolve_case_dir()}))


@pytest.mark.skipif(not _PROBE, reason="runs only in the child started above")
def test_probe_module_paths():
    paths = {
        "case-mcp _ACTIVE_CASE_FILE": str(case_server._ACTIVE_CASE_FILE),
        "forensic-mcp _ACTIVE_CASE_FILE": str(manager._ACTIVE_CASE_FILE),
        "report-mcp _ACTIVE_CASE_FILE": str(report_server._ACTIVE_CASE_FILE),
        "sift-gateway _STATE_DIR": str(join._STATE_DIR),
    }
    Path(_PROBE).write_text(json.dumps(paths))


def test_a_case_named_in_the_environment_is_not_written(tmp_path):
    """VHIR_CASE_DIR set when the suite starts doesn't receive its audit."""
    case = tmp_path / "named-case"
    (case / "audit").mkdir(parents=True)
    (case / "CASE.yaml").write_text("case_id: named\n")
    original, probe = _child(tmp_path, "test_probe_audit", VHIR_CASE_DIR=str(case))
    assert "audit_file" in probe, probe
    assert _in_scratch_home(Path(probe["audit_file"]), original), probe
    assert list((case / "audit").iterdir()) == []


@pytest.mark.skipif(not _PROBE, reason="runs only in the child started above")
def test_probe_audit():
    from sift_common.audit import AuditWriter

    # A case under this HOME, made active, so the entry has somewhere to go;
    # VHIR_CASE_DIR, if it reached the child, would come first.
    case = Path.home() / "probe-case"
    case.mkdir()
    (case / "CASE.yaml").write_text("case_id: probe\n")
    (Path.home() / ".vhir").mkdir(exist_ok=True)
    (Path.home() / ".vhir" / "active_case").write_text(str(case))
    writer = AuditWriter("home-isolation-probe")
    writer.log(tool="probe", params={}, result_summary="x")
    # the file as the writer resolves it, holding the entry
    written = writer._get_audit_dir() / f"{writer.mcp_name}.jsonl"
    assert '"tool": "probe"' in written.read_text()
    Path(_PROBE).write_text(json.dumps({"audit_file": str(written)}))


_FAKE_PWD = """
import pwd
_real = pwd.getpwuid
def _getpwuid(uid):
    e = _real(uid)
    return pwd.struct_passwd((e.pw_name, e.pw_passwd, e.pw_uid, e.pw_gid, e.pw_gecos, {home!r}, e.pw_shell))
pwd.getpwuid = _getpwuid
"""


@pytest.mark.skipif(
    find_spec("opencti_mcp") is None, reason="it runs an opencti-mcp test"
)
def test_a_test_that_clears_the_environment_keeps_its_logs_out_of_the_real_home(
    tmp_path,
):
    """With HOME cleared, Path.home() reads the password database. The child
    reports a scratch directory there, so nothing reaches the real home."""
    plugin = tmp_path / "plugin"
    plugin.mkdir()
    passwd_home = tmp_path / "passwd-home"
    passwd_home.mkdir()
    # The path is in the file, not the environment: the test clears that.
    (plugin / "fakepwd.py").write_text(_FAKE_PWD.format(home=str(passwd_home)))
    env = {
        **os.environ,
        "HOME": str(tmp_path / "original-home"),
        "PYTHONPATH": os.pathsep.join([str(plugin), os.environ.get("PYTHONPATH", "")]),
    }
    target = "tests/test_opencti/test_coverage_gaps.py::TestMainEntryPoint::test_main_with_missing_token_starts_with_opencti_unavailable"
    run = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-p",
            "fakepwd",
            "-p",
            "no:cacheprovider",
            "-q",
            target,
        ],
        cwd=_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert run.returncode == 0, run.stdout[-3000:]
    assert not (passwd_home / ".vhir").exists(), sorted(
        p.name for p in passwd_home.rglob("*")
    )
