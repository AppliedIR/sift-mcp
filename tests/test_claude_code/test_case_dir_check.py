"""The SessionStart case-directory warning points at the real cases root.

It named ~/.vhir/cases, which isn't where cases live (VHIR_CASES_DIR, else
~/cases), and it claimed the sandbox restricts commands to the current
directory tree, which it doesn't.

The model reads what the hook prints, so it says what it means, what to do
and where, with no command lines. The launch folder doesn't change
inside a running session, so after a compaction or a clear the warning is one
short line instead of the full text again.
"""

import json
import re
import subprocess
from pathlib import Path

import pytest

HOOK = (
    Path(__file__).parent.parent.parent
    / "claude-code"
    / "full"
    / "hooks"
    / "case-dir-check.sh"
)

# A line that starts with a command the warning used to print
COMMAND_LINE = re.compile(r"^\s*(cd|claude|codex|vhir)\b", re.MULTILINE)


def _run(tmp_path, env_extra=None, active_case=None, source=None):
    home = tmp_path / "home"
    (home / ".vhir").mkdir(parents=True, exist_ok=True)
    if active_case:
        (home / ".vhir" / "active_case").write_text(str(active_case))
    cwd = tmp_path / "elsewhere"
    cwd.mkdir(exist_ok=True)
    env = {"HOME": str(home), "PATH": "/usr/bin:/bin", **(env_extra or {})}
    payload = {"cwd": str(cwd)}
    if source is not None:
        payload["source"] = source
    return subprocess.run(
        ["bash", str(HOOK)],
        input=json.dumps(payload),
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    ).stdout


@pytest.mark.parametrize("cases_env", [None, "custom"])
def test_no_active_case_points_at_the_cases_root(tmp_path, cases_env):
    env = {"VHIR_CASES_DIR": str(tmp_path / "custom-cases")} if cases_env else {}
    out = _run(tmp_path, env)
    root = (
        str(tmp_path / "custom-cases")
        if cases_env
        else str(tmp_path / "home" / "cases")
    )
    assert f"a case folder under {root}" in out
    assert "~/.vhir/cases" not in out and ".vhir/cases" not in out


@pytest.mark.parametrize("active", [False, True])
def test_no_claim_that_the_sandbox_restricts_commands(tmp_path, active):
    case = tmp_path / "cases" / "INC-1"
    case.mkdir(parents=True)
    out = _run(tmp_path, active_case=case if active else None)
    assert "started outside a case folder" in out
    assert "sandbox restricts" not in out
    if active:
        assert f"the case folder {case}" in out


@pytest.mark.parametrize("active", [False, True])
def test_the_warning_says_what_to_do_without_command_lines(tmp_path, active):
    case = tmp_path / "cases" / "INC-1"
    case.mkdir(parents=True)
    out = _run(tmp_path, active_case=case if active else None)
    assert "case isolation is off" in out
    assert "exit and start Claude Code from" in out
    assert not COMMAND_LINE.search(out), out
    assert "<case-id>" not in out


@pytest.mark.parametrize("source", ["compact", "clear"])
@pytest.mark.parametrize("active", [False, True])
def test_after_a_compaction_or_clear_it_is_one_short_line(tmp_path, source, active):
    case = tmp_path / "cases" / "INC-1"
    case.mkdir(parents=True)
    out = _run(tmp_path, active_case=case if active else None, source=source)
    where = str(case) if active else str(tmp_path / "home" / "cases")
    assert out.count("\n") == 1 and out.endswith("\n")
    assert "started outside a case folder" in out and where in out
    assert "case isolation is off" in out
    assert not COMMAND_LINE.search(out), out
    # 200 bytes or less for a location of up to 75 bytes
    assert len(out.encode()) - len(where.encode()) <= 125


@pytest.mark.parametrize("source", [None, "startup", "resume", "fork", "other"])
def test_a_new_process_gets_the_full_text(tmp_path, source):
    case = tmp_path / "cases" / "INC-1"
    case.mkdir(parents=True)
    out = _run(tmp_path, active_case=case, source=source)
    assert out == _run(tmp_path, active_case=case, source="startup")
    assert out.count("\n") > 1 and f"the case folder {case}" in out


@pytest.mark.parametrize("source", [None, "startup", "compact", "clear"])
def test_anchor_silent_inside_a_case_dir(tmp_path, source):
    case = tmp_path / "case"
    case.mkdir()
    (case / "CASE.yaml").write_text("case_id: x\n")
    payload = {"cwd": str(case)}
    if source is not None:
        payload["source"] = source
    out = subprocess.run(
        ["bash", str(HOOK)],
        input=json.dumps(payload),
        cwd=case,
        env={"HOME": str(tmp_path), "PATH": "/usr/bin:/bin"},
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert out == ""


def test_a_cases_root_with_a_space_is_printed_whole(tmp_path):
    out = _run(tmp_path, {"VHIR_CASES_DIR": "/srv/IR cases"})
    assert "a case folder under /srv/IR cases" in out


@pytest.mark.parametrize("source", [None, "compact"])
def test_the_cases_root_is_printed_not_run(tmp_path, source):
    marker = tmp_path / "ran"
    root = f"$(touch {marker})"
    out = _run(tmp_path, {"VHIR_CASES_DIR": root}, source=source)
    assert f"a case folder under {root}" in out and not marker.exists()


@pytest.mark.parametrize("stdin", ["", "not json", '{"source": "compact"}'])
def test_a_payload_without_a_cwd_uses_the_hook_folder(tmp_path, stdin):
    home = tmp_path / "home"
    (home / ".vhir").mkdir(parents=True)
    run = tmp_path / "run"
    run.mkdir()
    out = subprocess.run(
        ["bash", str(HOOK)],
        input=stdin,
        cwd=run,
        env={"HOME": str(home), "PATH": "/usr/bin:/bin"},
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert "started outside a case folder" in out
    assert out.count("\n") == (1 if "compact" in stdin else 3)
    (run / "CASE.yaml").write_text("case_id: x\n")
    again = subprocess.run(
        ["bash", str(HOOK)],
        input=stdin,
        cwd=run,
        env={"HOME": str(home), "PATH": "/usr/bin:/bin"},
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert again == ""


@pytest.mark.parametrize("source", [None, "compact"])
def test_a_case_root_with_a_space_in_its_path_is_silent(tmp_path, source):
    case = tmp_path / "IR cases" / "my case"
    case.mkdir(parents=True)
    (case / "CASE.yaml").write_text("case_id: x\n")
    payload = {"cwd": str(case)}
    if source is not None:
        payload["source"] = source
    out = subprocess.run(
        ["bash", str(HOOK)],
        input=json.dumps(payload),
        cwd=tmp_path,
        env={"HOME": str(tmp_path), "PATH": "/usr/bin:/bin"},
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert out == ""


@pytest.mark.parametrize("source", [None, "compact"])
def test_an_active_case_folder_that_is_gone_is_not_named(tmp_path, source):
    gone = tmp_path / "cases" / "INC-gone"
    out = _run(tmp_path, active_case=gone, source=source)
    assert str(gone) not in out and "the case folder" not in out
    assert f"a case folder under {tmp_path / 'home' / 'cases'}" in out
