"""Codex's start-up check is Claude Code's: started outside a case folder it
warns and names the client to start (Codex with its valhuntir profile) and the
case folder, with no command lines; at a case root it says nothing; it never
stops the session. The folder is the payload's cwd when the hook is given one,
and a compaction or a clear gets the same one short line."""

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

COMMAND_LINE = re.compile(r"^\s*(cd|claude|codex|vhir)\b", re.MULTILINE)


def _run(tmp_path, cwd, *args, source=None):
    home = tmp_path / "home"
    (home / ".vhir").mkdir(parents=True, exist_ok=True)
    case = tmp_path / "cases" / "INC-1"
    case.mkdir(parents=True, exist_ok=True)
    (case / "CASE.yaml").write_text("case_id: INC-1\n")
    (home / ".vhir" / "active_case").write_text(str(case))
    payload = {"cwd": str(cwd)}
    if source is not None:
        payload["source"] = source
    return subprocess.run(
        ["bash", str(HOOK), *args], input=json.dumps(payload),
        cwd=tmp_path, env={"HOME": str(home), "PATH": "/usr/bin:/bin"},
        capture_output=True, text=True,
    )  # fmt: skip


def test_codex_started_outside_a_case_is_told_to_start_codex(tmp_path):
    r = _run(tmp_path, tmp_path / "projects", "--client", "codex")
    case = tmp_path / "cases" / "INC-1"
    assert r.returncode == 0 and "started outside a case folder" in r.stdout
    assert "exit and start Codex with its valhuntir profile from" in r.stdout
    assert f"the case folder {case}" in r.stdout and "Claude Code" not in r.stdout
    assert not COMMAND_LINE.search(r.stdout) and "codex -p" not in r.stdout


@pytest.mark.parametrize("source", ["compact", "clear"])
def test_codex_gets_the_short_line_after_a_compaction(tmp_path, source):
    r = _run(tmp_path, tmp_path / "projects", "--client", "codex", source=source)
    assert r.returncode == 0 and r.stdout.count("\n") == 1
    assert str(tmp_path / "cases" / "INC-1") in r.stdout
    assert not COMMAND_LINE.search(r.stdout) and "codex -p" not in r.stdout
    assert "Codex" not in r.stdout and "Claude Code" not in r.stdout  # no client named


@pytest.mark.parametrize("source", [None, "compact"])
def test_codex_at_a_case_root_hears_nothing(tmp_path, source):
    r = _run(tmp_path, tmp_path / "cases" / "INC-1", "--client", "codex", source=source)
    assert r.returncode == 0 and r.stdout == ""


@pytest.mark.parametrize("where", ["plain", "codex-checkout"])
def test_claude_code_is_told_to_start_claude_code(tmp_path, where):
    # the hook echoes the case path, so the path may hold "codex" itself
    base = tmp_path / where
    base.mkdir()
    r = _run(base, base / "projects")
    assert "exit and start Claude Code from" in r.stdout and "Codex" not in r.stdout
    assert f"the case folder {base / 'cases' / 'INC-1'}" in r.stdout
    assert not COMMAND_LINE.search(r.stdout) and "codex -p" not in r.stdout
