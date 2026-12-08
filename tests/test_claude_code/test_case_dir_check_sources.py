"""The SessionStart case-folder warning for payloads the other rows don't send.

- Each client (Claude Code, and Codex with --client codex) by each session
  source: compact and clear get one short line naming no client; startup,
  resume, fork, an absent source, an unknown one and one that is not a string
  get the full two-paragraph warning naming the client to start. No text holds a
  command line. Started from a case folder, it says nothing.
- JSON that is not an object (a list, a string, a number, null) carries no cwd and
  no source: the full warning, judged on the hook's own folder, and the hook
  exits 0 (it only warns).
- A session folder whose name holds a newline, after a compaction: the one short
  line, never a traceback; silent when that folder is a case folder.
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


def _hook(tmp_path, stdin: str, cwd: Path, *args: str) -> subprocess.CompletedProcess:
    """The hook run from `cwd` with `stdin` as its payload; an active case set."""
    home = tmp_path / "home"
    (home / ".vhir").mkdir(parents=True, exist_ok=True)
    case = tmp_path / "cases" / "INC-1"
    case.mkdir(parents=True, exist_ok=True)
    (home / ".vhir" / "active_case").write_text(str(case))
    return subprocess.run(
        ["bash", str(HOOK), *args], input=stdin, cwd=cwd,
        env={"HOME": str(home), "PATH": "/usr/bin:/bin"},
        capture_output=True, text=True,
    )  # fmt: skip


# --- each client by each session source ------------------------------------------

CLIENTS = {
    "claude-code": ((), "Claude Code"),
    "codex": (("--client", "codex"), "Codex with its valhuntir profile"),
}
ABSENT = object()
SOURCES = {
    "startup": "startup", "resume": "resume", "fork": "fork", "compact": "compact",
    "clear": "clear", "absent": ABSENT, "unknown": "other", "list": ["compact"],
    "number": 5,
}  # fmt: skip
SHORT = {"compact", "clear"}  # the sources a running session restarts its context on
# A command line in any form: one opening a line, or a known invocation anywhere
COMMAND = re.compile(
    r"^\s*(cd|claude|codex|vhir)\b|\bcd |vhir case init|codex -p|<case-id>",
    re.MULTILINE,
)


def _payload(cwd: Path, source) -> str:
    payload = {"cwd": str(cwd)}
    if source is not ABSENT:
        payload["source"] = source
    return json.dumps(payload)


@pytest.mark.parametrize("source", list(SOURCES))
@pytest.mark.parametrize("client", list(CLIENTS))
def test_each_client_by_each_source(tmp_path, client, source):
    args, name = CLIENTS[client]
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    r = _hook(tmp_path, _payload(elsewhere, SOURCES[source]), tmp_path, *args)
    case = tmp_path / "cases" / "INC-1"
    assert r.returncode == 0, r.stderr
    assert not COMMAND.search(r.stdout), r.stdout
    if source in SHORT:
        assert r.stdout.count("\n") == 1 and r.stdout.endswith("\n"), r.stdout
        assert "case isolation is off" in r.stdout and str(case) in r.stdout
        assert "Claude Code" not in r.stdout and "Codex" not in r.stdout, r.stdout
    else:
        paragraphs = r.stdout.rstrip("\n").split("\n\n")
        assert len(paragraphs) == 2 and "case isolation is off" in paragraphs[0]
        assert f"exit and start {name} from the case folder {case}" in paragraphs[1]
        other = "Codex" if client == "claude-code" else "Claude Code"
        assert other not in r.stdout, r.stdout


@pytest.mark.parametrize("source", ["startup", "compact", "absent"])
@pytest.mark.parametrize("client", list(CLIENTS))
def test_control_each_client_says_nothing_in_a_case_folder(tmp_path, client, source):
    args, _ = CLIENTS[client]
    folder = tmp_path / "INC-2"
    folder.mkdir()
    (folder / "CASE.yaml").write_text("case_id: INC-2\n")
    r = _hook(tmp_path, _payload(folder, SOURCES[source]), tmp_path, *args)
    assert r.returncode == 0 and r.stdout == "", r.stdout


def _is_the_full_warning(out: str, where: str) -> bool:
    """Two paragraphs: isolation is off; exit and start Claude Code from where."""
    paragraphs = out.rstrip("\n").split("\n\n")
    return (
        len(paragraphs) == 2
        and "case isolation is off" in paragraphs[0]
        and f"exit and start Claude Code from {where}" in paragraphs[1]
    )


@pytest.mark.parametrize(
    "value", [[1], "x", 5, None], ids=["list", "string", "number", "null"]
)
def test_json_that_is_not_an_object_gets_the_full_warning_on_the_hook_folder(
    tmp_path, value
):
    run = tmp_path / "run"
    run.mkdir()
    r = _hook(tmp_path, json.dumps(value), run)
    where = f"the case folder {tmp_path / 'cases' / 'INC-1'}"
    assert r.returncode == 0, r.stderr
    assert _is_the_full_warning(r.stdout, where), r.stdout
    (run / "CASE.yaml").write_text("case_id: x\n")  # judged on the hook's own folder
    again = _hook(tmp_path, json.dumps(value), run)
    assert again.returncode == 0 and again.stdout == "", again.stdout


@pytest.mark.parametrize("cwd", [123, ["run"]], ids=["number", "list"])
def test_a_cwd_that_is_not_a_string_counts_as_absent(tmp_path, cwd):
    """Judged on the hook's own folder, never read as a relative path."""
    run = tmp_path / "run"
    run.mkdir()
    (run / "CASE.yaml").write_text("case_id: x\n")
    r = _hook(tmp_path, json.dumps({"cwd": cwd}), run)
    assert r.returncode == 0 and r.stdout == "", r.stdout


@pytest.mark.parametrize("source", ["compact", "clear"])
@pytest.mark.parametrize("cwd", [123, ["run"]], ids=["number", "list"])
def test_a_cwd_that_is_not_a_string_after_compact_or_clear_is_the_short_line(
    tmp_path, cwd, source
):
    """Outside a case: the one short line, judged on the hook's own folder."""
    run = tmp_path / "run"
    run.mkdir()
    r = _hook(tmp_path, json.dumps({"cwd": cwd, "source": source}), run)
    assert r.returncode == 0, r.stderr
    assert r.stdout.count("\n") == 1 and r.stdout.endswith("\n"), r.stdout
    assert "case isolation is off" in r.stdout
    assert str(tmp_path / "cases" / "INC-1") in r.stdout
    (run / "CASE.yaml").write_text("case_id: x\n")  # the hook's own folder is judged
    again = _hook(tmp_path, json.dumps({"cwd": cwd, "source": source}), run)
    assert again.returncode == 0 and again.stdout == "", again.stdout


def test_a_folder_name_with_a_newline_after_a_compaction_is_the_short_line(tmp_path):
    folder = tmp_path / "with\nnewline"
    folder.mkdir()
    payload = json.dumps({"cwd": str(folder), "source": "compact"})
    r = _hook(tmp_path, payload, tmp_path)
    assert r.returncode == 0 and "Traceback" not in r.stderr, r.stderr
    assert r.stdout.count("\n") == 1 and r.stdout.endswith("\n"), r.stdout
    assert "case isolation is off" in r.stdout
    assert str(tmp_path / "cases" / "INC-1") in r.stdout


def test_control_a_case_folder_with_a_newline_in_its_name_is_silent(tmp_path):
    folder = tmp_path / "with\nnewline"
    folder.mkdir()
    (folder / "CASE.yaml").write_text("case_id: x\n")
    payload = json.dumps({"cwd": str(folder), "source": "compact"})
    r = _hook(tmp_path, payload, tmp_path)
    assert r.returncode == 0 and r.stdout == "", r.stdout
