"""Each hook command in the Claude Code settings runs its script from any project folder.

Claude Code runs a hook's command through `sh -c`, with CLAUDE_PROJECT_DIR set
to the project folder. These run each command of the full and Lite templates
the same way, from folders whose names hold a space, `$(...)`, a backtick, a
double or single quote, a backslash, `|` or `&`, and from one with none of them,
against copies of the hook scripts where setup puts them. Each hook does its
work (the audit entry written, the guard's refusal recorded, the session-start
warning shown) and nothing in a folder's name runs. Lite's settings are the
ones quickstart-lite.sh writes, by its own deploy lines, and are valid JSON.
Values are synthetic.
"""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent.parent
TEMPLATES = ROOT / "claude-code"
SHARED = TEMPLATES / "shared" / "hooks"
PLACEHOLDER = "CLAUDE_PROJECT_DIR"
FOLDERS = {
    "plain": "project",
    "space": "my project",
    "dollar-paren": "a$(touch MARK)b",
    "backtick": "a`touch MARK`b",
    "double-quote": 'a"b',
    "single-quote": "a'b",
    "backslash": "a\\b",
    "pipe": "a|b",
    "ampersand": "a&b",
}


def _commands(template: str) -> list[tuple[str, str, str]]:
    """(event, matcher, command) of each hook command that names the project folder."""
    hooks = json.loads((TEMPLATES / template / "settings.json").read_text())["hooks"]
    return [
        (event, e.get("matcher", ""), h["command"])
        for event, entries in hooks.items()
        for e in entries
        for h in e["hooks"]
        if PLACEHOLDER in h["command"]
    ]


def _case(tmp_path: Path) -> Path:
    case = tmp_path / "cases" / "INC-1"
    (case / "audit").mkdir(parents=True)
    (case / "findings.json").write_text("[]\n")
    (tmp_path / ".vhir").mkdir()
    (tmp_path / ".vhir" / "active_case").write_text(str(case))
    return case


def _env(tmp_path: Path, project: Path | None) -> dict:
    drop = ("VHIR_", PLACEHOLDER)
    env = {k: v for k, v in os.environ.items() if not k.startswith(drop)}
    env.update(HOME=str(tmp_path), VHIR_EXAMINER="tester")
    env["VHIR_CASES_DIR"] = str(tmp_path / "cases")
    if project is not None:
        env[PLACEHOLDER] = str(project)
    return env


def _payload(event: str, matcher: str, case: Path) -> dict:
    """What Claude Code sends the hook for this event; a Bash call is `rm findings.json`,
    which the guard refuses."""
    if event == "SessionStart":  # from no case's folder
        return {"hook_event_name": event, "source": "startup", "cwd": "/"}
    if matcher == "Skill":
        tool = {"tool_name": "Skill", "tool_input": {"skill": "vhir-playbooks"}}
    else:
        tool = {"tool_name": "Bash", "tool_input": {"command": "rm findings.json"}}
    more = {"PostToolUse": {"tool_response": {"stdout": ""}},
            "PostToolUseFailure": {"error": "Exit code 1", "is_interrupt": False},
            "PermissionDenied": {"reason": "refused for the row"}}.get(event, {})  # fmt: skip
    return {"hook_event_name": event, "session_id": "s1", "tool_use_id": "t1",
            "cwd": str(case), **tool, **more}  # fmt: skip


def _fire(command: str, payload: dict, tmp_path: Path, project: Path | None, cwd: Path):
    return subprocess.run(
        ["sh", "-c", command], input=json.dumps(payload), capture_output=True, text=True,
        env=_env(tmp_path, project), cwd=cwd, timeout=60,
    )  # fmt: skip


def _did_its_work(event: str, matcher: str, run, tmp_path: Path, case: Path) -> None:
    said = run.stdout + run.stderr
    audit = case / "audit" / "claude-code.jsonl"
    lines = audit.read_text().splitlines() if audit.exists() else []
    if event == "SessionStart":  # the warning: this payload's folder is no case's
        warned = "WARNING: this session started outside" in said
        assert run.returncode == 0 and warned, said
    elif event == "PreToolUse":  # the guard refused the rm and recorded it
        assert run.returncode == 2 and "BLOCKED" in run.stderr, said
        assert [json.loads(x)["event"] for x in lines] == ["refused"], said
    elif matcher == "Skill":  # the lookup line
        log = tmp_path / ".vhir" / "logs" / "lookups.jsonl"
        assert run.returncode == 0 and log.is_file(), said
        line = json.loads(log.read_text().splitlines()[-1])
        assert line["args"] == {"skill": "vhir-playbooks"}
    else:  # the audit entry
        assert run.returncode == 0 and len(lines) == 1, said
        assert json.loads(lines[0])["command"] == "rm findings.json"


def _nothing_ran(tmp_path: Path) -> None:
    """A folder name's `touch MARK` never ran, wherever the shell was."""
    assert list(tmp_path.rglob("MARK")) == []


FULL = _commands("full")


@pytest.mark.parametrize("folder", list(FOLDERS.values()), ids=list(FOLDERS))
@pytest.mark.parametrize(("event", "matcher", "command"), FULL,
                         ids=[f"{e}-{m or 'any'}" for e, m, _ in FULL])  # fmt: skip
def test_each_full_hook_command_runs_its_script_from_the_project_folder(
    tmp_path, folder, event, matcher, command
):
    project = tmp_path / folder
    hooks = project / ".claude" / "hooks"
    shutil.copytree(SHARED, hooks)
    shutil.copy2(TEMPLATES / "full" / "hooks" / "case-dir-check.sh", hooks)
    case = _case(tmp_path)
    run = _fire(command, _payload(event, matcher, case), tmp_path, project, project)
    _did_its_work(event, matcher, run, tmp_path, case)
    _nothing_ran(tmp_path)


SCRIPT = (ROOT / "quickstart-lite.sh").read_text()
HELPERS = SCRIPT[
    SCRIPT.index("# Whether $1's bytes are a version") : SCRIPT.index("\nheader() {")
]
_s = SCRIPT.index("# Deploy settings.json")
STEP = SCRIPT[_s : SCRIPT.index("# Deploy skills", _s)]


def _lite_written(project: Path) -> dict:
    """lite/settings.json as quickstart-lite.sh writes it into `project`: its own
    deploy lines and file helpers, run by bash; the file must be valid JSON."""
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(project.parent),
        "YES": "false",
        "SCRIPT_DIR": str(ROOT),
        "LITE_DIR": str(TEMPLATES / "lite"),
        "PROJECT_DIR": str(project),
    }
    script = "set -euo pipefail\nok() { :; }; warn() { :; }\n" + HELPERS + "\n" + STEP
    run = subprocess.run(
        ["bash", "-c", script], env=env, capture_output=True, text=True, timeout=30
    )
    assert run.returncode == 0, run.stdout + run.stderr  # as the installer runs it
    return json.loads((project / ".claude" / "settings.json").read_text())["hooks"]


LITE = _commands("lite")


@pytest.mark.parametrize("folder", list(FOLDERS.values()), ids=list(FOLDERS))
@pytest.mark.parametrize(("event", "matcher", "command"), LITE,
                         ids=[f"{e}-{m or 'any'}" for e, m, _ in LITE])  # fmt: skip
def test_each_lite_hook_command_as_quickstart_writes_it_runs_its_script(
    tmp_path, folder, event, matcher, command
):
    project = tmp_path / folder
    (project / "hooks").mkdir(parents=True)
    shutil.copy2(SHARED / "forensic-audit.sh", project / "hooks")
    written = _lite_written(project)
    (cmd,) = [h["command"] for e in written[event] if e.get("matcher", "") == matcher
              for h in e["hooks"] if "forensic-audit.sh" in h["command"]]  # fmt: skip
    case = _case(tmp_path)
    run = _fire(cmd, _payload(event, matcher, case), tmp_path, project, project)
    _did_its_work(event, matcher, run, tmp_path, case)
    _nothing_ran(tmp_path)
