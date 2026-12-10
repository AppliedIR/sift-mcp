"""What a Codex audit line says about how a call ended. Codex sends no exit
status after a shell command, so its completion line says so. A patch the
examiner is asked about gets a "requested" line from the permission prompt,
marked as coming from it; a declined patch gets no completion line. The
hooks run as codex/requirements.toml lists them, by its matchers; the
payloads carry the keys Codex sends, and their values are synthetic."""

import re

import pytest

from .test_codex_audit import _case, _lines
from .test_codex_requested_line import NO_OUTPUT, PATCH, _chain, _env, _of
from .test_codex_requirements import TEXT, _toml

AUDIT_ID = re.compile(r"hook-tester-[0-9]{8}-[0-9a-z]{26}")
SESSION = {
    "session_id": "s1",
    "model": "m",
    "permission_mode": "default",
    "transcript_path": "/dev/null",
    "turn_id": "t1",
}


def _sent(event, case, tool, command, **kw):
    """A payload with the keys Codex sends for `event`, and no others."""
    p = {"hook_event_name": event, "tool_name": tool, "cwd": str(case)}
    return p | SESSION | {"tool_input": {"command": command}} | kw


@pytest.mark.parametrize(
    "command, response",
    [("false", "Process exited with code 1"), ("true", "")],
)
def test_a_shell_completion_says_codex_gives_no_exit_status(
    tmp_path, command, response
):
    case = _case(tmp_path)
    p = _sent(
        "PostToolUse",
        case,
        "Bash",
        command,
        tool_use_id="call_X",
        tool_response=response,
    )
    runs = _chain("PostToolUse", "Bash", p, _env(tmp_path))
    assert runs and all(r.returncode == 0 for r in runs), runs
    (e,) = _of(_lines(case), "call_X")
    assert (e["client"], e["event"]) == ("codex", "shell"), e
    assert AUDIT_ID.fullmatch(e["audit_id"]), e
    assert e.get("exit_status") == "not given by Codex", e


def _asked(payload, env):
    """The hooks a Codex permission prompt runs (none without the block)."""
    if not _toml(TEXT)["hooks"].get("PermissionRequest"):
        return []
    return _chain("PermissionRequest", "apply_patch", payload, env)


def _prompted(lines):
    return [e for e in lines if e.get("hook_event") == "PermissionRequest"]


def test_a_patch_the_examiner_is_asked_about_gets_a_requested_line(tmp_path):
    case = _case(tmp_path)
    p = _sent("PermissionRequest", case, "apply_patch", PATCH)  # no tool_use_id
    runs = _asked(p, _env(tmp_path))
    assert runs and all(r.returncode == 0 for r in runs), runs
    lines = _lines(case)
    (e,) = _prompted(lines)
    assert (e["event"], e["call"], e["client"]) == ("requested", "apply_patch", "codex")
    assert e["source"] == "claude-code-hook" and not set(NO_OUTPUT) & set(e), e
    assert not [x for x in lines if x.get("event") != "requested"], lines


def test_a_declined_patch_has_its_requested_lines_and_no_completion(tmp_path):
    """Codex's PreToolUse line (with its tool_use_id) and the prompt's line;
    a declined patch fires no PostToolUse, so nothing else."""
    case = _case(tmp_path)
    env = _env(tmp_path)
    pre = _sent("PreToolUse", case, "apply_patch", PATCH, tool_use_id="call_P")
    _chain("PreToolUse", "apply_patch", pre, env)
    _asked(_sent("PermissionRequest", case, "apply_patch", PATCH), env)
    lines = _lines(case)
    assert [e["event"] for e in lines] == ["requested", "requested"], lines
    (req,) = _of(lines, "call_P")
    assert req.get("hook_event") != "PermissionRequest", req
    assert len(_prompted(lines)) == 1, lines
    assert not any(e.get("audit_id") for e in lines), lines


# The keys a shell command asking for escalation adds. Assumed names: no
# escalated prompt has been measured; the row with the measured keys alone
# carries the claim
ESCALATED = {"sandbox_permissions": "require_escalated", "justification": "j"}


@pytest.mark.parametrize(
    "extra", [{}, ESCALATED], ids=["measured keys", "assumed escalation keys"]
)
def test_an_escalated_shell_prompt_gets_one_marked_line(tmp_path, extra):
    """REGRESSION GUARD: the prompt for a shell command that asks to run
    outside the sandbox writes one line marked as the prompt's; the
    command's own requested line isn't marked."""
    case = _case(tmp_path)
    env = _env(tmp_path)
    pre = _sent("PreToolUse", case, "Bash", "ls /", tool_use_id="call_E")
    pre["tool_input"] |= extra
    _chain("PreToolUse", "Bash", pre, env)
    asked = _sent("PermissionRequest", case, "Bash", "ls /")
    asked["tool_input"] |= extra
    runs = _chain("PermissionRequest", "Bash", asked, env)
    assert runs and all(r.returncode == 0 for r in runs), runs
    lines = _lines(case)
    (e,) = _prompted(lines)
    assert (e["event"], e["call"], e["client"]) == ("requested", "shell", "codex"), e
    (req,) = _of(lines, "call_E")
    assert "hook_event" not in req, req
    assert [x["event"] for x in lines] == ["requested", "requested"], lines


def test_the_hook_is_registered_for_codex_permission_prompts():
    tables = _toml(TEXT)["hooks"].get("PermissionRequest", [])
    for tool in ("Bash", "apply_patch"):
        hooks = [h for t in tables if re.search(t["matcher"], tool) for h in t["hooks"]]
        assert [h["command"] for h in hooks] == [
            "{hooks}/forensic-audit.sh --client codex"
        ], (tool, tables)
        assert hooks[0]["timeout"] == 30, hooks
