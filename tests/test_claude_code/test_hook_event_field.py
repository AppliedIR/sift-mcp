"""A "requested" line written by a permission prompt says so: hook_event
"PermissionRequest", with one meaning for every client. A PreToolUse
"requested" line (Codex's, written before a call runs) and a completion line
don't carry it. Readers key on source and event, which are unchanged. The
exit_status a Codex shell completion carries is Codex's alone: a Claude Code
line never has it. Payload values are synthetic."""

import pytest

from .test_audit_every_tool import (
    BASH,
    FETCH,
    GATEWAY,
    READ,
    WRITE,
    _audit,
    _home,
    _hook,
    _prompt,
    _without,
)

CLIENTS = {"claude-code": (), "codex": ("--client", "codex")}


def _pre(payload):
    return _without(payload, "tool_response", hook_event_name="PreToolUse")


@pytest.mark.parametrize(
    "payload", [BASH, WRITE, FETCH], ids=["Bash", "Write", "WebFetch"]
)
def test_a_claude_code_permission_prompt_line_says_it_came_from_one(tmp_path, payload):
    case = _home(tmp_path)
    _hook(tmp_path, _prompt(payload))
    (e,) = _audit(case)
    assert e["event"] == "requested" and e["source"] == "claude-code-hook"
    assert e.get("hook_event") == "PermissionRequest", e


@pytest.mark.parametrize("client", list(CLIENTS))
def test_a_pretooluse_line_has_no_hook_event(tmp_path, client):
    case = _home(tmp_path)
    _hook(tmp_path, _pre(BASH), *CLIENTS[client])
    (e,) = _audit(case)
    assert e["event"] == "requested"
    assert "hook_event" not in e, e


@pytest.mark.parametrize("payload", [BASH, WRITE], ids=["Bash", "Write"])
def test_a_claude_code_completion_line_has_neither_field(tmp_path, payload):
    case = _home(tmp_path)
    _hook(tmp_path, payload)
    (e,) = _audit(case)
    assert not {"hook_event", "exit_status"} & set(e), e


@pytest.mark.parametrize("payload", [GATEWAY, READ], ids=["mcp", "Read"])
def test_a_codex_completion_of_no_shell_command_has_no_exit_status(tmp_path, payload):
    """Only a shell command's completion lacks its exit status: a Codex line
    for another tool (an MCP call, a read) doesn't say it."""
    case = _home(tmp_path)
    _hook(tmp_path, payload, *CLIENTS["codex"])
    (e,) = _audit(case)
    assert e["tool"] == payload["tool_name"] and "exit_status" not in e, e


def test_a_codex_shell_completion_says_codex_gives_no_exit_status(tmp_path):
    case = _home(tmp_path)
    _hook(tmp_path, BASH, *CLIENTS["codex"])
    (e,) = _audit(case)
    assert e.get("exit_status") == "not given by Codex", e


PATCH_CALL = _without(BASH, tool_name="apply_patch",
                      tool_input={"command": "*** Begin Patch\n*** End Patch"})  # fmt: skip


@pytest.mark.parametrize(
    ("payload", "event"),
    [(BASH, "shell"), (PATCH_CALL, "apply_patch"), (GATEWAY, "mcp")],
    ids=["shell", "apply_patch", "mcp"],
)
def test_a_codex_line_s_event_names_the_kind_of_call(tmp_path, payload, event):
    """Codex lines carry a category in "event" (shell, apply_patch, mcp); the
    tool field keeps the full name. Its requested line's "call" is the same."""
    case = _home(tmp_path)
    _hook(tmp_path, payload, *CLIENTS["codex"])
    _hook(tmp_path, _pre(payload), *CLIENTS["codex"])
    done, asked = _audit(case)
    said = (done["client"], done["event"], done["tool"])
    assert said == ("codex", event, payload["tool_name"]), done
    assert (asked["event"], asked["call"]) == ("requested", event), asked


def test_a_codex_prompt_line_has_no_exit_status(tmp_path):
    case = _home(tmp_path)
    _hook(tmp_path, _prompt(BASH), *CLIENTS["codex"])
    (e,) = _audit(case)
    assert e.get("hook_event") == "PermissionRequest" and "exit_status" not in e, e
