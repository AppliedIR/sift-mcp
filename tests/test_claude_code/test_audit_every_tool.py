"""Every Claude Code tool call is in the case audit, or, with no case to write
to, in the no-case log with the reason, and the model is told.

forensic-audit.sh runs for every tool (matcher "*") on PostToolUse,
PostToolUseFailure, PermissionDenied and PermissionRequest. Each event is one
line in audit/claude-code.jsonl with "tool" (and "agent_id" when a subagent
made the call). A non-shell line names what the call acted on and carries
hashes and byte counts, never content. A permission prompt is a "requested"
line with no audit id: nothing has run. With no case, the line goes to
~/.vhir/logs/no-case-audit.jsonl (0600) with "case": null and the reason, and
the first result of a session tells the model in additionalContext. Payload
shapes are the ones Claude Code 2.1.339 sent in the audit-coverage RED run
(their keys); values are synthetic.
"""

import hashlib
import json
import os
import re
import shlex
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent.parent
HOOK = ROOT / "claude-code" / "shared" / "hooks" / "forensic-audit.sh"
SECRET = "CONTENT-THAT-MUST-NOT-BE-IN-THE-AUDIT"
ID = r"^hook-tester-[0-9]{8}-[0-9a-hjkmnp-tv-z]{26}\Z"


def _sha(data):
    data = data if isinstance(data, bytes) else data.encode()
    return hashlib.sha256(data).hexdigest()


def _canon(value):
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return text.encode()


def _home(tmp_path, case=True):
    (tmp_path / ".vhir").mkdir()
    if not case:
        return None
    c = tmp_path / "cases" / "INC-9"
    c.mkdir(parents=True)
    (tmp_path / ".vhir" / "active_case").write_text(str(c) + "\n")
    return c


def _hook(tmp_path, payload, *args, **extra_env):
    env = {k: v for k, v in os.environ.items() if not k.startswith("VHIR_")}
    env.update(HOME=str(tmp_path), VHIR_EXAMINER="tester", **extra_env)
    return subprocess.run(
        ["/bin/sh", str(HOOK), *args], input=json.dumps(payload), capture_output=True,
        text=True, env=env, cwd=tmp_path, timeout=30,
    )  # fmt: skip


def _lines(path):
    if not path.exists():
        return []
    return [json.loads(x) for x in path.read_text().splitlines()]


def _audit(case):
    return _lines(case / "audit" / "claude-code.jsonl")


def _no_case_log(tmp_path):
    return tmp_path / ".vhir" / "logs" / "no-case-audit.jsonl"


def _call(tool, tool_input, response=None, event="PostToolUse", **kw):
    p = {"hook_event_name": event, "session_id": "s1", "transcript_path": "/t.jsonl",
         "cwd": "/w", "permission_mode": "default", "effort": "high", "prompt_id": "p1",
         "tool_name": tool, "tool_input": tool_input}  # fmt: skip
    if event != "PermissionRequest":
        p["tool_use_id"] = "toolu_1"
    if response is not None:
        p["tool_response"] = response
    p.update(kw)
    return p


def _without(payload, *keys, **changes):
    return {k: v for k, v in payload.items() if k not in keys} | changes


READ = _call(
    "Read",
    {"file_path": "/case/notes.txt"},
    {"type": "text", "file": {"content": SECRET}},
)
WRITE = _call(
    "Write",
    {"file_path": "/case/out.md", "content": SECRET},
    {"type": "create", "filePath": "/case/out.md", "content": SECRET},
)
EDIT = _call(
    "Edit",
    {"file_path": "/case/a.py", "old_string": "x", "new_string": SECRET},
    {"filePath": "/case/a.py", "newString": SECRET, "originalFile": SECRET},
)
NOTEBOOK = _call(
    "NotebookEdit",
    {"notebook_path": "/case/n.ipynb", "cell_id": "c1", "new_source": SECRET},
    {"cell_id": "c1", "new_source": SECRET},
)
FETCH = _call(
    "WebFetch",
    {"url": "https://example.org/a", "prompt": SECRET},
    {"bytes": 12, "code": 200, "result": SECRET, "url": "https://example.org/a"},
)
SEARCH = _call(
    "WebSearch",
    {"query": "evtx 4624 logon type"},
    {"query": "evtx 4624 logon type", "results": [SECRET], "searchCount": 1},
)
AGENT = _call(
    "Agent",
    {"description": "check prefetch", "prompt": SECRET, "subagent_type": "general"},
    {"agentId": "a1b2c3", "content": [SECRET], "status": "completed"},
)
SKILL = _call(
    "Skill",
    {"skill": "vhir-playbooks"},
    {"commandName": "vhir-playbooks", "success": True},
)
GATEWAY = _call(
    "mcp__forensic-mcp__get_findings",
    {"status": SECRET},
    [{"type": "text", "text": SECRET}],
    mcp_server="forensic-mcp",
)
OTHER_MCP = _call(
    "mcp__p4probe__echo",
    {"text": SECRET},
    [{"type": "text", "text": SECRET}],
    mcp_server="p4probe",
)
TOOLSEARCH = _call("ToolSearch", {"query": "select:x"}, {"matches": [SECRET]})
BASH = _call(
    "Bash",
    {"command": "ls -la /case", "description": "list"},
    {"stdout": "a\nb", "stderr": "", "interrupted": False, "isImage": False},
)

# what each tool's line names, beyond the common keys (never content)
HASH = _sha(SECRET)
WANT = [
    (READ, {"path": "/case/notes.txt"}),
    (WRITE, {"path": "/case/out.md", "content_sha256": HASH}),
    (EDIT, {"path": "/case/a.py", "content_sha256": HASH}),
    (NOTEBOOK, {"path": "/case/n.ipynb", "cell_id": "c1"} | {"content_sha256": HASH}),
    (FETCH, {"url": "https://example.org/a"}),
    (SEARCH, {"query": "evtx 4624 logon type"}),
    (
        AGENT,
        {
            "description": "check prefetch",
            "subagent_type": "general",
            "prompt_sha256": HASH,
            "spawned_agent_id": "a1b2c3",
        },
    ),
    (SKILL, {"skill": "vhir-playbooks"}),
    (GATEWAY, {"mcp_server": "forensic-mcp"}),
    (OTHER_MCP, {"mcp_server": "p4probe"}),
    (TOOLSEARCH, {}),
]
IDS = [p["tool_name"] for p, _ in WANT]


@pytest.mark.parametrize(("payload", "fields"), WANT, ids=IDS)
def test_each_tool_call_is_one_line_naming_what_it_acted_on(tmp_path, payload, fields):
    case = _home(tmp_path)
    r = _hook(tmp_path, payload)
    assert r.returncode == 0 and r.stdout == "", r.stderr
    (e,) = _audit(case)
    assert e["tool"] == payload["tool_name"] and e["source"] == "claude-code-hook"
    assert re.match(ID, e["audit_id"]), e
    assert (e["tool_use_id"], e["session_id"], e["cwd"]) == ("toolu_1", "s1", "/w")
    for k, v in fields.items():
        assert e[k] == v, (k, e)
    response = _canon(payload["tool_response"])
    assert (e["output_hash"], e["output_bytes"]) == (_sha(response), len(response))
    assert "event" not in e and "command" not in e and "agent_id" not in e


@pytest.mark.parametrize(("payload", "fields"), WANT, ids=IDS)
def test_no_line_carries_the_calls_content(tmp_path, payload, fields):
    case = _home(tmp_path)
    _hook(tmp_path, payload)
    assert SECRET not in (case / "audit" / "claude-code.jsonl").read_text()


def test_an_mcp_call_carries_a_hash_of_its_arguments(tmp_path):
    case = _home(tmp_path)
    _hook(tmp_path, OTHER_MCP)
    _hook(tmp_path, OTHER_MCP | {"tool_input": {"text": SECRET + "x"}})
    first, second = _audit(case)
    want = _sha(_canon({"text": SECRET}))
    assert first["args_sha256"] == want and second["args_sha256"] != want


def test_an_mcp_server_is_named_from_the_tool_when_the_payload_has_none(tmp_path):
    case = _home(tmp_path)
    _hook(tmp_path, _without(GATEWAY, "mcp_server"))
    assert _audit(case)[0]["mcp_server"] == "forensic-mcp"


def test_a_bash_line_gains_only_tool(tmp_path):
    case = _home(tmp_path)
    _hook(tmp_path, BASH)
    (e,) = _audit(case)
    assert list(e) == ["ts", "source", "tool_use_id", "audit_id", "command", "output_hash",
                       "output_excerpt", "output_bytes", "cwd", "session_id", "tool"]  # fmt: skip
    resp = str(BASH["tool_response"])
    assert e["output_hash"] == _sha("ls -la /case" + resp)
    assert (e["output_excerpt"], e["tool"]) == (resp, "Bash")


def test_a_subagents_call_carries_its_agent_id(tmp_path):
    case = _home(tmp_path)
    _hook(tmp_path, BASH | {"agent_id": "agent-7", "agent_type": "general"})
    _hook(tmp_path, READ | {"agent_id": "agent-7", "agent_type": "general"})
    assert [e["agent_id"] for e in _audit(case)] == ["agent-7", "agent-7"]


@pytest.mark.parametrize("payload", [READ, FETCH, BASH], ids=["Read", "Fetch", "Bash"])
def test_a_failed_call_is_recorded_failed_with_its_error(tmp_path, payload):
    case = _home(tmp_path)
    p = _without(
        payload, "tool_response", hook_event_name="PostToolUseFailure", error="gone"
    )
    _hook(tmp_path, p)
    (e,) = _audit(case)
    assert (e["event"], e["error"], e["tool"]) == ("failed", "gone", p["tool_name"])
    assert e["audit_id"].startswith("hook-tester-")


def test_a_denied_call_of_any_tool_is_recorded_denied(tmp_path):
    case = _home(tmp_path)
    p = _without(WRITE, "tool_response", hook_event_name="PermissionDenied", reason="r")
    _hook(tmp_path, p)
    (e,) = _audit(case)
    assert (e["event"], e["denial_reason"], e["tool"]) == ("denied", "r", "Write")


def _prompt(payload):
    return _without(
        payload, "tool_response", "tool_use_id", hook_event_name="PermissionRequest"
    )


@pytest.mark.parametrize(
    ("payload", "call"),
    [(WRITE, "write"), (BASH, "shell"), (FETCH, "web")],
    ids=["Write", "Bash", "WebFetch"],
)
def test_a_permission_prompt_is_a_requested_line_with_no_id(tmp_path, payload, call):
    case = _home(tmp_path)
    r = _hook(tmp_path, _prompt(payload) | {"permission_suggestions": []})
    assert r.returncode == 0 and r.stdout == ""  # never a decision: the prompt goes on
    (e,) = _audit(case)
    assert (e["event"], e["call"]) == ("requested", call)
    assert e["tool"] == payload["tool_name"]
    for k in ("audit_id", "output_hash", "output_bytes", "output_excerpt"):
        assert k not in e, k
    assert SECRET not in json.dumps(e)


def test_a_refused_prompt_leaves_a_requested_line_and_no_result(tmp_path):
    """Claude Code 2.1.339 fires no PermissionDenied when the examiner refuses a
    prompt: the requested line, with no result line for its call, is the record."""
    case = _home(tmp_path)
    _hook(tmp_path, _prompt(WRITE))
    assert [e["event"] for e in _audit(case)] == ["requested"]


# ---- no case to write to ----


def _no_case_state(tmp_path, state):
    """Set up one of the ways a case can be missing; returns the reason."""
    pointer = tmp_path / ".vhir" / "active_case"
    if state == "no pointer":
        return "no active case is set"
    if state == "empty pointer":
        pointer.write_text("\n")
        return "the active case file is empty"
    if state == "relative pointer":
        pointer.write_text("INC-9\n")
        return "the active case is not an absolute path"
    if state == "folder missing":
        pointer.write_text(str(tmp_path / "cases" / "GONE") + "\n")
        return "the active case folder does not exist"
    case = tmp_path / "cases" / "INC-9"
    case.mkdir(parents=True)
    pointer.write_text(str(case) + "\n")
    if state == "no audit folder":
        (case / "audit").write_text("a file where the folder should be\n")
        return "the case audit folder can't be made"
    (case / "audit" / "claude-code.jsonl").mkdir(parents=True)  # can't be appended to
    return "the case audit file can't be written"


STATES = [
    "no pointer",
    "empty pointer",
    "relative pointer",
    "folder missing",
    "no audit folder",
    "no audit file",
]


@pytest.mark.parametrize("state", STATES)
@pytest.mark.parametrize("payload", [BASH, READ, GATEWAY], ids=["Bash", "Read", "mcp"])
def test_with_no_case_the_line_goes_to_the_no_case_log(tmp_path, state, payload):
    _home(tmp_path, case=False)
    reason = _no_case_state(tmp_path, state)
    assert _hook(tmp_path, payload).returncode == 0
    (e,) = _lines(_no_case_log(tmp_path))
    assert e["case"] is None and e["no_case_reason"] == reason
    assert e["tool"] == payload["tool_name"]
    assert e["audit_id"].startswith("hook-tester-")
    assert _no_case_log(tmp_path).stat().st_mode & 0o777 == 0o600
    written = [p for p in tmp_path.rglob("claude-code.jsonl") if p.is_file()]
    assert written == []


@pytest.mark.parametrize("state", STATES)
def test_the_model_is_told_once_per_session(tmp_path, state):
    _home(tmp_path, case=False)
    reason = _no_case_state(tmp_path, state)
    out = json.loads(_hook(tmp_path, READ).stdout)["hookSpecificOutput"]
    assert out["hookEventName"] == "PostToolUse"
    assert "not recorded in a case audit trail" in out["additionalContext"]
    assert reason in out["additionalContext"]
    assert _hook(tmp_path, READ).stdout == ""  # the same session: once
    assert _hook(tmp_path, READ | {"session_id": "s2"}).stdout != ""  # a new one


def test_on_the_sift_the_notice_says_nothing_is_recorded_in_a_case(tmp_path):
    """The SIFT's own settings run the hook with no argument: with no case
    there, no call of the session reaches a case, and activating one is the
    fix."""
    _home(tmp_path, case=False)
    text = json.loads(_hook(tmp_path, READ).stdout)["hookSpecificOutput"]
    said = text["additionalContext"]
    assert "this Read call was not recorded in a case audit trail" in said
    assert "(no active case is set)" in said
    assert "nothing this session does is recorded in a case" in said
    assert "case_activate" in said and "vhir case activate" in said
    assert "on the SIFT" not in said


@pytest.mark.parametrize("payload", [BASH, READ, GATEWAY], ids=["Bash", "Read", "mcp"])
def test_on_a_remote_client_the_notice_says_only_its_own_actions_stay_local(
    tmp_path, payload
):
    """A client machine's settings run the hook with --remote: the case is on
    the SIFT, whose servers record Valhuntir's tool calls. The notice says
    this machine's own actions stay local, and never that the calls aren't
    recorded or that activating a case here would help."""
    _home(tmp_path, case=False)
    out = json.loads(_hook(tmp_path, payload, "--remote").stdout)
    said = out["hookSpecificOutput"]["additionalContext"]
    assert said == (
        "Valhuntir audit: this machine's own actions (shell, files, web) are "
        "logged locally in ~/.vhir/logs/no-case-audit.jsonl, not in the case; "
        "Valhuntir tool calls are recorded in the case on the SIFT. "
        "(This notice is shown once per session.)"
    )
    assert "not recorded" not in said and "activate" not in said.lower()
    (e,) = _lines(_no_case_log(tmp_path))  # the line itself is as on the SIFT
    assert e["case"] is None and e["tool"] == payload["tool_name"]
    assert _hook(tmp_path, payload, "--remote").stdout == ""  # once per session


def test_lite_runs_the_hook_with_lite_and_the_sift_with_no_argument():
    for template, args in (("lite", ["--lite"]), ("full", [])):
        file = ROOT / "claude-code" / template / "settings.json"
        settings = json.loads(file.read_text())
        cmds = [h["command"] for es in settings["hooks"].values() for e in es
                for h in e["hooks"] if "forensic-audit.sh" in h["command"]]  # fmt: skip
        assert cmds and all(shlex.split(c)[1:] == args for c in cmds), (template, cmds)


@pytest.mark.parametrize("state", STATES)
def test_on_lite_the_notice_names_only_lites_own_case_command(tmp_path, state):
    """Valhuntir Lite's settings run the hook with --lite. Lite has case
    folders with an audit folder: its /case command (case-manager.sh init and
    open) makes them and sets ~/.vhir/active_case. Lite has no case-mcp,
    vhir CLI or forensic-mcp, so the notice names only /case. Each cause
    (VHIR_CASE_DIR is unset in every state here) reads as plain words."""
    _home(tmp_path, case=False)
    reason = _no_case_state(tmp_path, state)
    assert re.fullmatch(r"[a-z][a-z' ]+", reason), reason  # words, not a code
    out = json.loads(_hook(tmp_path, READ, "--lite").stdout)
    said = out["hookSpecificOutput"]["additionalContext"]
    assert said == (
        "Valhuntir audit: this Read call was not recorded in a case audit trail "
        f"({reason}). Its audit line went to "
        "~/.vhir/logs/no-case-audit.jsonl. Until a case is active, nothing this "
        "session does is recorded in a case. Start or open one with /case init "
        "<name> or /case open <name>. (This notice is shown once per session.)"
    )
    for absent in ("case_activate", "vhir case", "finding", "SIFT"):
        assert absent not in said, absent
    (e,) = _lines(_no_case_log(tmp_path))
    assert e["case"] is None and e["tool"] == "Read"
    assert _hook(tmp_path, READ, "--lite").stdout == ""  # once per session


def test_a_case_dir_variable_naming_no_folder_reads_as_the_pointers_cause(tmp_path):
    """VHIR_CASE_DIR set to a folder that doesn't exist is passed over for
    ~/.vhir/active_case; with no pointer either, the cause is in plain words."""
    _home(tmp_path, case=False)
    gone = str(tmp_path / "cases" / "GONE")
    out = json.loads(_hook(tmp_path, READ, "--lite", VHIR_CASE_DIR=gone).stdout)
    said = out["hookSpecificOutput"]["additionalContext"]
    assert "(no active case is set)" in said and gone not in said


def test_a_failed_call_tells_the_model_too(tmp_path):
    _home(tmp_path, case=False)
    p = _without(READ, "tool_response", hook_event_name="PostToolUseFailure", error="e")
    out = json.loads(_hook(tmp_path, p).stdout)["hookSpecificOutput"]
    assert out["hookEventName"] == "PostToolUseFailure"


def test_a_permission_prompt_with_no_case_says_nothing_and_leaves_the_notice(tmp_path):
    """A PermissionRequest's output is a decision: the hook prints nothing
    there, and the session's first result still carries the notice."""
    _home(tmp_path, case=False)
    assert _hook(tmp_path, _prompt(WRITE)).stdout == ""
    assert _hook(tmp_path, READ).stdout != ""
    events = [e.get("event") for e in _lines(_no_case_log(tmp_path))]
    assert events == ["requested", None]


def test_a_routed_command_with_no_case_gets_both_notes_in_one_output(tmp_path):
    _home(tmp_path, case=False)
    vol = _call("Bash", {"command": "vol -f mem.raw windows.pslist"}, {"stdout": ""})
    text = json.loads(_hook(tmp_path, vol).stdout)["hookSpecificOutput"]
    assert "has an MCP route" in text["additionalContext"]
    assert "not recorded in a case audit trail" in text["additionalContext"]


def test_with_a_case_nothing_goes_to_the_no_case_log_and_nothing_is_said(tmp_path):
    case = _home(tmp_path)
    assert _hook(tmp_path, READ).stdout == "" and len(_audit(case)) == 1
    assert not _no_case_log(tmp_path).exists()


@pytest.mark.parametrize("bad", ["", "not json", "[]", "{}", '{"hook_event_name": 1}'])
def test_a_payload_that_is_no_tool_call_writes_nothing_and_never_blocks(tmp_path, bad):
    case = _home(tmp_path)
    env = {"HOME": str(tmp_path), "PATH": "/usr/bin:/bin"}
    r = subprocess.run(
        ["/bin/sh", str(HOOK)], input=bad, capture_output=True, text=True,
        env=env, cwd=tmp_path, timeout=30,
    )  # fmt: skip
    assert r.returncode == 0 and r.stdout == ""
    assert _audit(case) == [] and not _no_case_log(tmp_path).exists()


def test_a_bash_call_with_an_empty_command_is_still_recorded(tmp_path):
    """The old hook dropped any event without a command."""
    case = _home(tmp_path)
    _hook(tmp_path, _call("Bash", {"command": ""}, {"stdout": ""}))
    (e,) = _audit(case)
    assert (e["tool"], e["command"]) == ("Bash", "")
