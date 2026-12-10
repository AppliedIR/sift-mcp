"""The audit hook has no silent exit path for a tool call: a call
whose input it can't read in full is still a line, saying so, and a failure
inside the hook itself still leaves a line in the no-case log and tells the
model. The once-per-session notice markers: a call with no session id is
told every time (it can't be told apart from another session's), and old
markers are removed."""

import json
import os
import subprocess
import time

import pytest

from .test_audit_every_tool import (
    HOOK,
    READ,
    _audit,
    _call,
    _home,
    _hook,
    _lines,
    _no_case_log,
)

MULTI = [
    _call("MultiEdit", {"file_path": "/case/a.md", "edits": bad}, {"ok": True})
    for bad in (None, "x", 3, {"new_string": "y"})
]


@pytest.mark.parametrize("payload", MULTI, ids=["null", "str", "int", "dict"])
def test_an_edits_value_that_is_no_list_is_still_a_line(tmp_path, payload):
    case = _home(tmp_path)
    r = _hook(tmp_path, payload)
    assert r.returncode == 0
    (e,) = _audit(case)
    assert (e["tool"], e["path"]) == ("MultiEdit", "/case/a.md")
    assert e["audit_id"].startswith("hook-tester-") and "hook_error" not in e


@pytest.mark.parametrize("payload", MULTI[:1], ids=["null"])
def test_with_no_case_it_goes_to_the_no_case_log_and_it_is_said(tmp_path, payload):
    _home(tmp_path, case=False)
    r = _hook(tmp_path, payload, VHIR_CASE_DIR=str(tmp_path / "missing"))
    (e,) = _lines(_no_case_log(tmp_path))
    assert e["tool"] == "MultiEdit" and e["case"] is None
    said = json.loads(r.stdout)["hookSpecificOutput"]["additionalContext"]
    assert "not recorded in a case" in said


def _broken_hook(tmp_path, where):
    """A copy of the hook that fails at `where` (a line of its source)."""
    text = HOOK.read_text()
    assert text.count(where) == 1, where
    indent = where[: len(where) - len(where.lstrip())]
    broken = text.replace(where, f'{indent}raise RuntimeError("planted")\n{where}')
    path = tmp_path / "broken-audit.sh"
    path.write_text(broken)
    return path


def _run(tmp_path, hook, payload):
    env = {k: v for k, v in os.environ.items() if not k.startswith("VHIR_")}
    env.update(HOME=str(tmp_path), VHIR_EXAMINER="tester")
    return subprocess.run(
        ["/bin/sh", str(hook)], input=json.dumps(payload), capture_output=True,
        text=True, env=env, cwd=tmp_path, timeout=30,
    )  # fmt: skip


def test_a_field_the_hook_fails_on_leaves_the_rest_of_the_line(tmp_path):
    case = _home(tmp_path)
    hook = _broken_hook(tmp_path, '    if "tool_response" in p:\n')
    assert _run(tmp_path, hook, READ).returncode == 0
    (e,) = _audit(case)
    assert e["tool"] == "Read" and e["audit_id"].startswith("hook-tester-")
    why = "this call's input could not be read in full (RuntimeError)"
    assert e["hook_error"] == why


@pytest.mark.parametrize("case", [True, False], ids=["case", "no case"])
def test_a_failure_in_the_hook_itself_still_writes_a_line_and_tells_the_model(
    tmp_path, case
):
    _home(tmp_path, case=case)
    hook = _broken_hook(tmp_path, "    case_dir, reason, tried = find_case()\n")
    r = _run(tmp_path, hook, READ)
    assert r.returncode == 0  # never blocks
    (e,) = _lines(_no_case_log(tmp_path))
    assert (e["tool"], e["tool_use_id"], e["session_id"]) == ("Read", "toolu_1", "s1")
    assert e["case"] is None
    assert e["no_case_reason"] == "the audit hook failed on this call (RuntimeError)"
    said = json.loads(r.stdout)["hookSpecificOutput"]["additionalContext"]
    assert "the audit hook failed on this call" in said


@pytest.mark.parametrize("case", [True, False], ids=["case", "no case"])
def test_a_failure_after_the_line_is_written_adds_no_second_line(tmp_path, case):
    c = _home(tmp_path, case=case)
    hook = _broken_hook(tmp_path, "    if notes:\n")
    assert _run(tmp_path, hook, READ).returncode == 0
    assert len(_audit(c) if c else []) == (1 if case else 0)
    assert len(_lines(_no_case_log(tmp_path))) == (0 if case else 1)


def _markers(tmp_path):
    folder = tmp_path / ".vhir" / "logs" / "no-case-notified"
    return sorted(p.name for p in folder.iterdir()) if folder.is_dir() else []


def test_a_call_with_no_session_id_is_told_every_time_and_leaves_no_marker(tmp_path):
    _home(tmp_path, case=False)
    for _ in range(2):
        assert _hook(tmp_path, READ | {"session_id": ""}).stdout != ""
    assert _markers(tmp_path) == []
    # and a session with an id is still told once
    assert _hook(tmp_path, READ).stdout != "" and _hook(tmp_path, READ).stdout == ""
    assert len(_markers(tmp_path)) == 1


def test_a_new_session_s_notice_removes_markers_older_than_30_days(tmp_path):
    _home(tmp_path, case=False)
    folder = tmp_path / ".vhir" / "logs" / "no-case-notified"
    folder.mkdir(parents=True)
    old, recent = folder / ("0" * 32), folder / ("1" * 32)
    old.touch()
    recent.touch()
    month = time.time() - 31 * 86400
    os.utime(old, (month, month))
    assert _hook(tmp_path, READ).stdout != ""
    names = _markers(tmp_path)
    assert old.name not in names and recent.name in names and len(names) == 2
