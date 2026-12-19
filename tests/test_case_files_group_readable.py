"""Every file written into a case can be read by its group: 0640 when it is
made, whatever the umask, so wintools reads it over the share where the
examiner is Samba's guest account. A file already there keeps its mode; one
replaced whole keeps it only when the group could read it."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import threading
from pathlib import Path
from types import SimpleNamespace

import case_mcp.server as case_server
import pytest
import report_mcp.server as report_server
from forensic_mcp.case import manager as case_manager
from sift_common import case_files
from sift_common import host_identity as hi
from sift_common.audit import AuditWriter
from sift_gateway import reference
from sift_mcp import executor

HOOKS = Path(__file__).resolve().parents[1] / "claude-code" / "shared" / "hooks"


@pytest.fixture(params=[0o022, 0o077], ids=["umask-022", "umask-077"])
def umask(request):
    old = os.umask(request.param)
    yield request.param
    os.umask(old)


@pytest.fixture
def case(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VHIR_EXAMINER", "tester")
    monkeypatch.delenv("VHIR_AUDIT_DIR", raising=False)
    d = tmp_path / "cases" / "INC-1"
    for sub in ("audit", "reports", "extractions"):
        (d / sub).mkdir(parents=True)
    (d / "CASE.yaml").write_text("case_id: INC-1\n")
    (tmp_path / ".vhir").mkdir()
    pointer = tmp_path / ".vhir" / "active_case"
    pointer.write_text(str(d))
    monkeypatch.setenv("VHIR_CASE_DIR", str(d))
    monkeypatch.setattr(case_manager, "_ACTIVE_CASE_FILE", pointer)
    monkeypatch.setattr(case_server, "_ACTIVE_CASE_FILE", pointer)
    return d


def _mode(path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


def _entry(n) -> dict:
    return {"audit_id": f"id-{n}", "tool": "t"}


def _ids(path) -> list[str]:
    return [json.loads(x)["audit_id"] for x in path.read_text().splitlines()]


# --- files replaced whole ---------------------------------------------------

REPLACED = {
    "todos.json": lambda case: case_manager._atomic_write(case / "todos.json", "[]"),
    "reports/r.md": lambda case: report_server._atomic_write(
        case / "reports" / "r.md", "# R\n"
    ),
    hi.OPS: lambda case: hi.replace_document(case, hi.OPS, {"ops": {}}),
}


@pytest.mark.parametrize("name", REPLACED)
def test_a_new_file_written_whole_is_0640(case, umask, name):
    REPLACED[name](case)
    assert _mode(case / name) == 0o640


@pytest.mark.parametrize(
    "before, after", [(0o600, 0o640), (0o664, 0o664), (0o644, 0o644)]
)
@pytest.mark.parametrize("name", REPLACED)
def test_a_replaced_file_keeps_a_mode_its_group_can_read(
    case, umask, name, before, after
):
    (case / name).write_text("old")
    (case / name).chmod(before)
    REPLACED[name](case)
    assert (case / name).read_text() != "old"
    assert _mode(case / name) == after


def test_a_link_replaced_takes_nothing_from_what_it_points_to(case, umask):
    target = case / "elsewhere.md"
    target.write_text("kept")
    target.chmod(0o666)
    (case / "reports" / "r.md").symlink_to(target)
    report_server._atomic_write(case / "reports" / "r.md", "# R\n")
    assert _mode(case / "reports" / "r.md") == 0o640
    assert target.read_text() == "kept"


def test_protected_case_files_still_end_read_only(case, umask):
    for write in (case_manager._protected_write, report_server._protected_write):
        for content in ("[]", "[1]"):  # new, then replaced
            write(case / "findings.json", content)
            assert _mode(case / "findings.json") == 0o444
        (case / "findings.json").unlink()


# --- files made, then appended to -------------------------------------------


def _audit(case):
    assert AuditWriter("t-mcp")._append(_entry(1), case / "audit") is None
    return [case / "audit" / "t-mcp.jsonl"]


def _forensic_action(case):
    m = case_manager.CaseManager()
    m._require_active_case = lambda: case
    assert m.record_action("note")["status"] == "recorded"
    return [case / "actions.jsonl"]


def _case_action(case):
    tool = case_server.create_server()._tool_manager._tools["record_action"].fn
    result = tool(description="note")
    assert "recorded" in str(result), result
    return [case / "actions.jsonl"]


def _host_files(case):
    hi.ensure_host_files(case)
    return [case / n for n in hi.HOST_FILES]


def _reference(case):
    reference.record(
        AuditWriter("sift-gateway"), "opencti-mcp", SimpleNamespace(server_version="1"),
        "lookup_ioc", {"ioc": "x"}, [SimpleNamespace(text="{}")], "tester", str(case),
    )  # fmt: skip
    return list((case / "extractions").glob("*/response.json"))


def _saved_output(case):
    response: dict = {}
    executor._save_output(
        ["echo"], b"out", b"err", str(case / "extractions"), response, str(case)
    )
    return [Path(response["output_file"]), Path(response["stderr_file"])]


def _streamed_output(case):
    path = case / "extractions" / "run_stdout.txt"
    sink = executor._Sink(path, 10, 0, 1000)
    assert sink.write(b"out")
    sink.close()
    return [path]


MADE = {
    f.__name__.strip("_"): f
    for f in (
        _audit, _forensic_action, _case_action, _host_files, _reference, _saved_output,
        _streamed_output,
    )
}  # fmt: skip


@pytest.mark.parametrize("name", MADE)
def test_a_file_made_in_the_case_is_0640(case, umask, name):
    paths = MADE[name](case)
    assert paths and {p.name: _mode(p) for p in paths} == {p.name: 0o640 for p in paths}


def test_the_case_lock_stays_open_to_every_user(case, umask):
    hi.ensure_host_files(case)
    assert _mode(case / hi.CASE_LOCK) == 0o666


@pytest.mark.parametrize("name", ["audit", "forensic_action", "case_action"])
@pytest.mark.parametrize("mode", [0o600, 0o664])
def test_an_existing_file_is_appended_to_with_its_mode_left(case, umask, name, mode):
    paths = {"audit": case / "audit" / "t-mcp.jsonl"}
    path = paths.get(name, case / "actions.jsonl")
    path.write_text('{"first": 1}\n')
    path.chmod(mode)
    MADE[name](case)
    lines = path.read_text().splitlines()
    assert json.loads(lines[0]) == {"first": 1} and len(lines) == 2
    assert _mode(path) == mode


def test_existing_host_files_keep_their_mode(case, umask):
    path = case / hi.OBSERVATIONS
    path.write_text("")
    path.chmod(0o600)
    hi.ensure_host_files(case)
    assert _mode(path) == 0o600


def test_a_file_another_process_makes_in_between_loses_no_entry(case, monkeypatch):
    path = case / "audit" / "t-mcp.jsonl"
    real = os.open

    def made_first(p, flags, *a, **kw):
        if Path(p) == path and flags & os.O_EXCL:
            path.write_text(json.dumps(_entry("other")) + "\n")
            path.chmod(0o660)
        return real(p, flags, *a, **kw)

    monkeypatch.setattr(case_files.os, "open", made_first)
    assert AuditWriter("t-mcp")._append(_entry("mine"), case / "audit") is None
    monkeypatch.undo()
    assert _ids(path) == ["id-other", "id-mine"]
    assert _mode(path) == 0o660


def test_writers_that_start_together_lose_no_entry(case, umask):
    writer, start = AuditWriter("t-mcp"), threading.Barrier(8)
    failed: list = []

    def write(n):
        start.wait(10)
        failed.append(writer._append(_entry(n), case / "audit"))

    threads = [threading.Thread(target=write, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(20)
    assert failed == [None] * 8
    path = case / "audit" / "t-mcp.jsonl"
    assert sorted(_ids(path)) == sorted(f"id-{n}" for n in range(8))
    assert _mode(path) == 0o640


# --- the client's hooks -----------------------------------------------------


def _hook(case, script, event, command, *args, transcript=""):
    home = Path(os.environ["HOME"])
    env = {k: v for k, v in os.environ.items() if not k.startswith("VHIR_")}
    env.update(VHIR_EXAMINER="tester", VHIR_CASES_DIR=str(case.parent))
    payload = {
        "hook_event_name": event, "session_id": "s1", "tool_use_id": "t1",
        "cwd": str(case), "tool_name": "Bash", "tool_input": {"command": command},
        "tool_response": "ok", "transcript_path": str(transcript),
    }  # fmt: skip
    return subprocess.run(
        ["bash", str(HOOKS / script), *args], input=json.dumps(payload), cwd=home,
        capture_output=True, text=True, env=env, timeout=30,
    )  # fmt: skip


def _audit_hook(case):
    _hook(case, "forensic-audit.sh", "PostToolUse", "ls")


def _guard(case):
    (case / "findings.json").write_text("[]\n")
    r = _hook(case, "case-data-guard.sh", "PreToolUse", f"rm {case}/findings.json")
    assert r.returncode == 2, r.stderr


def _stdin_capture(case):
    call = {"type": "function_call", "name": "write_stdin", "call_id": "c1",
            "arguments": json.dumps({"chars": "exit\n"})}  # fmt: skip
    t = Path(os.environ["HOME"]) / "rollout.jsonl"
    t.write_text(json.dumps({"type": "response_item", "payload": call}) + "\n")
    _hook(case, "codex-stdin-capture.sh", "Stop", "", transcript=t)


HOOK_WRITERS = {"audit": _audit_hook, "guard": _guard, "stdin-capture": _stdin_capture}


@pytest.mark.parametrize("hook", HOOK_WRITERS)
def test_a_hook_makes_the_audit_file_0640(case, umask, hook):
    HOOK_WRITERS[hook](case)
    path = case / "audit" / "claude-code.jsonl"
    assert len(path.read_text().splitlines()) == 1
    assert _mode(path) == 0o640


@pytest.mark.parametrize("hook", HOOK_WRITERS)
def test_a_hook_leaves_the_mode_of_an_existing_audit_file(case, umask, hook):
    path = case / "audit" / "claude-code.jsonl"
    path.write_text("{}\n")
    path.chmod(0o600)
    HOOK_WRITERS[hook](case)
    assert len(path.read_text().splitlines()) == 2
    assert _mode(path) == 0o600


def test_the_audit_hooks_log_outside_a_case_stays_0600(case, umask):
    (Path(os.environ["HOME"]) / ".vhir" / "active_case").unlink()
    _audit_hook(case)
    log = Path(os.environ["HOME"]) / ".vhir" / "logs" / "no-case-audit.jsonl"
    assert _mode(log) == 0o600
