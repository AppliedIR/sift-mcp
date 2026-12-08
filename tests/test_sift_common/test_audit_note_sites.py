"""Every reply that wasn't recorded says why, in the same words everywhere.

A call whose audit entry wasn't written used to answer "Audit write failed —
action not recorded" whatever the cause: no case at all, a case moved away,
or a real write failure. The AI read a missing case as a failure and stopped.
Now each call's entry has one outcome (recorded, no case, case gone, write
failed) and every site answers it through the same table: no case under
`audit`, the other two under `warning`, after any warning already there.

Each site runs in-process on a scratch case under a scratch HOME, with the
writer's outcome fixed for the site's own entry, so every outcome reaches
every site whatever the case on disk.
"""

from __future__ import annotations

import asyncio
import inspect
import itertools
import json
import re
import sys
from pathlib import Path

import case_mcp.server as cms
import forensic_mcp.case.manager as fmanager
import pytest
import report_mcp.server as rms
from sift_common import audit as audit_mod
from sift_common.audit import AuditWriter

NO_CASE = (
    "not recorded: no case was active, not a failure, but this reply can never be "
    "cited; ask the examiner to activate a case, then run the call again if it "
    "changed nothing."
)
RAN = (
    "The call itself ran, but this reply is the only record that it did, and it has "
    'no audit_id. Stop and tell the examiner, as "When a tool or the harness fails" '
    "in your instructions says; calling it again repeats the call and "
)
RAN_SAVED = (
    "The call itself ran, but its audit entry may not have been saved, and this "
    'reply has no audit_id. Stop and tell the examiner, as "When a tool or the '
    'harness fails" in your instructions says; calling it again repeats the call '
    "and "
)
GONE_PATH = "/cases/moved-away"
GONE = (
    f"not recorded: {GONE_PATH} is no longer a case (no CASE.yaml). {RAN}isn't recorded "
    "either."
)
REASON = "[Errno 28] No space left on device"
FAILED = f"Audit write failed — not recorded: {REASON}. {RAN_SAVED}fails the same way."
OUTCOMES = ("recorded", "no_case", "case_gone", "write_failed")
DETAIL = {"case_gone": GONE_PATH, "write_failed": REASON}
OWN = "sift-tester-20261027-001"
FINDING = {
    "title": "Mimikatz run on wkstn05",
    "observation": "Prefetch shows MIMIKATZ.EXE run at 14:32",
    "interpretation": "Credential dumping",
    "confidence": "MEDIUM",
    "confidence_justification": "One artifact",
    "type": "finding",
    "audit_ids": [OWN],
    "event_timestamp": "2026-10-01T14:32:00Z",
    "challenged": {"outcome": "not_challenged", "reason": "no skeptic in this test"},
}
SHELL = [
    {"command": f"grep -i mimikatz run{n}.log", "purpose": "find it",
     "output_excerpt": f"MIMIKATZ.EXE line {n}"}
    for n in range(3)
]  # fmt: skip


_N = itertools.count()


@pytest.fixture
def case(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".vhir").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("VHIR_EXAMINER", "tester")
    monkeypatch.setenv("VHIR_CASES_DIR", str(tmp_path / "cases"))
    for var in ("VHIR_CASE_DIR", "VHIR_AUDIT_DIR", "VHIR_ACTIVE_CASE"):
        monkeypatch.delenv(var, raising=False)
    pointer = home / ".vhir" / "active_case"
    for module in (fmanager, cms, rms):
        monkeypatch.setattr(module, "_ACTIVE_CASE_FILE", pointer)
    case = tmp_path / "cases" / "case-a"
    (case / "audit").mkdir(parents=True)
    (case / "evidence").mkdir()
    (case / "CASE.yaml").write_text("case_id: case-a\nname: case-a\nstatus: open\n")
    (case / "evidence.json").write_text('{"files": []}')
    (case / "audit" / "sift-mcp.jsonl").write_text(
        json.dumps({"audit_id": OWN, "tool": "run_command", "source": "mcp_server"})
        + "\n"
    )
    (case / "evidence" / "disk.bin").write_bytes(b"evidence")
    (home / ".vhir" / "gateway.yaml").write_text("gateway:\n  port: 4508\n")
    pointer.write_text(str(case))
    monkeypatch.setattr("webbrowser.open", lambda *a, **k: True)
    return case


def _fix(monkeypatch, kind: str, tools: set[str] | None = None) -> list[str]:
    """The writer's outcome is `kind` for these tools' entries (every tool's
    when none named), recorded for the rest. Returns the tools it answered."""
    asked: list[str] = []

    def record(self, tool, *args, **kwargs):
        asked.append(tool)
        if tools is not None and tool not in tools or kind == "recorded":
            return audit_mod.AuditOutcome(audit_id=f"{tool}-stub-001")
        return audit_mod.AuditOutcome(kind=kind, detail=DETAIL.get(kind, ""))

    monkeypatch.setattr(AuditWriter, "record", record, raising=False)
    return asked


def _call(server, tool: str, /, **args):
    out = server._tool_manager._tools[tool].fn(**args)
    return asyncio.run(out) if inspect.iscoroutine(out) else out


def _case_mcp(name, **args):
    return lambda case: _call(cms.create_server(), name, **args)


def _forensic(name, **args):
    from forensic_mcp.server import create_server

    return lambda case: _call(create_server(), name, **args)


def _report(name, **args):
    return lambda case: _call(rms.create_server(), name, **args)


def _sift(name, **args):
    from sift_mcp.server import create_server

    return lambda case: _call(create_server(), name, **args)


def _todo(name, **args):
    def run(case):
        from forensic_mcp.server import create_server

        server = create_server()
        todo = _call(server, "add_todo", description="check the prefetch")
        return _call(server, name, todo_id=todo["todo_id"], **args)

    return run


def _bundle(case):
    server = cms.create_server()
    (case / "bundle.json").write_text(json.dumps(_call(server, "export_bundle")))
    return _call(server, "import_bundle", bundle_path=str(case / "bundle.json"))


def _run_raising(exc):
    def run(case, monkeypatch):
        import sift_mcp.tools.generic as generic

        def boom(*a, **k):
            raise exc

        monkeypatch.setattr(generic, "run_command", boom)
        from sift_mcp.server import create_server

        return _call(create_server(), "run_command", command=["echo", "x"], purpose="t")

    return run


def _wrapped(module: str, cls: str, mcp: str, result: dict):
    def run(case):
        import importlib

        server = object.__new__(getattr(importlib.import_module(module), cls))
        server._audit = AuditWriter(mcp)
        return server._wrap_response("search", {"q": "x"}, dict(result))

    return run


def _register(case):
    disk = case / "evidence" / f"disk-{next(_N)}.bin"  # each call a new file
    disk.write_bytes(b"evidence")
    return _call(cms.create_server(), "evidence_register", path=str(disk))


def _sift_error():
    from sift_mcp.exceptions import SiftError

    return SiftError("blocked")


# (site, the tool its entry names, how to call it)
SITES = [
    ("case_init", "case_init", lambda case: _call(
        cms.create_server(), "case_init", name="new case", case_id=f"case-{next(_N)}",
        cases_dir=str(case.parent), share_wintools=False)),
    ("case_activate", "case_activate", _case_mcp("case_activate", case_id="case-a")),
    ("evidence_register", "evidence_register", _register),
    ("export_bundle", "export_bundle", _case_mcp("export_bundle")),
    ("import_bundle", "import_bundle", _bundle),
    ("record_action", "record_action", _case_mcp("record_action", description="noted")),
    ("log_reasoning", "log_reasoning", _case_mcp("log_reasoning", text="why")),
    ("log_external_action", "log_external_action", _case_mcp(
        "log_external_action", command="ls", output_summary="a b", purpose="look")),
    ("backup_case", "backup_case", lambda case: _call(
        cms.create_server(), "backup_case", destination=str(case.parent.parent / "bk"),
        purpose="before the change")),
    ("open_case_dashboard", "open_case_dashboard", _case_mcp("open_case_dashboard")),
    ("prepare_host_list", "prepare_host_list", _case_mcp("prepare_host_list", text="WKSTN05\n")),
    ("record_finding", "record_finding", _forensic("record_finding", finding=FINDING)),
    ("supporting_command", "supporting_command", _forensic(
        "record_finding", finding=FINDING, supporting_commands=SHELL[:1])),
    ("record_timeline_event", "record_timeline_event", _forensic(
        "record_timeline_event", event={"timestamp": "2026-10-01T14:32:00Z",
                                        "description": "MIMIKATZ.EXE ran", "source": "Prefetch"})),
    ("add_todo", "add_todo", _forensic("add_todo", description="check the prefetch")),
    ("update_todo", "update_todo", _todo("update_todo", note="looked")),
    ("complete_todo", "complete_todo", _todo("complete_todo")),
    ("get_investigation_framework", "get_investigation_framework", lambda case: _call(
        __import__("forensic_mcp.server").server.create_server("tools"),
        "get_investigation_framework")),
    ("generate_report", "generate_report", _report("generate_report", case_id="case-a")),
    ("set_case_metadata", "set_case_metadata", _report(
        "set_case_metadata", field="client", value="Stark Research Labs")),
    ("save_report", "save_report", _report(  # no approved record: a status report
        "save_report", filename="r.md", content="# Report\n", profile="status")),
    ("get_tool_help", "get_tool_help", _sift("get_tool_help", tool_name="PECmd")),
    ("suggest_tools", "suggest_tools", _sift("suggest_tools", artifact_type="prefetch")),
    ("run_command", "run_command", _sift(
        "run_command", command=[sys.executable, "-c", "print('ran')"], purpose="t")),
    ("run_command SiftError", "run_command", None),
    ("run_command OSError", "run_command", None),
    ("run_command other error", "run_command", None),
    ("opencti", "search", _wrapped("opencti_mcp.server", "OpenCTIMCPServer", "opencti-mcp",
                                   {"results": []})),
    ("windows-triage", "search", _wrapped("windows_triage.server", "WindowsTriageServer",
                                          "windows-triage-mcp", {"verdict": "UNKNOWN"})),
]  # fmt: skip
RAISING = {
    "run_command SiftError": _sift_error,
    "run_command OSError": lambda: OSError("disk gone"),
    "run_command other error": lambda: KeyError("x"),
}


def _site(name, case, monkeypatch):
    run = dict((s, r) for s, _, r in SITES)[name]
    if name in RAISING:
        return _run_raising(RAISING[name]())(case, monkeypatch)
    return run(case)


def _own_fields(reply: dict) -> set[str]:
    return set(reply) - {"audit", "warning", "audit_id"}


@pytest.mark.parametrize("kind", OUTCOMES)
@pytest.mark.parametrize("site", [s for s, _, _ in SITES])
def test_each_site_answers_each_outcome_from_the_table(site, kind, case, monkeypatch):
    tool = next(t for s, t, _ in SITES if s == site)
    _fix(monkeypatch, "recorded")
    control = _site(site, case, monkeypatch)
    assert site in RAISING or "error" not in control, control
    asked = _fix(monkeypatch, kind, {tool})
    reply = _site(site, case, monkeypatch)
    warning = reply.get("warning") or ""
    if kind == "recorded":
        assert "audit" not in reply and "not recorded" not in warning, reply
    elif kind == "no_case":
        assert reply.get("audit") == NO_CASE and "not recorded" not in warning, reply
    else:
        text = GONE if kind == "case_gone" else FAILED
        assert "audit" not in reply and warning.endswith(text), reply
        assert warning.count("not recorded") == 1, reply
    assert tool in asked
    assert _own_fields(reply) == _own_fields(control)


def test_an_earlier_warning_is_kept_and_the_note_follows_it(case, monkeypatch):
    _fix(monkeypatch, "write_failed", {"search"})
    cti = _wrapped("opencti_mcp.server", "OpenCTIMCPServer", "opencti-mcp",
                   {"results": [], "warning": "index is stale"})(case)  # fmt: skip
    assert cti["warning"] == f"index is stale | {FAILED}"
    _fix(monkeypatch, "write_failed", {"record_finding"})
    finding = {**FINDING, "challenged": {"outcome": "stands"}}  # malformed: warned
    reply = _forensic("record_finding", finding=finding)(case)
    assert reply["status"] == "STAGED", reply
    earlier, _, note = reply["warning"].rpartition(" | ")
    assert earlier and "not recorded" not in earlier and note == FAILED, reply


def test_three_shell_entries_lost_with_their_case_give_one_note(case, monkeypatch):
    (case / "audit" / "forensic-mcp.jsonl").mkdir()  # lost on disk too
    _fix(monkeypatch, "case_gone")
    reply = _forensic("record_finding", finding=FINDING, supporting_commands=SHELL)(
        case
    )
    assert reply["status"] == "STAGED", reply
    assert reply["warning"].count(GONE) == 1, reply["warning"]
    assert reply["warning"].count("not recorded") == 1, reply


@pytest.mark.parametrize("kind", ["case_gone", "write_failed"])
def test_a_rejected_finding_carries_no_audit_note(kind, case, monkeypatch):
    # its entries fail on disk too, whatever the writer is asked
    (case / "audit" / "forensic-mcp.jsonl").mkdir()
    _fix(monkeypatch, kind)
    unquotable = [{"source": "Prefetch", "extraction": "PECmd -d .", "content": ""}]
    reply = _forensic(
        "record_finding",
        finding=FINDING,
        supporting_commands=SHELL,
        artifacts=unquotable,
    )(case)
    assert reply["status"] == "REJECTED", reply
    text = json.dumps(reply, ensure_ascii=False)
    for said in ("not recorded", "Audit write failed", "The call itself ran"):
        assert said not in text, reply


# --- what each note tells the AI ------------------------------------------

# A note gives what wasn't recorded, what to do in plain words and where to
# look, never a written call: a call written out goes stale when it changes.
# The same test as opensearch-mcp's test_reply_notes.
WRITTEN = re.compile(r"\w\s*:?=|\w\(|<\w[^>]*>|[\w.]+:[^\s,;)']|\"\w+\"\s*:")
ROOT = Path(__file__).resolve().parents[2]
SECTION = "When a tool or the harness fails"
# The longest no_case may be as a reply's "audit" field: the case summary at
# its hosts edge (opensearch-mcp's test_reply_fits) was measured with this one
NO_CASE_FIELD = 182
TOOL = re.compile(r"\b[a-z]+(?:_[a-z]+)+\b")  # a tool's name, e.g. case_status
ENDS = {
    "case_gone": RAN + "isn't recorded either.",
    "write_failed": RAN_SAVED + "fails the same way.",
}


@pytest.mark.parametrize("kind", ["no_case", "case_gone", "write_failed"])
def test_each_note_says_what_to_do_and_where_with_no_written_call(kind):
    said = audit_mod.AuditOutcome(kind, detail=DETAIL.get(kind, "")).note({})
    text = said.get("audit") or said["warning"]
    words = text.replace(DETAIL.get(kind, ""), "")  # the cause's own words aside
    assert not WRITTEN.findall(words), (WRITTEN.findall(words), text)
    assert "not recorded" in text and "this reply" in text, text
    if kind == "no_case":  # not a failure, never citable: activate, then run it again
        assert "not a failure" in text and "can never be cited" in text, text
        assert "activate a case, then run the call again if it changed nothing" in text
        assert not TOOL.findall(text), text  # an install may have none of the tools
        assert ". " not in text and len(json.dumps(said)) - 2 <= NO_CASE_FIELD, said
    else:  # a failure: stop, as the section that owns that advice says, and no more
        assert text.endswith(ENDS[kind]), text
        if kind == "write_failed":  # the entry may be in the file, whole or in part
            assert "only record" not in text and "may not have been saved" in text, text
        for rules in ("AGENTS.md", "claude-code/lite/CLAUDE.md"):
            assert f"\n## {SECTION}\n" in (ROOT / rules).read_text(), rules


def test_a_lite_install_with_no_case_is_told_no_tool_by_name(tmp_path, monkeypatch):
    # A lite install has no case-mcp: its VHIR_CASE_DIR is the project folder,
    # which is no case, so each of its servers answers no_case to each call
    home, project = tmp_path / "home", tmp_path / "project"
    home.mkdir()
    project.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("VHIR_CASE_DIR", str(project))
    for var in ("VHIR_AUDIT_DIR", "VHIR_ACTIVE_CASE"):
        monkeypatch.delenv(var, raising=False)
    out = AuditWriter("windows-triage-mcp").record(
        tool="check_file", params={"path": "C:\\x"}, result_summary={}
    )
    said = out.note({})
    assert out.kind == "no_case" and not TOOL.findall(said["audit"]), said
    assert said == {"audit": NO_CASE}


# A run_command whose command never started: its note says the call ran
# nothing, never that it ran and that calling it again repeats it
RAN_NOTHING = (
    "The call itself ran nothing, and this reply has no audit_id. Stop and tell the "
    'examiner, as "When a tool or the harness fails" in your instructions says; '
    "calling it again "
)
GONE_NOTHING = (
    f"not recorded: {GONE_PATH} is no longer a case (no CASE.yaml). {RAN_NOTHING}"
    "isn't recorded either."
)
FAILED_NOTHING = (
    f"Audit write failed — not recorded: {REASON}. {RAN_NOTHING}fails the same way."
)
SAYS = {
    ("case_gone", True): GONE,
    ("case_gone", False): GONE_NOTHING,
    ("write_failed", True): FAILED,
    ("write_failed", False): FAILED_NOTHING,
}


@pytest.mark.parametrize("ran", [True, False], ids=["ran", "ran nothing"])
@pytest.mark.parametrize("kind", ["case_gone", "write_failed"])
def test_a_note_says_whether_its_call_ran(kind, ran):
    said = audit_mod.AuditOutcome(kind, detail=DETAIL[kind]).note({}, ran=ran)
    assert said == {"warning": SAYS[kind, ran]}, said


def _no_time(case, monkeypatch):
    """Its time limit leaves no time to run: the executor never starts it."""
    import sift_mcp.tools.generic as generic
    from sift_mcp.executor import execute
    from sift_mcp.server import create_server

    def none_left(command, **kwargs):
        return execute(command, timeout=0)

    monkeypatch.setattr(generic, "run_command", none_left)
    return _call(create_server(), "run_command", command=["echo", "x"], purpose="t")


def _below_zero(case, monkeypatch):
    """Its own time limit is below zero: nothing stubbed but the writer, the
    real run in the case reaches the executor, which never starts it."""
    from sift_mcp.server import create_server

    return _call(
        create_server(), "run_command", command=["echo", "x"], purpose="t", timeout=-1
    )


def _queue_full(case, monkeypatch):
    """The queue is full: it is never queued."""
    from sift_mcp.runs import Runs
    from sift_mcp.server import create_server

    monkeypatch.setattr(Runs, "full", lambda self: True)
    return _call(create_server(), "run_command", command=["echo", "x"], purpose="t")


@pytest.mark.parametrize("kind", ["case_gone", "write_failed"])
@pytest.mark.parametrize(
    "start", [_no_time, _below_zero, _queue_full], ids=["no time", "below zero", "full"]
)
def test_a_run_that_never_started_says_its_call_ran_nothing(
    start, kind, case, monkeypatch
):
    _fix(monkeypatch, kind, {"run_command"})
    reply = start(case, monkeypatch)
    warning = reply.get("warning") or ""
    assert warning.endswith(SAYS[kind, False]), reply
    assert "The call itself ran," not in warning, reply
    assert "repeats the call" not in warning, reply
    assert warning.count("not recorded") == 1, reply


# --- the census: the texts live in one place ------------------------------

SRC = Path(__file__).resolve().parents[2] / "packages"
NEEDLES = ("not recorded", "_NOT_RECORDED", "Audit write failed",
           "is no longer a case (no CASE.yaml)")  # fmt: skip
# Lines that say "not recorded" of something other than a call's entry
ALLOWED = {
    'report-mcp/src/report_mcp/server.py: _TEXT_ONLY = "Found in text, not recorded"',
    "sift-common/src/sift_common/file_identity.py:"
    ' logger.warning("%s (%s) was not recorded", tool, job_id)',
    "sift-common/src/sift_common/file_identity.py:"
    ' logger.warning("hash_started (%s) was not recorded", job_id)',
    "sift-common/src/sift_common/host_gate.py: if not recorded:",
    'sift-common/src/sift_common/provenance.py: and not recorded.startswith("pending:")',
    'sift-common/src/sift_common/provenance.py: return _broken("no-recorded-origin",'
    " f\"{real} (SHA-256 {sha or 'not recorded'}) \"",
    "sift-common/src/sift_common/provenance.py:"
    " f\"{ref['source_version'] or 'version not recorded'}, op {op}\")  # fmt: skip",
    "sift-gateway/src/sift_gateway/reference.py: except Exception as e:"
    "  # noqa: BLE001 -- an unreadable case: answered, not recorded",
    "sift-gateway/src/sift_gateway/reference.py:"
    ' logger.warning("reference call %s not recorded: %s", tool, e)',
    "sift-gateway/src/sift_gateway/server.py:"
    ' "%d pending %s hashes not recorded: no active case",',
    "sift-gateway/src/sift_gateway/server.py:"
    ' logger.error("Pending %s hashes not recorded: %s", backend_name, exc)',
}


def _census() -> list[str]:
    hits = []
    for path in sorted(SRC.glob("*/src/**/*.py")):
        if path.name == "audit.py" and path.parent.name == "sift_common":
            continue  # the table's own module
        for line in path.read_text(encoding="utf-8").splitlines():
            if any(t in line for t in NEEDLES):
                hits.append(f"{path.relative_to(SRC)}: {line.strip()}")
    return [h for h in hits if h not in ALLOWED]


def test_no_site_writes_an_audit_outcome_text_of_its_own():
    assert _census() == []
