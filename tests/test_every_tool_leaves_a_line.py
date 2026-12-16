"""Every tool of forensic-mcp, case-mcp, report-mcp and sift-mcp leaves a
line: one in the case audit (the server's AuditWriter: audit.record or
audit.log), or, for a read that records nothing in the case, one in
~/.vhir/logs/lookups.jsonl naming the case (sift-common's log_lookup,
through the server's _lookup). A line with no case is in
~/.vhir/logs/no-case-audit.jsonl, but a reference lookup's (lookups.jsonl). vhir's audit summary matches the AI client's
line for a call to one of those; a tool with neither would read as a call
that never reached its server.

The tools come from each server's own registry, not a list: a tool added
without either line fails here. The servers not walked:
- opencti-mcp, windows-triage-mcp and forensic-rag-mcp register their tools
  through one call_tool dispatcher, not a function per tool; that dispatcher
  writes the case line for every call (opencti_mcp/server.py _wrap_response,
  windows_triage/server.py and rag_mcp/server.py audit.record).
- sift-gateway has no tools of its own: it serves the backends' tools.
- opensearch-mcp and wintools-mcp are in other repositories.

A read tool's lookup line is also checked by calling it in a case of the
test's own, with a reply that is the read's own (not an error), naming the
case the server's own audit lines go to.

A call that can't be recorded in a case (no case, a case gone, a failed
write) leaves exactly one line in the no-case log (case null), with that kind
and, when it was refused, the reason: every tool of forensic-mcp, case-mcp
and report-mcp is called with no case. So does a call naming a case that
doesn't exist, active case or not (kind case_gone, and the case active then,
which vhir's summary of that case counts as not recorded).
"""

from __future__ import annotations

import ast
import asyncio
import inspect
import json
import os
import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest

AUDIT_CALLS = {"record", "log"}  # AuditWriter's, on the server's `audit`
LOOKUP_CALLS = {"_lookup", "log_lookup"}


def _servers():
    from case_mcp.server import create_server as case_server
    from forensic_mcp.server import create_server as forensic_server
    from report_mcp.server import create_server as report_server
    from sift_mcp.server import create_server as sift_server

    return {
        "forensic-mcp": forensic_server(reference_mode="tools"),  # every tool
        "case-mcp": case_server(),
        "report-mcp": report_server(),
        "sift-mcp": sift_server(),
    }


def _tools():
    return [
        pytest.param(server, tool, id=f"{name}:{tool.name}")
        for name, server in _servers().items()
        for tool in server._tool_manager.list_tools()
    ]


def _leaves_a_line(fn) -> bool:
    """Whether the tool's own code calls the server's audit writer or its
    lookup logger."""
    tree = ast.parse(textwrap.dedent(inspect.getsource(inspect.unwrap(fn))))
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        if isinstance(f, ast.Name) and f.id in LOOKUP_CALLS:
            return True
        if (
            isinstance(f, ast.Attribute)
            and f.attr in AUDIT_CALLS
            and isinstance(f.value, ast.Name)
            and f.value.id == "audit"
        ):
            return True
    return False


@pytest.mark.parametrize(("server", "tool"), _tools())
def test_every_tool_writes_a_case_line_or_a_lookup_line(server, tool):
    assert _leaves_a_line(tool.fn), (
        f"{tool.name} writes neither a case audit line nor a lookup line"
    )


def test_the_walk_sees_every_server_s_tools():
    """A registry this test can't read would pass every tool vacuously."""
    seen = {n: {t.name for t in s._tool_manager.list_tools()}
            for n, s in _servers().items()}  # fmt: skip
    assert {"get_findings", "add_todo", "get_rules"} <= seen["forensic-mcp"]
    assert {"case_status", "case_init", "audit_summary"} <= seen["case-mcp"]
    assert {"get_case_metadata", "save_report"} <= seen["report-mcp"]
    assert {"run_command", "get_sift_run", "list_available_tools"} <= seen["sift-mcp"]


# The reads that record nothing in the case, called with their defaults
READS = [
    ("forensic-mcp", "get_findings"),
    ("forensic-mcp", "get_timeline"),
    ("forensic-mcp", "get_actions"),
    ("forensic-mcp", "list_todos"),
    ("case-mcp", "case_list"),
    ("case-mcp", "case_status"),
    ("case-mcp", "evidence_list"),
    ("case-mcp", "evidence_verify"),
    ("case-mcp", "audit_summary"),
    ("report-mcp", "get_case_metadata"),
    ("report-mcp", "list_profiles"),
    ("report-mcp", "list_reports"),
]
# Those that read a case's data: with no case, their line is a no-case line
CASE_READS = {t for _, t in READS} - {"case_list", "list_profiles"}


def _new_case(cases: Path, name: str) -> Path:
    from vhir_cli.main import _case_init_data

    _case_init_data(name, "tester", cases_dir=cases, case_id=name)
    return cases / name


@pytest.fixture
def cases(tmp_path, monkeypatch):
    """Two real cases. The active-case pointer is the suite's (the servers
    read it under the suite's HOME, fixed when they're imported) and names
    INC-7; VHIR_CASE_DIR is unset, or names INC-8 (`differ`)."""
    root = tmp_path / "cases"
    root.mkdir()
    seven, eight = _new_case(root, "INC-7"), _new_case(root, "INC-8")
    pointer = Path.home() / ".vhir" / "active_case"
    pointer.parent.mkdir(parents=True, exist_ok=True)
    pointer.write_text(str(seven) + "\n")  # the suite's conftest removes it
    monkeypatch.setenv("VHIR_CASES_DIR", str(root))
    monkeypatch.setenv("VHIR_EXAMINER", "tester")
    monkeypatch.delenv("VHIR_CASE_DIR", raising=False)
    monkeypatch.delenv("VHIR_AUDIT_DIR", raising=False)
    return seven, eight


LOGS = {"lookups": "lookups.jsonl", "no-case": "no-case-audit.jsonl"}


def _lookups_after(call):
    """The lines `call` adds to ~/.vhir/logs (the suite's HOME's), from
    both logs, each with "_in": the log it is in, and "_tool": its tool,
    which is "lookup" in lookups.jsonl and "tool" in the no-case log."""
    logs = {k: Path.home() / ".vhir" / "logs" / v for k, v in LOGS.items()}
    before = {k: len(p.read_text().splitlines()) if p.exists() else 0
              for k, p in logs.items()}  # fmt: skip
    reply = call()
    lines = [
        json.loads(x) | {"_in": k}
        for k, p in logs.items()
        if p.exists()
        for x in p.read_text().splitlines()[before[k] :]
    ]
    for e in lines:
        key, other = ("lookup", "tool") if e["_in"] == "lookups" else ("tool", "lookup")
        assert other not in e, e
        e["_tool"] = e[key]
    return reply, lines


def _errored(reply) -> bool:
    if isinstance(reply, dict):
        return "error" in reply
    return isinstance(reply, list) and any(
        isinstance(x, dict) and "error" in x for x in reply
    )


@pytest.mark.parametrize("differ", [False, True], ids=["one case", "env differs"])
@pytest.mark.parametrize(("server", "name"), READS, ids=[f"{s}:{t}" for s, t in READS])
def test_a_read_writes_its_lookup_line_naming_its_servers_case(
    cases, monkeypatch, server, name, differ
):
    """With VHIR_CASE_DIR naming another case than the pointer, each server's
    tools act on the pointer's case (INC-7), and its audit lines and lookup
    lines name that same case: one resolver per server."""
    seven, eight = cases
    if differ:
        monkeypatch.setenv("VHIR_CASE_DIR", str(eight))
    s = _servers()[server]
    tool = {t.name: t for t in s._tool_manager.list_tools()}[name]
    reply, lines = _lookups_after(tool.fn)
    assert not _errored(reply), reply  # the read itself, not its error path
    assert Path(s._audit.resolve().path).name == "INC-7"
    assert [(e["source"], e["_tool"], e["case"], e["_in"]) for e in lines] == [
        (server, name, "INC-7", "lookups")
    ], lines


def _audit_lines(case: Path, server: str) -> list[dict]:
    log = case / "audit" / f"{server}.jsonl"
    return [json.loads(x) for x in log.read_text().splitlines()] if log.exists() else []


def _client_set(case: Path) -> bool:
    import yaml

    return yaml.safe_load((case / "CASE.yaml").read_text()).get("client") == "probe-7"


def _report_saved(case: Path) -> bool:
    return (case / "reports" / "probe-7.md").is_file()


# report-mcp's tools that change a case: the call, the module function its
# change is written through, and what the change leaves in the case
CHANGES = {
    "set_case_metadata": (
        {"field": "client", "value": "probe-7"}, "update_case_meta", _client_set
    ),
    "save_report": (
        {"filename": "probe-7.md", "content": "# Status\n\nNo findings yet.\n",
         "profile": "status"},
        "_atomic_write", _report_saved,
    ),
}  # fmt: skip


@pytest.mark.parametrize(
    "how", ["one case", "env differs", "switched mid-call"]
)  # fmt: skip
@pytest.mark.parametrize("name", list(CHANGES))
def test_report_mcp_records_a_change_in_the_case_it_changed(
    cases, monkeypatch, name, how
):
    """A change goes to the pointer's case (INC-7) and so does its audit line,
    never to the case VHIR_CASE_DIR names, nor to the case the pointer names
    after the change was written (a case switched while the call runs): the
    line names the case the tool acted on, not the one active when it ends."""
    import report_mcp.server as rs

    seven, eight = cases
    if how == "env differs":
        monkeypatch.setenv("VHIR_CASE_DIR", str(eight))
    args, writer, left = CHANGES[name]
    if how == "switched mid-call":
        real = getattr(rs, writer)

        def then_switch(*a, **k):
            out = real(*a, **k)
            (Path.home() / ".vhir" / "active_case").write_text(str(eight) + "\n")
            return out

        monkeypatch.setattr(rs, writer, then_switch)
    s = _servers()["report-mcp"]
    tool = {t.name: t for t in s._tool_manager.list_tools()}[name]
    reply = tool.fn(**args)
    assert not _errored(reply), reply
    assert left(seven) and not left(eight)
    assert [e["tool"] for e in _audit_lines(seven, "report-mcp")] == [name]
    assert _audit_lines(eight, "report-mcp") == []


def test_a_report_made_from_a_named_case_is_recorded_in_that_case(cases):
    """generate_report(case_id=INC-8) with INC-7 active: the report is INC-8's,
    and so is its audit line."""
    seven, eight = cases
    s = _servers()["report-mcp"]
    tool = {t.name: t for t in s._tool_manager.list_tools()}["generate_report"]
    reply = tool.fn(case_id="INC-8")
    assert not _errored(reply), reply
    assert [e["tool"] for e in _audit_lines(eight, "report-mcp")] == ["generate_report"]
    assert _audit_lines(seven, "report-mcp") == []


def _registered(case: Path) -> bool:
    reg = case / "evidence.json"
    return reg.exists() and "probe-7.raw" in reg.read_text()


@pytest.mark.parametrize("how", ["one case", "switched mid-call"])
def test_evidence_register_records_in_the_case_it_registered_in(
    cases, monkeypatch, how
):
    """The evidence goes to the pointer's case (INC-7) and so does the audit
    line, also when the pointer names INC-8 once the registration is written."""
    import case_mcp.server as cs

    seven, eight = cases
    evidence = seven / "evidence" / "probe-7.raw"
    evidence.parent.mkdir(exist_ok=True)
    evidence.write_bytes(b"probe-7\n")
    if how == "switched mid-call":
        real = cs.register_evidence_data

        def then_switch(*a, **k):
            out = real(*a, **k)
            (Path.home() / ".vhir" / "active_case").write_text(str(eight) + "\n")
            return out

        monkeypatch.setattr(cs, "register_evidence_data", then_switch)
    s = _servers()["case-mcp"]
    tool = {t.name: t for t in s._tool_manager.list_tools()}["evidence_register"]
    reply = tool.fn(path=str(evidence))
    assert not _errored(reply), reply
    assert _registered(seven) and not _registered(eight)
    assert [e["tool"] for e in _audit_lines(seven, "case-mcp")] == ["evidence_register"]
    assert _audit_lines(eight, "case-mcp") == []


def test_a_report_from_a_folder_that_is_no_case_leaves_a_no_case_line(cases):
    """generate_report(case_id=X), X a folder with no CASE.yaml: refused as
    case_status refuses it, and its line is in the no-case log
    (no-case-audit.jsonl, case null), naming X, with the reason; none in any
    case."""
    seven, eight = cases
    (seven.parent / "NOT-A-CASE").mkdir()
    s = _servers()["report-mcp"]
    tool = {t.name: t for t in s._tool_manager.list_tools()}["generate_report"]
    reply, lines = _lookups_after(lambda: tool.fn(case_id="NOT-A-CASE"))
    why = f"Not a Valhuntir case directory: {seven.parent / 'NOT-A-CASE'}"
    assert reply == {"error": why}, reply
    assert [(e["source"], e["_tool"], e["case"], e.get("not_recorded"),
             e["args"]["case_id"], e.get("refused"), e["_in"]) for e in lines] == [
        ("report-mcp", "generate_report", None, "case_gone", "NOT-A-CASE", why,
         "no-case")
    ], lines  # fmt: skip
    assert _audit_lines(seven, "report-mcp") == _audit_lines(eight, "report-mcp") == []


@pytest.mark.parametrize("how", ["moved away mid-call", "no CASE.yaml"])
def test_a_report_from_an_active_folder_that_is_no_case_names_it(
    cases, monkeypatch, how
):
    """generate_report() from the active case (no case_id), whose folder is
    no case when the entry is written: moved away while the report is made,
    or never a case. Its one line is in the no-case log, case_gone, and
    names that folder (not_a_case); none in any case."""
    import report_mcp.server as rs

    seven, eight = cases
    folder = seven
    if how == "moved away mid-call":
        real = rs._generate

        def then_move(*a, **k):
            out = real(*a, **k)
            shutil.move(seven, seven.parent / "INC-7-moved")
            return out

        monkeypatch.setattr(rs, "_generate", then_move)
    else:
        folder = seven.parent / "NOT-A-CASE"
        folder.mkdir()
        (Path.home() / ".vhir" / "active_case").write_text(str(folder) + "\n")
    s = _servers()["report-mcp"]
    tool = {t.name: t for t in s._tool_manager.list_tools()}["generate_report"]
    reply, lines = _lookups_after(tool.fn)
    said = [(e["_tool"], e["case"], e.get("not_recorded"), e["args"]["case_id"],
             e.get("not_a_case"), e["_in"]) for e in lines]  # fmt: skip
    assert said == [
        ("generate_report", None, "case_gone", "", str(folder), "no-case")
    ], (lines, reply)  # fmt: skip
    assert _audit_lines(eight, "report-mcp") == []


# A read per server, and a tool that records (report-mcp has none that runs
# without its case), each with its server's own resolver failing
FAILING = [
    ("forensic-mcp", "get_findings", {}),
    ("forensic-mcp", "get_investigation_framework", {}),
    ("case-mcp", "case_status", {}),
    ("case-mcp", "log_reasoning", {"text": "probe"}),
    ("case-mcp", "log_external_action",
     {"command": "probe", "output_summary": "probe", "purpose": "probe"}),
    ("report-mcp", "get_case_metadata", {}),
    ("report-mcp", "list_reports", {}),
]  # fmt: skip
RECORDERS = ("get_investigation_framework", "log_reasoning", "log_external_action")


@pytest.mark.parametrize(
    ("server", "name", "args"), FAILING, ids=[f"{s}:{t}" for s, t, _ in FAILING]
)
def test_a_failed_case_resolution_keeps_its_kind_never_the_env_case(
    cases, monkeypatch, server, name, args
):
    """The pointer holds content its server refuses ("bad/.."), and
    VHIR_CASE_DIR names INC-8: the server's resolution fails. The call's line
    is in the no-case log (case null) with the failure's kind (case_gone), a
    recording tool's reply says case_gone, and nothing names or lands in
    INC-8."""
    seven, eight = cases
    (Path.home() / ".vhir" / "active_case").write_text("bad/..\n")
    monkeypatch.setenv("VHIR_CASE_DIR", str(eight))
    s = _servers()[server]
    tool = {t.name: t for t in s._tool_manager.list_tools()}[name]
    reply, lines = _lookups_after(lambda: tool.fn(**args))
    said = [(e["source"], e["_tool"], e["case"], e.get("not_recorded"), e["_in"])
            for e in lines]  # fmt: skip
    assert said == [(server, name, None, "case_gone", "no-case")], lines
    assert s._audit.resolve().outcome == "case_gone"
    if name in RECORDERS:
        assert "not recorded: bad/.. is no longer a case" in str(reply), reply
    assert not (eight / "audit" / f"{server}.jsonl").exists()
    assert not (seven / "audit" / f"{server}.jsonl").exists()


def test_a_failed_resolution_with_an_audit_folder_set_writes_there(
    cases, monkeypatch, tmp_path
):
    """VHIR_AUDIT_DIR names where every entry goes: with the server's
    resolution failed, the entry is written there, and no no-case line."""
    seven, eight = cases
    (Path.home() / ".vhir" / "active_case").write_text("bad/..\n")
    monkeypatch.setenv("VHIR_CASE_DIR", str(eight))
    folder = tmp_path / "audit-here"
    monkeypatch.setenv("VHIR_AUDIT_DIR", str(folder))
    s = _servers()["case-mcp"]
    tool = {t.name: t for t in s._tool_manager.list_tools()}["log_reasoning"]
    reply, lines = _lookups_after(lambda: tool.fn(text="probe"))
    assert lines == []
    entries = [
        json.loads(x) for x in (folder / "case-mcp.jsonl").read_text().splitlines()
    ]
    assert [e["tool"] for e in entries] == ["log_reasoning"], reply
    assert _audit_lines(seven, "case-mcp") == _audit_lines(eight, "case-mcp") == []


# Tools that record, each made to fail writing its entry in a real case
WRITE_FAILS = [
    ("forensic-mcp", "get_investigation_framework", {}),
    ("case-mcp", "log_reasoning", {"text": "probe"}),
    ("case-mcp", "log_external_action",
     {"command": "probe", "output_summary": "probe", "purpose": "probe"}),
    ("report-mcp", "save_report", CHANGES["save_report"][0]),
]  # fmt: skip


@pytest.mark.parametrize("how", ["no audit folder", "no audit file"])
@pytest.mark.parametrize(
    ("server", "name", "args"), WRITE_FAILS, ids=[f"{s}:{t}" for s, t, _ in WRITE_FAILS]
)
def test_a_failed_write_in_a_real_case_says_write_failed(
    cases, monkeypatch, server, name, args, how
):
    """The pointer names INC-7, a real case, and VHIR_CASE_DIR INC-8; the
    entry can't be written: a file where the audit folder goes, or a folder
    where its audit file goes. The call's line is in the no-case log with
    write_failed (case null, so vhir never counts it as a lookup of INC-7)
    and INC-7 as its active case (vhir counts it as not recorded there), the
    reply says it wasn't recorded, and nothing lands in INC-8."""
    seven, eight = cases
    monkeypatch.setenv("VHIR_CASE_DIR", str(eight))
    audit = seven / "audit"
    if how == "no audit folder":
        shutil.rmtree(audit, ignore_errors=True)
        audit.write_text("")
    else:
        audit.mkdir(exist_ok=True)
        (audit / f"{server}.jsonl").unlink(missing_ok=True)
        (audit / f"{server}.jsonl").mkdir()
    s = _servers()[server]
    tool = {t.name: t for t in s._tool_manager.list_tools()}[name]
    reply, lines = _lookups_after(lambda: tool.fn(**args))
    said = [(e["source"], e["_tool"], e["case"], e.get("not_recorded"),
             e.get("active_case"), e["_in"]) for e in lines]  # fmt: skip
    assert said == [(server, name, None, "write_failed", "INC-7", "no-case")], lines
    assert "not recorded" in str(reply), reply
    assert not (eight / "audit" / f"{server}.jsonl").exists()


@pytest.fixture
def no_case(tmp_path, monkeypatch):
    """No case at all: no pointer, no VHIR_CASE_DIR, an empty cases folder."""
    root = tmp_path / "cases"
    root.mkdir()
    (Path.home() / ".vhir" / "active_case").unlink(missing_ok=True)
    monkeypatch.setenv("VHIR_CASES_DIR", str(root))
    monkeypatch.setenv("VHIR_EXAMINER", "tester")
    monkeypatch.delenv("VHIR_CASE_DIR", raising=False)
    monkeypatch.delenv("VHIR_AUDIT_DIR", raising=False)
    return root


FILL = {"string": "probe", "integer": 1, "number": 1, "boolean": False,
        "array": [], "object": {}}  # fmt: skip


def _required_args(tool) -> dict:
    """Each required argument, filled by its type."""
    props = tool.parameters.get("properties", {})
    out = {}
    for name in tool.parameters.get("required", []):
        p = props.get(name, {})
        kinds = [p.get("type")] + [x.get("type") for x in p.get("anyOf", [])]
        out[name] = next((FILL[k] for k in kinds if k in FILL), "probe")
    return out


def _no_case_tools():
    return [
        pytest.param(name, tool.name, id=f"{name}:{tool.name}")
        for name, server in _servers().items()
        if name != "sift-mcp"
        for tool in server._tool_manager.list_tools()
    ]


@pytest.mark.parametrize(("server", "name"), _no_case_tools())
def test_a_call_with_no_case_leaves_exactly_one_line(no_case, server, name):
    """With no case, each tool called with its required arguments (refused
    or not) leaves exactly one line, case null: in the no-case log
    (no-case-audit.jsonl), never in lookups.jsonl, unless it is a reference
    lookup (lookups.jsonl's own lines). A call due a case entry says
    no_case, and a refused one why. case_init's line is in the case it made."""
    s = _servers()[server]
    tool = {t.name: t for t in s._tool_manager.list_tools()}[name]

    def call():
        try:
            reply = tool.fn(**_required_args(tool))
            return asyncio.run(reply) if inspect.iscoroutine(reply) else reply
        except Exception as e:  # a refusal raised: FastMCP replies with it
            return {"error": f"{type(e).__name__}: {e}"}

    reply, lines = _lookups_after(call)
    in_cases = [
        x for f in no_case.glob("*/audit/*.jsonl") for x in f.read_text().splitlines()
    ]
    if name == "case_init":
        assert lines == [] and len(in_cases) == 1, (lines, in_cases)
        return
    assert in_cases == []
    assert [(e["source"], e["_tool"], e["case"]) for e in lines] == [
        (server, name, None)
    ], lines
    reference = "not_recorded" not in lines[0] and name not in CASE_READS
    assert lines[0]["_in"] == ("lookups" if reference else "no-case"), lines
    if "not_recorded" in lines[0]:  # not a read: a case entry was due
        named = "case_id" in _required_args(tool)  # a case that doesn't exist
        assert lines[0]["not_recorded"] == ("case_gone" if named else "no_case")
        if _errored(reply):
            assert lines[0]["refused"] == reply["error"][:400], (lines, reply)


def test_a_refused_report_with_no_case_leaves_its_no_case_line(no_case):
    """generate_report() with no case is refused as before, and leaves one
    line: case null, no_case, and the refusal's reason."""
    s = _servers()["report-mcp"]
    tool = {t.name: t for t in s._tool_manager.list_tools()}["generate_report"]
    reply, lines = _lookups_after(tool.fn)
    why = "No active case. Use case_init or case_activate first."
    assert reply == {"error": why}
    said = [(e["source"], e["_tool"], e["case"], e.get("not_recorded"), e.get("refused"),
             e["_in"]) for e in lines]  # fmt: skip
    assert said == [
        ("report-mcp", "generate_report", None, "no_case", why, "no-case")
    ], lines


def test_a_refusal_raised_with_no_case_leaves_its_line(no_case):
    """A refusal raised before the tool reaches its case (a field too long)
    still leaves the call's one line, with the exception as its reason."""
    s = _servers()["forensic-mcp"]
    tool = {t.name: t for t in s._tool_manager.list_tools()}["record_timeline_event"]

    def call():
        with pytest.raises(ValueError, match="analyst_override exceeds"):
            tool.fn(event={}, analyst_override="x" * 100_000)

    _, lines = _lookups_after(call)
    assert [(e["_tool"], e["case"], e.get("not_recorded"), e["_in"])
            for e in lines] == [
        ("record_timeline_event", None, "no_case", "no-case")
    ], lines  # fmt: skip
    assert lines[0]["refused"].startswith("ValueError: analyst_override exceeds")


def test_the_tools_that_name_a_case_are_these():
    """The tools with a case_id argument: each is a row below. forensic-mcp
    has none; its server is wired the same (cases_root), so a tool it gains
    with one fails here until it has its row."""
    named = {
        (name, tool.name)
        for name, server in _servers().items()
        if name != "sift-mcp"
        for tool in server._tool_manager.list_tools()
        if "case_id" in tool.parameters.get("properties", {})
    }
    assert named == {("case-mcp", "case_init"), *((s, t) for s, t, _ in NAMED)}


# A call per server naming a case that doesn't exist (case_init makes it)
NAMED = [
    ("case-mcp", "case_activate", {"case_id": "nope"}),
    ("case-mcp", "case_status", {"case_id": "nope"}),
    ("report-mcp", "generate_report", {"case_id": "nope"}),
]


@pytest.mark.parametrize("active", [True, False], ids=["INC-7 active", "none active"])
@pytest.mark.parametrize(
    ("server", "name", "args"), NAMED, ids=[f"{s}:{t}" for s, t, _ in NAMED]
)
def test_a_call_naming_no_case_leaves_one_no_case_line(
    cases, server, name, args, active
):
    """A call naming a case that doesn't exist is refused, with or without an
    active case, and leaves one line in the no-case log: case null,
    not_recorded case_gone (the kind a resolver gives a path that is no
    case), the case it named, the refusal and the case active then. Never a
    line in INC-7's audit or naming INC-7 as its case."""
    seven, _ = cases
    if not active:
        (Path.home() / ".vhir" / "active_case").unlink()
    s = _servers()[server]
    tool = {t.name: t for t in s._tool_manager.list_tools()}[name]
    reply, lines = _lookups_after(lambda: tool.fn(**args))
    assert _errored(reply) and "nope" in reply["error"], reply
    said = [(e["source"], e["_tool"], e["case"], e.get("not_recorded"),
             e["args"]["case_id"], e.get("active_case"), e["_in"])
            for e in lines]  # fmt: skip
    assert said == [
        (server, name, None, "case_gone", "nope", "INC-7" if active else None,
         "no-case")
    ], lines  # fmt: skip
    assert lines[0]["refused"] == reply["error"]
    assert lines[0]["not_a_case"] == str(seven.parent / "nope")
    assert _audit_lines(seven, server) == []


def test_vhir_s_summary_counts_a_refused_named_case_call_as_not_recorded(
    cases, monkeypatch, tmp_path
):
    """generate_report(case_id="nope") with INC-7 active: the AI client's
    line of it is in INC-7, the server's in the no-case log. vhir's summary
    of INC-7 counts it as not recorded in the case, not client-side only."""
    from vhir_cli.commands.audit_cmd import audit_summary_data

    seven, _ = cases
    hook = {"ts": "2026-12-10T00:00:00Z", "source": "claude-code-hook",
            "tool": "mcp__report-mcp__generate_report", "mcp_server": "report-mcp",
            "audit_id": "hook-tester-20261210-01k9x3m5q7r8s9t0v1w2x3y4z1"}  # fmt: skip
    (seven / "audit").mkdir(exist_ok=True)
    (seven / "audit" / "claude-code.jsonl").write_text(json.dumps(hook) + "\n")
    s = _servers()["report-mcp"]
    tool = {t.name: t for t in s._tool_manager.list_tools()}["generate_report"]
    _, lines = _lookups_after(lambda: tool.fn(case_id="nope"))
    home = tmp_path / "vhir-home"  # this call's lines only: the suite's logs are shared
    (home / ".vhir" / "logs").mkdir(parents=True)
    for e in lines:  # each into the log it was written to
        del e["_tool"]
        with open(home / ".vhir" / "logs" / LOGS[e.pop("_in")], "a") as f:
            f.write(json.dumps(e) + "\n")
    monkeypatch.setenv("HOME", str(home))
    summary = audit_summary_data(seven)
    assert (summary["not_recorded_entries"], summary["client_only_entries"]) == (1, 0)


@pytest.mark.parametrize("differ", [False, True], ids=["one case", "env differs"])
def test_each_poll_of_a_sift_run_writes_its_lookup_line(cases, monkeypatch, differ):
    """get_sift_run writes no case line (the run's line is run_command's):
    each poll writes one lookup line, naming the case sift-mcp's lines go to.

    Current behaviour, pinned: sift-mcp resolves VHIR_CASE_DIR before the
    pointer, for its runs' outputs and its audit lines alike (one resolver,
    sift-common's resolve_active_case), so it differs from the other servers
    only across servers, not within sift-mcp."""
    seven, eight = cases
    if differ:
        monkeypatch.setenv("VHIR_CASE_DIR", str(eight))
    from sift_common.audit import AuditWriter

    s = _servers()["sift-mcp"]
    tool = {t.name: t for t in s._tool_manager.list_tools()}["get_sift_run"]
    # sift-mcp's writer has no resolver of its own: VHIR_CASE_DIR, then the pointer
    expected = Path(AuditWriter(mcp_name="sift-mcp").resolve().path).name
    assert expected == ("INC-8" if differ else "INC-7")
    for _ in range(2):
        _, lines = _lookups_after(lambda: asyncio.run(tool.fn(run_id="none", wait=0)))
        assert [(e["source"], e["_tool"], e["case"], e["_in"]) for e in lines] == [
            ("sift-mcp", "get_sift_run", expected, "lookups")
        ], lines


# A call per server that reads a case's data, made with no case
NO_CASE_READS = [
    ("forensic-mcp", "get_findings", {}),
    ("case-mcp", "case_status", {}),
    ("report-mcp", "get_case_metadata", {}),
    ("sift-mcp", "get_sift_run", {"run_id": "none", "wait": 0}),
]


@pytest.mark.parametrize(
    ("server", "name", "args"),
    NO_CASE_READS,
    ids=[f"{s}:{t}" for s, t, _ in NO_CASE_READS],
)
def test_a_server_call_with_no_case_lands_in_the_no_case_log_only(
    no_case, server, name, args
):
    """With no case, a server's line for the call is in no-case-audit.jsonl
    (case null), and nothing is added to lookups.jsonl."""
    s = _servers()[server]
    tool = {t.name: t for t in s._tool_manager.list_tools()}[name]

    def call():
        reply = tool.fn(**args)
        return asyncio.run(reply) if inspect.iscoroutine(reply) else reply

    _, lines = _lookups_after(call)
    assert [(e["source"], e["_tool"], e["case"], e["_in"]) for e in lines] == [
        (server, name, None, "no-case")
    ], lines


# A reference lookup per server (no case entry by design)
REFERENCE = [
    ("forensic-mcp", "get_rules"),
    ("case-mcp", "case_list"),
    ("report-mcp", "list_profiles"),
    ("sift-mcp", "list_available_tools"),
]


@pytest.mark.parametrize(
    ("server", "name"), REFERENCE, ids=[f"{s}:{t}" for s, t in REFERENCE]
)
def test_a_reference_lookup_in_a_case_stays_in_the_lookups_log_only(
    cases, server, name
):
    """In a case (INC-7), a reference lookup's line names the case and is in
    lookups.jsonl only, as before: nothing in the no-case log."""
    s = _servers()[server]
    tool = {t.name: t for t in s._tool_manager.list_tools()}[name]

    def call():
        reply = tool.fn()
        return asyncio.run(reply) if inspect.iscoroutine(reply) else reply

    _, lines = _lookups_after(call)
    assert [(e["source"], e["_tool"], e["case"], e["_in"]) for e in lines] == [
        (server, name, "INC-7", "lookups")
    ], lines


ROOT = Path(__file__).parent.parent
HOOK = ROOT / "claude-code" / "shared" / "hooks" / "forensic-audit.sh"


def _hook_call(home, client, tool, tool_input, call_id):
    """The client's audit hook, run for one finished tool call under `home`."""
    payload = {"hook_event_name": "PostToolUse", "session_id": "s1",
               "transcript_path": "/t.jsonl", "cwd": "/w", "tool_name": tool,
               "tool_input": tool_input, "tool_use_id": call_id,
               "tool_response": {"stdout": "", "stderr": "", "interrupted": False}}  # fmt: skip
    env = {k: v for k, v in os.environ.items() if not k.startswith("VHIR_")}
    env.update(HOME=str(home), VHIR_EXAMINER="tester")
    r = subprocess.run(
        ["/bin/sh", str(HOOK), "--client", client], input=json.dumps(payload),
        capture_output=True, text=True, env=env, cwd=home, timeout=30,
    )  # fmt: skip
    assert r.returncode == 0, r.stderr


CONDITIONS = ("no_case", "case_gone", "named", "write_failed")


def _condition(cond, root, monkeypatch) -> Path:
    """Set up `cond` under `root` (the suite's pointer, as the servers and the
    hook read it): no_case (no pointer); case_gone (the pointer names a
    folder that is gone); named and write_failed (INC-7 active; for
    write_failed, its audit files for case-mcp and the hook can't be
    written). Returns INC-7."""
    root.mkdir()
    monkeypatch.setenv("VHIR_CASES_DIR", str(root))
    monkeypatch.setenv("VHIR_EXAMINER", "tester")
    monkeypatch.delenv("VHIR_CASE_DIR", raising=False)
    monkeypatch.delenv("VHIR_AUDIT_DIR", raising=False)
    seven = _new_case(root, "INC-7")
    pointer = Path.home() / ".vhir" / "active_case"
    pointer.parent.mkdir(parents=True, exist_ok=True)
    if cond == "no_case":
        pointer.unlink(missing_ok=True)
    elif cond == "case_gone":  # its folder is gone
        pointer.write_text(str(root / "GONE") + "\n")
    else:
        pointer.write_text(str(seven) + "\n")
    if cond == "write_failed":
        for name in ("case-mcp.jsonl", "claude-code.jsonl"):
            (seven / "audit" / name).unlink(missing_ok=True)
            (seven / "audit" / name).mkdir(parents=True)
    return seven


# The MCP call made in each condition (case-mcp's)
CONDITION_CALLS = {
    "no_case": ("log_reasoning", {"text": "probe"}),
    "case_gone": ("log_reasoning", {"text": "probe"}),
    "named": ("case_status", {"case_id": "nope"}),
    "write_failed": ("log_reasoning", {"text": "probe"}),
}


@pytest.mark.parametrize("client", ["claude-code", "codex"])
@pytest.mark.parametrize("cond", CONDITIONS)
def test_an_mcp_call_and_a_bash_command_in_each_no_case_condition(
    tmp_path, monkeypatch, cond, client
):
    """One case-mcp call (the hook's line and the server's) and one Bash
    command (the hook's line), with the real hook. With no case, a case gone
    or an audit write that fails, no-case-audit.jsonl gains 3 lines, each
    with its source and tool, and vhir's notice says 2 actions (the hook's
    lines). Naming a case that doesn't exist with INC-7 active, the hook's
    lines are in INC-7 and the server's line names INC-7 active: the notice
    says nothing."""
    from vhir_cli.no_case_audit import notice

    _condition(cond, tmp_path / "cases", monkeypatch)
    name, args = CONDITION_CALLS[cond]
    s = _servers()["case-mcp"]
    tool = {t.name: t for t in s._tool_manager.list_tools()}[name]

    def calls():
        _hook_call(Path.home(), client, f"mcp__case-mcp__{name}", args, "toolu_1")
        tool.fn(**args)
        _hook_call(Path.home(), client, "Bash", {"command": "ls"}, "toolu_2")

    _, lines = _lookups_after(calls)
    said = [e for e in lines if e["_in"] == "no-case"]
    home = tmp_path / "examiner"  # this test's lines only: the suite's log is shared
    (home / ".vhir" / "logs").mkdir(parents=True)
    (home / ".vhir" / "logs" / "no-case-audit.jsonl").write_text("".join(
        json.dumps({k: v for k, v in e.items() if k[0] != "_"}) + "\n" for e in said
    ))  # fmt: skip
    got = [(e["source"], e["tool"], e["case"]) for e in said]
    if cond == "named":
        assert got == [("case-mcp", name, None)], said
        assert said[0]["active_case"] == "INC-7"
        assert notice(home) is None
        return
    assert got == [
        (f"hook-{client}", f"mcp__case-mcp__{name}", None),
        ("case-mcp", name, None),
        (f"hook-{client}", "Bash", None),
    ], said
    assert notice(home).startswith("2 actions were recorded outside any case"), said


def test_a_report_naming_the_cases_folder_is_refused_as_case_status_is(cases):
    """generate_report(case_id=".") names the cases folder, which is no case:
    it is refused with case_status's words, and its one line is a refusal
    (case_gone, the reason, INC-7 active), never a report."""
    seven, _ = cases
    servers = _servers()
    status = {t.name: t for t in servers["case-mcp"]._tool_manager.list_tools()}
    report = {t.name: t for t in servers["report-mcp"]._tool_manager.list_tools()}
    assert status["case_status"].fn(case_id=".") == {
        "error": f"Not a Valhuntir case directory: {seven.parent}"
    }
    reply, lines = _lookups_after(lambda: report["generate_report"].fn(case_id="."))
    assert reply == {"error": f"Not a Valhuntir case directory: {seven.parent}"}
    said = [(e["source"], e["_tool"], e["case"], e.get("not_recorded"),
             e.get("refused"), e.get("active_case"), e["_in"]) for e in lines]  # fmt: skip
    assert said == [
        ("report-mcp", "generate_report", None, "case_gone", reply["error"],
         "INC-7", "no-case")
    ], lines  # fmt: skip


@pytest.mark.parametrize("active", [True, False], ids=["INC-7 active", "none active"])
def test_a_refused_case_init_says_no_case(cases, active):
    """case_init refused for a bad new id made no case: its line says
    no_case (never case_gone), names no folder, and keeps the reason."""
    if not active:
        (Path.home() / ".vhir" / "active_case").unlink()
    s = _servers()["case-mcp"]
    tool = {t.name: t for t in s._tool_manager.list_tools()}["case_init"]
    reply, lines = _lookups_after(lambda: tool.fn(name="probe", case_id="bad name!"))
    assert _errored(reply), reply
    said = [(e["source"], e["_tool"], e["case"], e.get("not_recorded"),
             "not_a_case" in e, e.get("active_case"), e["_in"]) for e in lines]  # fmt: skip
    assert said == [
        ("case-mcp", "case_init", None, "no_case", False,
         "INC-7" if active else None, "no-case")
    ], lines  # fmt: skip
    assert lines[0]["refused"] == reply["error"][:400]


GONE_READS = [
    ("forensic-mcp", "get_findings"),
    ("case-mcp", "case_status"),
    ("case-mcp", "evidence_list"),
    ("case-mcp", "evidence_verify"),
    ("case-mcp", "audit_summary"),
    ("report-mcp", "get_case_metadata"),
    ("report-mcp", "list_reports"),
]


@pytest.mark.parametrize(
    ("server", "name"), GONE_READS, ids=[f"{s}:{t}" for s, t in GONE_READS]
)
def test_a_read_when_the_active_folder_is_no_case_says_case_gone(cases, server, name):
    """The pointer names a folder with no CASE.yaml: a read's one line is a
    no-case line saying case_gone and naming that folder, never a lookup line
    naming the folder as its case."""
    seven, _ = cases
    gone = seven.parent / "GONE"
    gone.mkdir()
    (Path.home() / ".vhir" / "active_case").write_text(str(gone) + "\n")
    s = _servers()[server]
    tool = {t.name: t for t in s._tool_manager.list_tools()}[name]
    _, lines = _lookups_after(lambda: tool.fn(**_required_args(tool)))
    said = [(e["source"], e["_tool"], e["case"], e.get("not_recorded"),
             e.get("not_a_case"), e["_in"]) for e in lines]  # fmt: skip
    assert said == [(server, name, None, "case_gone", str(gone), "no-case")], lines


MCP = "mcp__case-mcp__case_status"
# One tool call each, as the hook sees its events: (event, tool, input, id)
ONE_CALL = {
    "about to run, then its result": ("codex", [
        ("PreToolUse", "Bash", {"command": "ls"}, "call_A"),
        ("PostToolUse", "Bash", {"command": "ls"}, "call_A")]),
    "about to run, nothing after": ("codex", [
        ("PreToolUse", "Bash", {"command": "ls"}, "call_A")]),
    "prompted, then its result": ("claude-code", [
        ("PermissionRequest", MCP, {}, None),
        ("PostToolUse", MCP, {}, "toolu_1")]),
    "prompted, refused": ("claude-code", [
        ("PermissionRequest", MCP, {}, None)]),
    "an MCP call": ("claude-code", [("PostToolUse", MCP, {}, "toolu_1")]),
    "Codex prompted, then about to run, then its result": ("codex", [
        ("PermissionRequest", "Bash", {"command": "ls /"}, None),
        ("PreToolUse", "Bash", {"command": "ls /"}, "call_A"),
        ("PostToolUse", "Bash", {"command": "ls /"}, "call_A")]),
    "Codex about to run, then prompted, then its result": ("codex", [
        ("PreToolUse", "Bash", {"command": "ls /"}, "call_A"),
        ("PermissionRequest", "Bash", {"command": "ls /"}, None),
        ("PostToolUse", "Bash", {"command": "ls /"}, "call_A")]),
    "Codex prompted, refused": ("codex", [
        ("PermissionRequest", "Bash", {"command": "ls /"}, None)]),
    "Codex about to run, then prompted, declined": ("codex", [
        ("PreToolUse", "Bash", {"command": "ls /"}, "call_A"),
        ("PermissionRequest", "Bash", {"command": "ls /"}, None)]),
}  # fmt: skip
TWO_CALLS = {
    "Codex: a prompted call, then another": ("codex", [
        ("PermissionRequest", "Bash", {"command": "ls /"}, None),
        ("PreToolUse", "Bash", {"command": "ls /"}, "call_A"),
        ("PostToolUse", "Bash", {"command": "ls /"}, "call_A"),
        ("PreToolUse", "Bash", {"command": "id"}, "call_B"),
        ("PostToolUse", "Bash", {"command": "id"}, "call_B")]),
    "Codex: a call, then the same command prompted and refused": ("codex", [
        ("PreToolUse", "Bash", {"command": "ls /"}, "call_A"),
        ("PostToolUse", "Bash", {"command": "ls /"}, "call_A"),
        ("PermissionRequest", "Bash", {"command": "ls /"}, None)]),
    "Codex: a call, then the same command about to run, prompted, declined": ("codex", [
        ("PreToolUse", "Bash", {"command": "ls /"}, "call_A"),
        ("PostToolUse", "Bash", {"command": "ls /"}, "call_A"),
        ("PreToolUse", "Bash", {"command": "ls /"}, "call_B"),
        ("PermissionRequest", "Bash", {"command": "ls /"}, None)]),
    "Codex: one command twice, each prompted, one in each order": ("codex", [
        ("PermissionRequest", "Bash", {"command": "ls /"}, None),
        ("PreToolUse", "Bash", {"command": "ls /"}, "call_A"),
        ("PostToolUse", "Bash", {"command": "ls /"}, "call_A"),
        ("PreToolUse", "Bash", {"command": "ls /"}, "call_B"),
        ("PermissionRequest", "Bash", {"command": "ls /"}, None),
        ("PostToolUse", "Bash", {"command": "ls /"}, "call_B")]),
    "Codex: about to run, prompted, declined, then the same command run": ("codex", [
        ("PreToolUse", "Bash", {"command": "ls /"}, "call_A"),
        ("PermissionRequest", "Bash", {"command": "ls /"}, None),
        ("PreToolUse", "Bash", {"command": "ls /"}, "call_B"),
        ("PostToolUse", "Bash", {"command": "ls /"}, "call_B")]),
    "Claude Code: a prompted MCP call, then a command": ("claude-code", [
        ("PermissionRequest", MCP, {}, None),
        ("PostToolUse", MCP, {}, "toolu_1"),
        ("PostToolUse", "Bash", {"command": "ls /"}, "toolu_2")]),
}  # fmt: skip
CALLS = {k: (v, 1) for k, v in ONE_CALL.items()} | {
    k: (v, 2) for k, v in TWO_CALLS.items()
}


@pytest.mark.parametrize(("events", "actions"), list(CALLS.values()), ids=list(CALLS))
def test_one_tool_call_the_hook_sees_is_one_action(tmp_path, events, actions):
    """With no case, the hook's lines for one tool call (a line before it runs,
    one at its permission prompt, and its result line, or any of them alone)
    are one action in vhir's notice."""
    from vhir_cli.no_case_audit import notice

    client, steps = events
    home = tmp_path / "examiner"
    (home / ".vhir").mkdir(parents=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith("VHIR_")}
    env.update(HOME=str(home), VHIR_EXAMINER="tester")
    for event, tool, tool_input, call_id in steps:
        payload = {"hook_event_name": event, "session_id": "s1", "cwd": "/w",
                   "transcript_path": "/t.jsonl", "tool_name": tool,
                   "tool_input": tool_input}  # fmt: skip
        if call_id:
            payload["tool_use_id"] = call_id
        if event == "PostToolUse":
            payload["tool_response"] = {"stdout": "", "interrupted": False}
        r = subprocess.run(
            ["/bin/sh", str(HOOK), "--client", client], input=json.dumps(payload),
            capture_output=True, text=True, env=env, cwd=home, timeout=30,
        )  # fmt: skip
        assert r.returncode == 0, r.stderr
    log = home / ".vhir" / "logs" / "no-case-audit.jsonl"
    said = [json.loads(x) for x in log.read_text().splitlines()]
    assert len(said) == len(steps), said  # a line per event
    said_n = "1 action was" if actions == 1 else f"{actions} actions were"
    assert notice(home).startswith(f"{said_n} recorded outside any case"), said
