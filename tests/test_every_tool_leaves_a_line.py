"""Every tool of forensic-mcp, case-mcp, report-mcp and sift-mcp leaves a
line: one in the case audit (the server's AuditWriter: audit.record or
audit.log), or, for a read that records nothing in the case, one in
~/.vhir/logs/lookups.jsonl naming the case (sift-common's log_lookup,
through the server's _lookup). vhir's audit summary matches the AI client's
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
"""

from __future__ import annotations

import ast
import asyncio
import inspect
import json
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


def _lookups_after(call):
    """The lookups lines `call` adds (the log is the suite's HOME's)."""
    log = Path.home() / ".vhir" / "logs" / "lookups.jsonl"
    before = len(log.read_text().splitlines()) if log.exists() else 0
    reply = call()
    lines = [json.loads(x) for x in log.read_text().splitlines()[before:]]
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
    assert [(e["source"], e["lookup"], e["case"]) for e in lines] == [
        (server, name, "INC-7")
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


def test_a_report_from_a_folder_that_is_no_case_leaves_a_no_case_line(cases):
    """generate_report(case_id=X), X a folder with no CASE.yaml: no case
    audit line can be written (the reply says so), so its line is in the
    no-case log (lookups.jsonl, case null), naming X; none in any case."""
    seven, eight = cases
    (seven.parent / "NOT-A-CASE").mkdir()
    s = _servers()["report-mcp"]
    tool = {t.name: t for t in s._tool_manager.list_tools()}["generate_report"]
    reply, lines = _lookups_after(lambda: tool.fn(case_id="NOT-A-CASE"))
    assert "not recorded" in reply.get("warning", ""), reply  # the examiner's warning
    assert [(e["source"], e["lookup"], e["case"], e.get("not_recorded"),
             e["args"]["case_id"]) for e in lines] == [
        ("report-mcp", "generate_report", None, "case_gone", "NOT-A-CASE")
    ], lines  # fmt: skip
    assert _audit_lines(seven, "report-mcp") == _audit_lines(eight, "report-mcp") == []


# A read per server, and a tool that records (report-mcp has none that runs
# without its case), each with its server's own resolver failing
FAILING = [
    ("forensic-mcp", "get_findings", {}),
    ("forensic-mcp", "get_investigation_framework", {}),
    ("case-mcp", "case_status", {}),
    ("case-mcp", "log_reasoning", {"text": "probe"}),
    ("report-mcp", "get_case_metadata", {}),
    ("report-mcp", "list_reports", {}),
]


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
    said = [(e["source"], e["lookup"], e["case"], e.get("not_recorded")) for e in lines]
    assert said == [(server, name, None, "case_gone")], lines
    assert s._audit.resolve().outcome == "case_gone"
    if name in ("get_investigation_framework", "log_reasoning"):  # they record
        assert "not recorded: bad/.. is no longer a case" in str(reply), reply
    assert not (eight / "audit" / f"{server}.jsonl").exists()
    assert not (seven / "audit" / f"{server}.jsonl").exists()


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
        assert [(e["source"], e["lookup"], e["case"]) for e in lines] == [
            ("sift-mcp", "get_sift_run", expected)
        ], lines
