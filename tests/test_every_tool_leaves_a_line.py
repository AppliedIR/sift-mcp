"""Every tool of forensic-mcp, case-mcp and report-mcp leaves a line: one in
the case audit (the server's AuditWriter: audit.record or audit.log), or,
for a read that records nothing in the case, one in
~/.vhir/logs/lookups.jsonl naming the case (sift-common's log_lookup,
through the server's _lookup). vhir's audit summary matches the AI client's
line for a call to one of those; a tool with neither would read as a call
that never reached its server.

The tools come from each server's own registry, not a list: a tool added
without either line fails here. A read tool's lookup line is also checked by
calling it, in a case of the test's own.
"""

from __future__ import annotations

import ast
import inspect
import json
import textwrap

import pytest

AUDIT_CALLS = {"record", "log"}  # AuditWriter's, on the server's `audit`
LOOKUP_CALLS = {"_lookup", "log_lookup"}


def _servers():
    from case_mcp.server import create_server as case_server
    from forensic_mcp.server import create_server as forensic_server
    from report_mcp.server import create_server as report_server

    return {
        "forensic-mcp": forensic_server(reference_mode="tools"),  # every tool
        "case-mcp": case_server(),
        "report-mcp": report_server(),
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


@pytest.fixture
def case(tmp_path, monkeypatch):
    home = tmp_path / "home"
    c = tmp_path / "cases" / "INC-7"
    (c / "audit").mkdir(parents=True)
    (c / "CASE.yaml").write_text("case_id: INC-7\nname: INC-7\n")
    (home / ".vhir").mkdir(parents=True)
    (home / ".vhir" / "active_case").write_text(str(c) + "\n")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("VHIR_CASE_DIR", str(c))
    monkeypatch.setenv("VHIR_EXAMINER", "tester")
    return home, c


@pytest.mark.parametrize(("server", "name"), READS, ids=[f"{s}:{t}" for s, t in READS])
def test_a_read_writes_its_lookup_line_naming_the_case(case, server, name):
    home, c = case
    tools = {t.name: t for t in _servers()[server]._tool_manager.list_tools()}
    tools[name].fn()
    log = home / ".vhir" / "logs" / "lookups.jsonl"
    lines = [json.loads(x) for x in log.read_text().splitlines()]
    mine = [e for e in lines if e["lookup"] == name]
    assert len(mine) == 1, lines
    assert (mine[0]["source"], mine[0]["case"]) == (server, "INC-7")
