"""Only a backend's own audit file makes an id MCP-tier. An id found only in
another file (audit/codex.jsonl, or any name no backend writes) is SHELL in
the classifier, and a chain through such an entry is at most DECLARED, with
the file named; claude-code.jsonl stays HOOK. Names compare exactly, and an
ingest log is opensearch-ingest-<ASCII digits>.jsonl."""

import asyncio
import json

import forensic_mcp.case.manager as _mgr
import pytest
from forensic_mcp.server import create_server

from .test_finding_chains import _extract, _seven_zip, c, g  # noqa: F401

AID = "sift-tester-20261112-001"
BACKEND = [
    "case-mcp.jsonl",
    "forensic-mcp.jsonl",
    "forensic-rag-mcp.jsonl",
    "opencti-mcp.jsonl",
    "report-mcp.jsonl",
    "sift-mcp.jsonl",
    "windows-triage-mcp.jsonl",
    "sift-gateway.jsonl",
    "wintools-mcp.jsonl",
    "opensearch-mcp.jsonl",
    "opensearch-ingest-123.jsonl",
    "opensearch-preflight-123.jsonl",  # 0.6.2 and 0.6.3
]
NEAR = [
    "opensearch-ingest-abc.jsonl",
    "opensearch-ingest-.jsonl",
    "opensearch-ingest-123abc.jsonl",
    "opensearch-preflight-abc.jsonl",
    "opensearch-ingest-١٢٣.jsonl",  # Arabic-Indic digits
    "SIFT-MCP.jsonl",
    "threatintel-mcp.jsonl",  # a gateway alias: no backend writes this file
]


def _tier(c, monkeypatch, logs, rev):  # noqa: F811
    for log in logs:
        c.op(log.removesuffix(".jsonl"), AID, tool="t")
    scan = _mgr._scanned_logs  # read in both orders: the result can't depend on it
    monkeypatch.setattr(_mgr, "_scanned_logs", lambda d: sorted(scan(d), reverse=rev))
    r = c.m._classify_provenance([AID], c.d)
    return r["summary"], [k for k in ("mcp", "hook", "shell", "none") if AID in r[k]]


@pytest.mark.parametrize("rev", [False, True])
@pytest.mark.parametrize(
    "logs, tier",
    [
        (["codex.jsonl"], "SHELL"),
        (["anything-else.jsonl"], "SHELL"),
        (["codex.jsonl", "anything-else.jsonl"], "SHELL"),
        *[([n], "SHELL") for n in NEAR],
        (["claude-code.jsonl", "codex.jsonl"], "HOOK"),
        (["claude-code.jsonl", "anything-else.jsonl"], "HOOK"),
        (["sift-mcp.jsonl", "claude-code.jsonl", "codex.jsonl"], "MCP"),
        *[([n], "MCP") for n in BACKEND],
    ],
)
def test_an_id_takes_the_best_tier_of_its_files(c, monkeypatch, logs, tier, rev):  # noqa: F811
    assert _tier(c, monkeypatch, logs, rev) == (tier, [tier.lower()])


def _vol(c, log="sift-mcp"):  # noqa: F811
    """A vol run over a sample a 7z extraction (logged in audit/<log>) made."""
    _s1, s2 = _extract(c, AID, _seven_zip(c), log=log)
    c.run("sift-tester-20261112-002", ["vol", "-f", s2, "pslist"], [s2], "PID 4\n")


def _graded(c, aid):  # noqa: F811
    res, st = c.find([{"content": "PID 4", "audit_id": aid}])
    a = st["artifacts"][0]
    return st["provenance_grade"], a["provenance_grade"], a.get("provenance_reason")


def _why(log):
    return f"recorded in audit/{log}.jsonl, not a backend's audit file"


@pytest.mark.parametrize("log", ["codex", "anything-else"])
def test_a_link_no_backend_wrote_caps_the_chain_at_declared(c, log):  # noqa: F811
    _vol(c, log)
    want = ("DECLARED", "DECLARED", _why(log))
    assert _graded(c, "sift-tester-20261112-002") == want


@pytest.mark.parametrize(
    "log, aid, grade",
    [
        ("codex", "codex-tester-20261112-003", "DECLARED"),
        ("anything-else", "sift-tester-20261112-003", "DECLARED"),
        ("sift-mcp", "sift-tester-20261112-003", "FULL"),
        ("claude-code", "hook-tester-20261112-003", "FULL"),  # HOOK keeps its grade
    ],
)
def test_a_copied_run_entry_is_graded_by_the_file_it_is_in(c, log, aid, grade):  # noqa: F811
    _vol(c)
    line = (c.d / "audit" / "sift-mcp.jsonl").read_text().splitlines()[-1]
    c.op(log, aid, **{k: v for k, v in json.loads(line).items() if k != "audit_id"})
    why = _why(log) if grade == "DECLARED" else ""
    assert _graded(c, aid) == (grade, grade, why)


def test_the_whole_chain_in_backend_files_stays_full(c):  # noqa: F811
    _vol(c)
    assert _graded(c, "sift-tester-20261112-002") == ("FULL", "FULL", "")
    (f,) = c.m.get_findings(None, c.d)
    assert f["provenance_schema"] == 2 and "provenance" not in f, f


def test_an_unreadable_log_still_makes_a_capped_chain_ambiguous(c):  # noqa: F811
    (c.d / "audit" / "x.jsonl").mkdir()
    _vol(c, "codex")
    res, st = c.find([{"content": "PID 4", "audit_id": "sift-tester-20261112-002"}])
    a = st["artifacts"][0]
    assert g(res, st)[:2] == ("AMBIGUOUS", "audit-unreadable"), g(res, st)
    assert a["provenance_reason"].startswith(_why("codex") + "; couldn't read audit/x")


def test_get_findings_says_what_its_provenance_fields_mean():
    tools = asyncio.run(create_server().list_tools())
    doc = next(t for t in tools if t.name == "get_findings").description
    for word in ("provenance_grade", "provenance_reason", "CITED-UNVERIFIED"):
        assert word in doc
    assert "BROKEN, AMBIGUOUS, DECLARED or FULL" in doc
    assert (
        "provenance (MCP, HOOK, SHELL or NONE): findings recorded before 0.6.4" in doc
    )
