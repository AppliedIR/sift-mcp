"""get_findings lists summaries, and reads one finding whole by `finding_id`.

The tool is called the way the MCP route calls it (the tools/call handler),
and the reply text is measured as the client receives it. The case is shaped
like a real one: 18 findings, each with 3 artifacts that carry a 51-step
provenance trace taken from a stored finding.
"""

from __future__ import annotations

import asyncio
import gzip
import hashlib
import json
from pathlib import Path

import forensic_mcp.case.manager as fmm
import pytest
from forensic_mcp.server import create_server
from mcp.types import CallToolRequest, CallToolRequestParams
from vhir_signing import sign_approved

FX = Path(__file__).parent.parent / "fixtures" / "fan_in_chain.json.gz"
# chars for a default page: well inside a client's inline limit
BUDGET = 20_000
STEPS = 51
SUMMARY_KEYS = {
    "id",
    "title",
    "status",
    "confidence",
    "type",
    "provenance_grade",
    "examiner",
    "modified_at",
    "artifacts",
}


def _stored_artifact():
    return json.load(gzip.open(FX))[0]["artifacts"][0]


def _links():
    seen, out = set(), []
    for x in _stored_artifact()["provenance_chain"]:
        k = json.dumps(x, sort_keys=True)
        if k not in seen:
            seen.add(k)
            out.append(x)
    return out


def _finding(n, links, art0, status="DRAFT"):
    arts = [
        dict(art0, audit_id=f"sift-syn-{n:03d}{j}", provenance_chain=links[:STEPS])
        for j in range(3)
    ]
    return {
        "id": f"F-syn-{n:03d}",
        "title": f"finding {n}",
        "observation": "seen " * 20,
        "interpretation": "lateral " * 20,
        "confidence": "MEDIUM",
        "type": "finding",
        "status": status,
        "provenance_grade": "FULL",
        "artifacts": arts,
        "examiner": "syn",
        "modified_at": "2026-12-02T00:00:00Z",
    }


def _case(tmp_path, monkeypatch, findings):
    d = tmp_path / "cases" / "INC-GF"
    d.mkdir(parents=True)
    (d / "CASE.yaml").write_text("case_id: INC-GF\n")
    (d / "findings.json").write_text(json.dumps(findings))
    (d / "timeline.json").write_text("[]")
    pointer = tmp_path / "active_case"
    pointer.write_text(str(d))
    monkeypatch.setenv("VHIR_CASE_DIR", str(d))
    monkeypatch.setattr(fmm, "_ACTIVE_CASE_FILE", pointer)
    return d


def _wire(**args):
    h = create_server()._mcp_server.request_handlers[CallToolRequest]
    params = CallToolRequestParams(name="get_findings", arguments=args)
    r = asyncio.run(h(CallToolRequest(method="tools/call", params=params))).root
    return r.isError, r.content[0].text


def _reply(**args):
    is_error, text = _wire(**args)
    assert not is_error, text[:300]
    return json.loads(text)


def _sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def big(tmp_path, monkeypatch):
    links, art0 = _links(), _stored_artifact()
    assert len(links) >= STEPS
    findings = [_finding(i, links, art0) for i in range(1, 19)]
    return _case(tmp_path, monkeypatch, findings)


@pytest.fixture
def approved(tmp_path, monkeypatch):
    """The same case, with F-syn-002 approved and signed."""
    links, art0 = _links(), _stored_artifact()
    findings = [_finding(i, links, art0) for i in range(1, 19)]
    findings[1]["status"] = "APPROVED"
    d = _case(tmp_path, monkeypatch, findings)
    sign_approved(d)
    return d


def test_default_page_fits_the_budget(big):
    is_error, text = _wire()
    assert not is_error and len(text) <= BUDGET, len(text)


def test_a_small_case_fits_the_budget(tmp_path, monkeypatch):
    _case(tmp_path, monkeypatch, [{"id": "F-c-001", "title": "t", "status": "DRAFT"}])
    is_error, text = _wire()
    assert not is_error and len(text) <= BUDGET, len(text)


def test_list_items_are_summaries(big):
    out = _reply()
    assert set(out) == {"findings", "total", "limit", "offset"}, sorted(out)
    assert out["total"] == 18 and len(out["findings"]) == 18
    for f in out["findings"]:
        assert set(f) == SUMMARY_KEYS, sorted(set(f) ^ SUMMARY_KEYS)
        assert f["artifacts"] == 3


def test_list_pages_keep_their_meaning(big):
    out = _reply(limit=5, offset=15)
    assert [f["id"] for f in out["findings"]] == ["F-syn-016", "F-syn-017", "F-syn-018"]
    assert (out["total"], out["limit"], out["offset"]) == (18, 5, 15)


def test_one_finding_by_id_is_whole(big):
    stored = {f["id"]: f for f in json.loads((big / "findings.json").read_text())}
    out = _reply(finding_id="F-syn-002", status="APPROVED", limit=1, offset=9)
    assert set(out) == {"findings", "total"}, sorted(out)
    assert out["total"] == 1
    (f,) = out["findings"]
    want = stored["F-syn-002"]
    assert {k: v for k, v in f.items() if k != "artifacts"} == {
        k: v for k, v in want.items() if k != "artifacts"
    }
    assert len(f["artifacts"]) == len(want["artifacts"]) == 3
    for got, was in zip(f["artifacts"], want["artifacts"], strict=True):
        assert "provenance_chain" not in got
        assert got["provenance_chain_steps"] == len(was["provenance_chain"]) == STEPS
        rest = {k: v for k, v in was.items() if k != "provenance_chain"}
        assert {k: v for k, v in got.items() if k != "provenance_chain_steps"} == rest


def test_reads_never_write_the_findings_file(big):
    path = big / "findings.json"
    before = _sha(path)
    _reply()
    _reply(finding_id="F-syn-002")
    _wire(finding_id="F-none-999")
    assert _sha(path) == before
    first = json.loads(path.read_text())[1]["artifacts"][0]
    assert len(first["provenance_chain"]) == STEPS
    assert "provenance_chain_steps" not in first


def test_an_unknown_id_is_an_error_naming_it(big):
    is_error, text = _wire(finding_id="F-none-999")
    out = json.loads(text) if not is_error else {"error": text}
    error = out.get("error", "")
    assert "F-none-999" in error and "not found" in error, text[:300]
    assert out.get("findings") == [] and "total" not in out, sorted(out)


def test_the_description_says_how_to_read_one_whole():
    tools = {t.name: t for t in asyncio.run(create_server().list_tools())}
    t = tools["get_findings"]
    props = t.inputSchema["properties"]
    assert "finding_id" in props, list(props)
    assert "finding_id" in t.description
    assert "summar" in t.description.lower()


def test_the_setup_guide_says_the_list_is_summaries():
    doc = Path(__file__).parents[2] / "docs" / "librechat-setup.md"
    paragraphs = [" ".join(p.split()) for p in doc.read_text().split("\n\n")]
    reload = [p for p in paragraphs if "reload investigation state" in p]
    assert len(reload) == 2, reload
    for p in reload:
        assert "summar" in p and "finding_id" in p, p


def test_an_approved_finding_verifies_in_the_list(approved):
    out = _reply()
    got = {f["id"]: f for f in out["findings"]}
    assert got["F-syn-002"]["approval_verification"] == "VALID"
    assert "approval_verification" not in got["F-syn-001"]
    assert "warning" not in out, out.get("warning")


def test_an_approved_finding_verifies_by_id(approved):
    out = _reply(finding_id="F-syn-002")
    (f,) = out["findings"]
    assert f["approval_verification"] == "VALID"
    assert "warning" not in out, out.get("warning")
    assert all("provenance_chain" not in a for a in f["artifacts"])


def test_a_finding_altered_after_approval_still_warns_by_id(approved):
    path = approved / "findings.json"
    fs = json.loads(path.read_text())
    fs[1]["interpretation"] = "ALTERED BY HAND after approval"
    path.chmod(0o644)
    path.write_text(json.dumps(fs))
    out = _reply(finding_id="F-syn-002")
    (f,) = out["findings"]
    assert f["approval_verification"] == "ALTERED_AFTER_APPROVAL"
    assert "F-syn-002 ALTERED_AFTER_APPROVAL" in out["warning"]


def test_a_chain_altered_after_approval_still_warns_by_id(approved):
    # only the trace changes; the reply gives it as a count, after the check
    path = approved / "findings.json"
    fs = json.loads(path.read_text())
    art = fs[1]["artifacts"][0]
    art["provenance_chain"] = art["provenance_chain"][:-1]
    path.chmod(0o644)
    path.write_text(json.dumps(fs))
    out = _reply(finding_id="F-syn-002")
    (f,) = out["findings"]
    assert f["approval_verification"] == "ALTERED_AFTER_APPROVAL"
    assert "F-syn-002 ALTERED_AFTER_APPROVAL" in out["warning"]
    assert f["artifacts"][0]["provenance_chain_steps"] == STEPS - 1


def test_an_artifact_stored_without_a_chain_is_shown_as_stored(tmp_path, monkeypatch):
    art = {"source": "/e/a.evtx", "extraction": "x", "content": "c"}
    stored = {"id": "F-c-002", "title": "t", "status": "DRAFT", "artifacts": [art]}
    _case(tmp_path, monkeypatch, [stored])
    (f,) = _reply(finding_id="F-c-002")["findings"]
    assert f["artifacts"] == [art], f["artifacts"]
    assert _reply()["findings"][0]["artifacts"] == 1


def test_limit_zero_lists_every_finding(big):
    out = _reply(limit=0)
    assert len(out["findings"]) == out["total"] == 18
    assert (out["limit"], out["offset"]) == (0, 0)


def test_an_artifact_that_isnt_a_record_is_shown_as_stored(tmp_path, monkeypatch):
    stored = {"id": "F-c-003", "title": "t", "status": "DRAFT", "artifacts": [None]}
    _case(tmp_path, monkeypatch, [stored])
    (f,) = _reply(finding_id="F-c-003")["findings"]
    assert f["artifacts"] == [None], f["artifacts"]


GOOD = {"id": "F-c-001", "title": "t", "status": "DRAFT"}


def test_an_entry_that_isnt_a_finding_is_skipped_and_named(tmp_path, monkeypatch):
    _case(tmp_path, monkeypatch, [GOOD, None])
    out = _reply()
    assert [f["id"] for f in out["findings"]] == ["F-c-001"], out
    assert out["total"] == 1
    assert "entry 2 (null)" in out["note"] and "skipped" in out["note"], out


def test_a_status_filter_skips_entries_that_arent_findings(tmp_path, monkeypatch):
    _case(tmp_path, monkeypatch, [None, GOOD, "loose text"])
    out = _reply(status="DRAFT")
    assert [f["id"] for f in out["findings"]] == ["F-c-001"], out
    assert "entry 1 (null)" in out["note"] and "entry 3 (text)" in out["note"], out


def test_a_read_by_id_skips_an_entry_that_isnt_a_finding(tmp_path, monkeypatch):
    _case(tmp_path, monkeypatch, [None, GOOD])
    out = _reply(finding_id="F-c-001")
    assert [f["id"] for f in out["findings"]] == ["F-c-001"], out
    assert out["total"] == 1
    assert "entry 1 (null)" in out["note"] and "skipped" in out["note"], out
