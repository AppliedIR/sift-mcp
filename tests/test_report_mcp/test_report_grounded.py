"""A saved report says only what the case record holds.
save_report refuses a body that cites an F-/T-/IOC- id that isn't
approved or a TODO- id that doesn't exist, or that names an IOC-shaped value
no grounding source holds, or that is saved with no approved finding and no
approved timeline event under any profile but `status`; it refuses a profile
that isn't one. A refusal names each value or id and writes nothing. The
grounding sources: the approved findings', timeline events' and IOCs' field
values, the evidence registry's paths and sha256s (not its descriptions), the
blocks save_report appends, and the sha256s recorded for saved reports; a
value only a TODO holds counts only in a paragraph citing that TODO's id.
Values match as tokens of one type, never as substrings. Both writers record
the saved file's sha256 in their audit entry, and list_reports marks a file
in reports/ that neither recorded. All values are synthetic (RFC 5737
addresses, example.* domains)."""

from __future__ import annotations

import hashlib
import json
import re

import pytest
import yaml
from vhir_cli.ledger_verify import approved_view, verification_block
from vhir_signing import sign_approved

UNSAVED = (
    "no save record: Valhuntir can't confirm it saved this file or that it's unchanged"
)
SHA_EVIDENCE = "5" * 63 + "a"
PATH_TICKED = r"C:\Windows\Update\ServiceUpdater.exe"
PATH_BOLD = r"C:\ProgramData\upd\task.exe"


def _base_sentence_end(value: str) -> str:
    """_sentence_end as the base has it: backticks and ** are kept."""
    while value and (
        value[-1] in ".,;:\"'"
        or (value[-1] == ")" and value.count(")") > value.count("("))
    ):
        value = value[:-1]
    return value


def _finding(fid, status="APPROVED", observation="o", **extra) -> dict:
    return {"id": fid, "title": "t", "observation": observation,
            "interpretation": "i", "confidence": "HIGH", "status": status, **extra}  # fmt: skip


def _event(tid, status="APPROVED", description="d") -> dict:
    return {"id": tid, "timestamp": "2026-02-25T08:00:00+00:00",
            "description": description, "status": status}  # fmt: skip


def _ioc(iid, value, kind, status="APPROVED") -> dict:
    return {"id": iid, "value": value, "type": kind, "status": status,
            "manually_reviewed": status != "DRAFT", "source_findings": ["F-tester-001"]}  # fmt: skip


def _todo(tid, description) -> dict:
    return {"todo_id": tid, "description": description, "status": "open",
            "priority": "medium", "assignee": "", "related_findings": []}  # fmt: skip


@pytest.fixture
def make(tmp_path, monkeypatch):
    """A case with these records, signed as `vhir approve` signs them; returns
    (the report-mcp module, the case dir, its tools by name)."""

    def build(findings=(), timeline=(), iocs=(), todos=(), evidence=None):
        case = tmp_path / "INC-GROUNDED-1"
        case.mkdir()
        (case / "CASE.yaml").write_text(
            yaml.dump({"case_id": "INC-GROUNDED-1", "name": "g"})
        )
        (case / "findings.json").write_text(json.dumps(list(findings)))
        (case / "timeline.json").write_text(json.dumps(list(timeline)))
        (case / "iocs.json").write_text(json.dumps(list(iocs)))
        (case / "todos.json").write_text(json.dumps(list(todos)))
        if evidence is not None:
            (case / "evidence.json").write_text(json.dumps({"files": evidence}))
        sign_approved(case)
        monkeypatch.setenv("VHIR_CASE_DIR", str(case))
        monkeypatch.setenv("VHIR_EXAMINER", "tester")
        import report_mcp.server as rs

        monkeypatch.setattr(rs, "_ACTIVE_CASE_FILE", tmp_path / "none")
        tools = {t.name: t.fn for t in rs.create_server()._tool_manager.list_tools()}
        return rs, case, tools

    return build


def _files(case) -> list[str]:
    reports = case / "reports"
    return sorted(p.name for p in reports.iterdir()) if reports.exists() else []


def _refused(got: dict, case, names) -> str:
    """The refusal names each of `names`, and nothing was written."""
    assert got.get("status") != "saved" and "error" in got, got
    for n in names:
        assert n in got["error"], (n, got["error"])
    assert _files(case) == [], _files(case)
    return got["error"]


def _saved(got: dict, case) -> str:
    assert got.get("status") == "saved", got
    return (case / "reports" / got["filename"]).read_text()


# A probe's shape: synthetic addresses and a domain, no approved
# record at all
def test_r1_probe_with_no_approved_record_is_refused_naming_every_value(make):
    rs, case, tool = make(findings=[_finding("F-tester-001", status="DRAFT")])
    body = (
        "# Incident report\n\n"
        "The host beaconed to 198.51.100.23 and 203.0.113.77, resolving "
        "c2.example.net.\n"
    )
    got = tool["save_report"](filename="probe.md", content=body, profile="full")
    _refused(got, case, ["198.51.100.23", "203.0.113.77", "c2.example.net"])


# Ids of records that aren't approved, and of a TODO that doesn't exist
def test_r2_ids_not_approved_or_missing_are_refused_naming_all_four(make):
    rs, case, tool = make(
        findings=[_finding("F-tester-001"), _finding("F-tester-002", status="DRAFT")],
        timeline=[_event("T-tester-001", status="REJECTED")],
        iocs=[_ioc("IOC-tester-001", "192.0.2.50", "ipv4-addr", status="DRAFT")],
        todos=[_todo("TODO-tester-001", "check the proxy")],
    )
    body = (
        "# Report\n\nThe intrusion is F-tester-001. Also F-tester-002, "
        "T-tester-001 and IOC-tester-001; open work is TODO-tester-009.\n"
    )
    got = tool["save_report"](filename="r.md", content=body, profile="full")
    error = _refused(
        got, case, ["F-tester-002", "T-tester-001", "IOC-tester-001", "TODO-tester-009"]
    )
    assert "F-tester-001" not in error, error  # the approved one isn't named


# R2 (ids normalised for case and Unicode hyphens): a DRAFT finding written
# with U+2011 hyphens is refused; the approved one in lower case is cited
def test_r2_ids_are_normalised_before_they_are_judged(make):
    rs, case, tool = make(
        findings=[_finding("F-tester-001"), _finding("F-tester-002", status="DRAFT")]
    )
    body = "# Report\n\nSee f-tester-001 and F\u2011tester\u2011002.\n"
    got = tool["save_report"](filename="r.md", content=body, profile="full")
    assert got.get("status") != "saved" and "error" in got, got
    assert "F-tester-002" in got["error"] or "F\u2011tester\u2011002" in got["error"]
    assert _files(case) == []
    # the approved id in another letter case alone is grounded
    got = tool["save_report"](
        filename="r.md", content="# Report\n\nSee f-tester-001.\n", profile="full"
    )
    _saved(got, case)


# No approved finding and no approved timeline event; the profile
@pytest.mark.parametrize(
    "profile, body, outcome",
    [
        ("full", "# Report\n\nNothing concrete is named.\n", "refused"),
        ("status", "# Status\n\nWork continues on the case.\n", "saved"),
        ("status", "# Status\n\nThe host talked to 198.51.100.9.\n", "198.51.100.9"),
    ],
    ids=["full refused", "status with no values saved", "status with a value refused"],
)
def test_r3_no_approved_finding_or_event(make, profile, body, outcome):
    rs, case, tool = make(findings=[_finding("F-tester-001", status="DRAFT")])
    got = tool["save_report"](filename="r.md", content=body, profile=profile)
    if outcome == "saved":
        _saved(got, case)
    elif outcome == "refused":
        _refused(got, case, [])
    else:
        _refused(got, case, [outcome])


def test_r3_a_profile_that_isnt_one_is_refused(make):
    rs, case, tool = make(findings=[_finding("F-tester-001")])
    got = tool["save_report"](
        filename="r.md", content="# Report\n\nSee F-tester-001.\n", profile="nonsense"
    )
    _refused(got, case, ["nonsense"])


def test_r3_an_approved_timeline_event_alone_is_enough(make):
    rs, case, tool = make(timeline=[_event("T-tester-001")])
    got = tool["save_report"](
        filename="r.md", content="# Timeline\n\nSee T-tester-001.\n", profile="timeline"
    )
    _saved(got, case)


# One row per real report shape, synthetic values in the same
# markdown forms; saved, the body byte-identical to what the base writes
def _r4_case(make):
    return make(
        findings=[
            _finding(
                "F-tester-001",
                observation=f"ServiceUpdater.exe at {PATH_TICKED} on wkstn05.example.com "
                "made 54,000 connections to the proxy 172.16.4.10:8080",
            ),
            _finding(
                "F-tester-002",
                observation="wacsvc logged on to rd01.example.com by RDP from 172.16.6.18",
            ),
        ],
        timeline=[_event("T-tester-001", description=f"Task launches {PATH_BOLD}")],
        iocs=[_ioc("IOC-tester-001", "172.16.4.10", "ipv4-addr")],
        todos=[_todo("TODO-tester-001", "examine the memory of 172.16.6.30")],
        evidence=[
            {
                "path": "/cases/INC-GROUNDED-1/evidence/wkstn05-triage.vhdx.7z",
                "sha256": SHA_EVIDENCE,
                "description": "triage of 10.99.99.99",
            }
        ],  # fmt: skip
    )


def _r4_body(shape: str, head: str) -> str:
    if shape == "full":
        return (
            "# Incident report\n\n"
            "| Item | Detail |\n|---|---|\n"
            "| Systems examined | wkstn05.example.com, rd01.example.com |\n\n"
            "| File | SHA-256 | Size (bytes) |\n|---|---|---|\n"
            f"| wkstn05-triage.vhdx.7z | {SHA_EVIDENCE} | 473,838,740 |\n\n"
            "| Time (UTC) | Event | Host | Finding |\n|---|---|---|---|\n"
            "| 2023-01-17 14:43:03 | wacsvc logs on by RDP from 172[.]16[.]6[.]18 "
            "| RD01 | F-tester-002 |\n"
            "| 2023-01-20 19:23:38 | ServiceUpdater.exe begins connections to "
            "172.16.4.10:8080 | WKSTN05 | F-tester-001 |\n\n"
            f"ServiceUpdater.exe ran from `{PATH_TICKED}` (F-tester-001, "
            f"IOC-tester-001); the task launched **{PATH_BOLD}** (T-tester-001).\n\n"
            "Not examined: the memory of 172.16.6.30 (TODO-tester-001).\n\n"
            f"Ledger head at the time of writing: sha256:{head}.\n"
        )
    if shape == "findings":
        return (
            "# Findings\n\n"
            f"- **F-tester-001**: `{PATH_TICKED}` on wkstn05.example.com, proxy "
            "172[.]16[.]4[.]10.\n"
            "- **F-tester-002**: RDP logon to rd01.example.com from 172.16.6.18.\n"
        )
    if shape == "timeline":
        return (
            "# Timeline\n\n| Time (UTC) | Event | Record |\n|---|---|---|\n"
            f"| 2026-02-25 08:00:00 | Task launches **{PATH_BOLD}** | T-tester-001 |\n"
        )
    return (  # a short executive summary
        "# Summary\n\nTwo accounts were misused on wkstn05.example.com and "
        "rd01.example.com (F-tester-001, F-tester-002). Open: TODO-tester-001.\n"
    )


SHAPES = ["full", "findings", "timeline", "executive"]  # each a profile


@pytest.mark.parametrize("shape", SHAPES)
def test_r4_real_report_shapes_save_byte_identical(make, shape):
    rs, case, tool = _r4_case(make)
    view = approved_view(case)
    head = next(
        m.group(1)
        for line in verification_block(view)
        if (m := re.match(r"Ledger head .*sha256:([0-9a-f]{64})$", line.strip()))
    )
    body = _r4_body(shape, head)
    want = rs.defang_iocs(body, rs._report_iocs(case, view)).rstrip("\n")
    got = tool["save_report"](filename=f"{shape}.md", content=body, profile=shape)
    saved = _saved(got, case)
    assert saved.startswith(want + "\n\n```"), (saved[: len(want) + 40], want)


# The same, with the base's _sentence_end: the bold path keeps its
# marks and matches no record (the extractor fix is guarded). A backticked
# path is read by the quote reader, the text between its backticks, never by
# _sentence_end: [findings], whose only marked path is backticked, saves
# (the control)
@pytest.mark.parametrize("shape", ["full", "findings", "timeline"])
def test_r4b_with_the_old_sentence_end_the_marked_paths_are_refused(
    make, monkeypatch, shape
):
    rs, case, tool = _r4_case(make)
    head = "0" * 64
    monkeypatch.setattr(rs, "_sentence_end", _base_sentence_end)
    body = _r4_body(shape, head).replace(
        f"\n\nLedger head at the time of writing: sha256:{head}.\n", "\n"
    )
    got = tool["save_report"](filename="r.md", content=body, profile="full")
    if shape == "findings":
        _saved(got, case)
    else:
        assert PATH_TICKED not in _refused(got, case, [PATH_BOLD])


# A manifest of saved reports by sha256
def test_r5_a_manifest_of_saved_reports_by_sha256_saves(make):
    rs, case, tool = make(findings=[_finding("F-tester-001")])
    first = tool["save_report"](
        filename="a.md", content="# A\n\nSee F-tester-001.\n", profile="full"
    )
    _saved(first, case)
    sha = hashlib.sha256((case / "reports" / "a.md").read_bytes()).hexdigest()
    manifest = (
        "# Manifest\n\n| Report | SHA-256 |\n|---|---|\n"
        f"| a.md | {sha} |\n\nThe case's finding is F-tester-001.\n"
    )
    got = tool["save_report"](filename="manifest.md", content=manifest, profile="full")
    _saved(got, case)


# A defanged IOC the record doesn't hold
def test_r6_a_defanged_value_not_in_the_record_is_refused(make):
    rs, case, tool = make(findings=[_finding("F-tester-001")])
    body = "# Report\n\nF-tester-001 fetched hxxp://bad[.]example[.]com/x.\n"
    got = tool["save_report"](filename="r.md", content=body, profile="full")
    _refused(got, case, ["bad.example.com"])


# A value only a TODO holds counts only in a paragraph citing it
@pytest.mark.parametrize(
    "body, outcome",
    [
        ("# Report\n\nSee F-tester-001. Host 198.51.100.44 was not examined.\n\n"
         "Open work: TODO-tester-001.\n", "refused"),
        ("# Report\n\nSee F-tester-001.\n\n"
         "Not examined: 198.51.100.44 (TODO-tester-001).\n", "saved"),
    ],
    ids=["paragraph without the TODO id refused", "paragraph citing the TODO saved"],
)  # fmt: skip
def test_r6b_a_todo_value_needs_its_id_in_the_paragraph(make, body, outcome):
    rs, case, tool = make(
        findings=[_finding("F-tester-001")],
        todos=[_todo("TODO-tester-001", "check the logs of 198.51.100.44")],
    )
    got = tool["save_report"](filename="r.md", content=body, profile="full")
    if outcome == "saved":
        _saved(got, case)
    else:
        _refused(got, case, ["198.51.100.44"])


# Values match as tokens, never as substrings
def test_r6c_an_address_inside_a_longer_one_is_not_grounded(make):
    rs, case, tool = make(
        findings=[_finding("F-tester-001", observation="beacon to 10.0.0.10")]
    )
    body = "# Report\n\nF-tester-001: the beacon went to 10.0.0.1.\n"
    got = tool["save_report"](filename="r.md", content=body, profile="full")
    error = _refused(got, case, [])
    assert re.search(r"10\.0\.0\.1(?!\d)", error), error


# A value only an evidence description holds is not
# grounded; the registry's paths and sha256s are
def test_r6_an_evidence_description_is_not_a_source(make):
    rs, case, tool = _r4_case(make)
    body = f"# Report\n\nF-tester-001; triage {SHA_EVIDENCE} of 10.99.99.99.\n"
    got = tool["save_report"](filename="r.md", content=body, profile="full")
    error = _refused(got, case, ["10.99.99.99"])
    assert SHA_EVIDENCE not in error, error


# save_report records the saved file's sha256 in its audit entry
def test_save_report_records_the_saved_files_sha256(make):
    rs, case, tool = make(findings=[_finding("F-tester-001")])
    got = tool["save_report"](
        filename="r.md", content="# R\n\nSee F-tester-001.\n", profile="full"
    )
    _saved(got, case)
    sha = hashlib.sha256((case / "reports" / "r.md").read_bytes()).hexdigest()
    entries = [
        json.loads(line)
        for line in (case / "audit" / "report-mcp.jsonl").read_text().splitlines()
        if line.strip()
    ]
    saves = [e for e in entries if e.get("tool") == "save_report"]
    assert len(saves) == 1, entries
    assert saves[0]["result_summary"].get("sha256") == sha, saves[0]


# A file written into reports/ by hand has no save record; a save_report
# file and a `vhir report --save` file (its audit entry as vhir-cli writes it) are
# unchanged
def test_r7b_list_reports_marks_only_a_file_no_writer_recorded(make):
    rs, case, tool = make(findings=[_finding("F-tester-001")])
    _saved(
        tool["save_report"](
            filename="mcp.md", content="# R\n\nSee F-tester-001.\n", profile="full"
        ),
        case,
    )
    cli = b"# CLI report\n"
    (case / "reports" / "cli.md").write_bytes(cli)
    entry = {
        "ts": "2026-12-01T00:00:00+00:00",
        "tool": "vhir report --save",
        "params": {"filename": "cli.md"},
        "result_summary": {
            "status": "saved",
            "filename": "cli.md",
            "sha256": hashlib.sha256(cli).hexdigest(),
        },
    }
    with (case / "audit" / "vhir-cli.jsonl").open("a") as f:
        f.write(json.dumps(entry) + "\n")
    (case / "reports" / "hand.md").write_text("# Written by hand\n")
    got = tool["list_reports"]()
    by_name = {r["filename"]: r.get("note") for r in got["reports"]}
    assert by_name == {
        "mcp.md": "unchanged",
        "cli.md": "unchanged",
        "hand.md": UNSAVED,
    }, got


# the report instructions say how a report is saved and what it cites
def test_report_instructions_name_save_report_and_record_ids():
    from sift_common.instructions import REPORT_MCP

    assert "save_report" in REPORT_MCP
    assert "record id" in REPORT_MCP
