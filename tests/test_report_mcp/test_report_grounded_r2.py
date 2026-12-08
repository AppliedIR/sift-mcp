"""An omitted profile is checked
as `full`, as generate_report's default is, and the audit entry shows it was
the default; a profile passed as "" is not an omission and is refused. A
value matches its record as _report_iocs joins a citation to a record
(ioc_types.keys): an approved value stored defanged, in nested brackets or
with hxxp in its name, grounds its live form. All values are synthetic."""

from __future__ import annotations

import json

from .test_report_grounded import _files, _finding, _refused, _saved, make  # noqa: F401


def _save_entries(case) -> list[dict]:
    path = case / "audit" / "report-mcp.jsonl"
    entries = [json.loads(x) for x in path.read_text().splitlines() if x.strip()]
    return [e for e in entries if e.get("tool") == "save_report"]


# An omitted profile is checked as full: rule 3 refuses it on a case with no
# approved finding or timeline event
def test_an_omitted_profile_is_checked_as_full(make):  # noqa: F811
    rs, case, tool = make(findings=[_finding("F-tester-001", status="DRAFT")])
    got = tool["save_report"](filename="r.md", content="# Report\n\nNothing named.\n")
    error = _refused(got, case, ["only a `status` report can be saved"])
    assert "Unknown profile" not in error, error


def test_a_profile_passed_as_empty_text_is_refused(make):  # noqa: F811
    rs, case, tool = make(findings=[_finding("F-tester-001")])
    got = tool["save_report"](
        filename="r.md", content="# Report\n\nSee F-tester-001.\n", profile=""
    )
    _refused(got, case, ["Unknown profile"])


def test_the_audit_entry_shows_an_omitted_profile_was_the_default(make):  # noqa: F811
    rs, case, tool = make(findings=[_finding("F-tester-001")])
    _saved(
        tool["save_report"](filename="a.md", content="# A\n\nSee F-tester-001.\n"), case
    )
    _saved(
        tool["save_report"](
            filename="b.md", content="# B\n\nSee F-tester-001.\n", profile="full"
        ),
        case,
    )
    profiles = [e["params"]["profile"] for e in _save_entries(case)]
    assert profiles == ["full (default)", "full"], profiles


# The approved value stored in nested brackets, or with hxxp in its
# name, grounds its live form, as _report_iocs makes them one IOC
def test_an_approved_value_stored_defanged_grounds_its_live_form(make):  # noqa: F811
    rs, case, tool = make(
        findings=[
            _finding(
                "F-tester-001",
                iocs=[
                    {"type": "domain-name", "value": "evil13[[.]]example.com"},
                    {
                        "type": "url",
                        "value": "hxxp://user[[@]]evil14[[[.]]]example.com/a",
                    },
                    {"type": "domain-name", "value": "hxxp.example.com"},
                ],
            )
        ]
    )
    body = (
        "# Report\n\nF-tester-001: beacon to evil13.example.com and "
        "http://user@evil14.example.com/a, from hxxp.example.com, stored as "
        "http.example.com.\n"
    )
    _saved(tool["save_report"](filename="r.md", content=body, profile="full"), case)


# the same join never makes a substring or a neighbour one IOC
def test_a_defanged_record_does_not_ground_a_neighbour(make):  # noqa: F811
    rs, case, tool = make(
        findings=[
            _finding(
                "F-tester-001",
                iocs=[{"type": "domain-name", "value": "evil13[[.]]example.com"}],
            )
        ]
    )
    body = "# Report\n\nF-tester-001: beacon to evil130.example.com.\n"
    _refused(
        tool["save_report"](filename="r.md", content=body, profile="full"),
        case,
        ["evil130.example.com"],
    )
