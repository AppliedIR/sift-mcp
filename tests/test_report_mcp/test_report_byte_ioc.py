"""A report from an approved finding whose IOC holds bytes that aren't UTF-8.

The AI only ever sees such an IOC in its shown form, the text \\udcxx, so a
report it writes names it that way. save_report defanged only the exact
value, so the shown form was saved live; generate_report failed to send its
reply at all. Now each IOC is defanged in both forms, and the report data is
sent shown, with the line saying what that means.
"""

from __future__ import annotations

import json

from report_mcp.server import create_server
from shown_replies import holds, noted, reply
from vhir_signing import sign_approved

from .test_server import case_dir  # noqa: F401

IOC = "evil\udcff.example.com"  # evil\xff.example.com as read from disk
SHOWN = "evil\\udcff.example.com"
DEFANGED = "evil\\udcff[.]example[.]com"  # the shown form, defanged


def _with_byte_ioc(case, iocs=None, records=None, **fields):
    path = case / "findings.json"
    findings = json.loads(path.read_text())
    f = next(x for x in findings if x["id"] == "F-tester-003")
    f["iocs"] = {"Domain": ["evil.example.com", IOC]} if iocs is None else iocs
    f.update(fields)
    path.chmod(0o644)
    path.write_text(json.dumps(findings))  # the escape \udcff on disk
    if records is not None:  # iocs.json, as the case holds it
        (case / "iocs.json").write_text(json.dumps(records))
    sign_approved(case, "tester")  # re-signed as edited, so it's reported


def _saved(case, content):
    texts = reply(create_server(), "save_report", filename="r.md", content=content,
                  profile="full")  # fmt: skip
    (out,) = [json.loads(t) for t in texts if t.lstrip().startswith("{")]
    assert out.get("status") == "saved", out
    return (case / "reports" / "r.md").read_bytes().decode("utf-8")


def test_a_saved_report_defangs_the_shown_form_too(case_dir):  # noqa: F811
    _with_byte_ioc(case_dir)
    content = f"# Report\n\nDomains: evil.example.com and {SHOWN}\n"
    texts = reply(create_server(), "save_report", filename="r.md", content=content,
                  profile="full")  # fmt: skip
    (out,) = [json.loads(t) for t in texts if t.lstrip().startswith("{")]
    assert out.get("status") == "saved", out
    saved = (case_dir / "reports" / "r.md").read_bytes().decode("utf-8")
    assert "evil.example.com" not in saved
    assert SHOWN not in saved


def test_report_data_naming_the_byte_is_sent_shown(case_dir):  # noqa: F811
    _with_byte_ioc(case_dir)
    texts = reply(create_server(), "generate_report", profile="full")
    assert texts and not any(t.startswith("Error executing") for t in texts)
    assert holds(texts, SHOWN)
    assert noted(texts) == 1


def test_a_stored_finding_holding_the_byte_is_saved_shown_and_defanged(case_dir):  # noqa: F811
    """Its title reaches the saved block from findings.json, not from the AI:
    saved, never refused, with the byte shown as the AI sees it and defanged."""
    _with_byte_ioc(case_dir, title=f"Beacon to {IOC}")
    saved = _saved(case_dir, "# Report\n\nSee the provenance below.\n")
    assert DEFANGED in saved
    assert SHOWN not in saved and "evil?.example.com" not in saved


def test_a_typed_ioc_record_holding_the_byte_is_defanged_in_the_shown_form(case_dir):  # noqa: F811
    # approved (signed below): a value the report names is grounded only by an
    # approved record, and this record is its only holder
    record = {"id": "I-tester-001", "type": "domain-name", "value": IOC,
              "status": "APPROVED", "source_findings": ["F-tester-003"]}  # fmt: skip
    _with_byte_ioc(case_dir, iocs=[], records=[record])
    saved = _saved(case_dir, f"# Report\n\nBeaconed to {SHOWN}.\n")
    assert f"Beaconed to {DEFANGED}." in saved


def test_a_typed_record_stored_defanged_is_defanged_once_in_the_shown_form(case_dir):  # noqa: F811
    """Stored as written defanged, the byte raw: its live shown form is
    defanged, and its defanged shown form isn't defanged again."""
    record = {"id": "I-tester-001", "type": "domain-name",
              "value": "evil\udcff[.]example[.]com", "status": "APPROVED",
              "source_findings": ["F-tester-003"]}  # fmt: skip
    _with_byte_ioc(case_dir, iocs=[], records=[record])
    saved = _saved(case_dir, f"# Report\n\nBeaconed to {SHOWN}, then {DEFANGED}.\n")
    assert f"Beaconed to {DEFANGED}, then {DEFANGED}." in saved


def test_text_holding_the_byte_raw_is_saved_shown_and_defanged(case_dir):  # noqa: F811
    """Saved as a reply shows it, never refused for not being UTF-8."""
    _with_byte_ioc(case_dir)
    saved = _saved(case_dir, f"# Report\n\nBeaconed to {IOC}.\n")
    assert f"Beaconed to {DEFANGED}." in saved


def test_guard_a_name_holding_the_byte_with_no_type_stays_as_written(case_dir):  # noqa: F811
    """GUARD: a plain IOC value names no type, and a name could be a file."""
    _with_byte_ioc(case_dir, iocs=[IOC])
    saved = _saved(case_dir, f"# Report\n\nFound {SHOWN}.\n")
    assert f"Found {SHOWN}." in saved
