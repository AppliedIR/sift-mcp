"""The examiner is told what a name with a byte that isn't UTF-8 means, and where.

The AI is given one line, NOTE, with a reply holding such a name. vhir
approve and review print that line under a finding or event holding one,
before the prompt, after the fields that hold it (the one it's drawn under may
not); the portal's case summary carries the same line by the item's id, and
the page shows it under the title or description, and in the IOCs tab under
the IOC's value (the HTML string renderIocs builds, run under Node). How a
browser draws that line isn't tested here.
"""

from __future__ import annotations

import json
import shutil

import pytest
from shown_replies import NOTE
from vhir_cli.commands import approve

from .conftest import event, finding
from .test_portal_case_text import V2, _render

BYTE = "evidence/a\udcff.db"  # a\xff.db as Python reads it from disk
EX = "tester"
MINE = {"examiner": EX, "created_by": EX}
ITEMS = {
    "finding": (finding("F-tester-001", title="opened " + BYTE, **MINE),
                finding("F-tester-002", title="opened b.db", **MINE)),
    "event": (event("T-tester-001", "F-tester-001", description="opened " + BYTE, **MINE),
              event("T-tester-002", "F-tester-002", description="opened b.db", **MINE)),
}  # fmt: skip
FIELD = {"finding": "title", "event": "description"}
TWO = finding(
    "F-tester-003",
    title="opened " + BYTE,
    artifacts=[{"source": "/x", "content": "read " + BYTE}],
    **MINE,
)  # bytes in two fields, one not drawn under


def _shown(item, show):
    if show == "review":
        approve._print_pending_item(item, [])
    else:
        approve._display_item(item)


@pytest.mark.parametrize("show", ["review", "approve"])
@pytest.mark.parametrize("kind", ["finding", "event"])
def test_the_cli_says_it_once_under_an_item_holding_a_byte_and_never_else(
    capsys, kind, show
):
    for item, want in zip(ITEMS[kind], (1, 0), strict=True):
        _shown(item, show)
        out = capsys.readouterr().out
        assert out.count(NOTE) == want, item["id"]
        if want:
            assert f"In {FIELD[kind]}: {NOTE}" in out, out


@pytest.mark.parametrize("show", ["review", "approve"])
def test_the_cli_names_both_fields_of_an_item_holding_bytes_in_two(capsys, show):
    _shown(TWO, show)
    out = capsys.readouterr().out
    assert out.count(NOTE) == 1, out
    assert f"In title, artifacts[0].content: {NOTE}" in out, out


def test_the_portal_summary_carries_it_for_the_item_holding_a_byte(portal):
    portal.write("findings.json", [*ITEMS["finding"], TWO])
    portal.write("timeline.json", list(ITEMS["event"]))
    r = portal.get("/api/case", EX)
    assert r.status_code == 200, r.text[:200]
    notes = r.json()["verification"].get("byte_notes")
    assert notes == {
        "F-tester-001": f"In title: {NOTE}",
        "T-tester-001": f"In description: {NOTE}",
        "F-tester-003": f"In title, artifacts[0].content: {NOTE}",
    }


IOCS = [{"id": "IOC-tester-001", "value": "evil\udcff.example.com", "type": "domain",
         "category": "network", "status": "DRAFT", "source_findings": []},
        {"id": "IOC-tester-002", "value": "evil.example.com", "type": "domain",
         "category": "network", "status": "DRAFT", "source_findings": []}]  # fmt: skip


@pytest.mark.skipif(not shutil.which("node"), reason="node is not installed")
def test_the_portal_ioc_tab_shows_it_under_the_ioc_holding_a_byte(portal, tmp_path):
    """The page's renderIocs, given what /api/case and /api/iocs serve."""
    portal.write("iocs.json", IOCS)
    meta, iocs = portal.get("/api/case", EX), portal.get("/api/iocs", EX)
    assert (meta.status_code, iocs.status_code) == (200, 200), (
        meta.text[:200],
        iocs.text[:200],
    )
    assert meta.json()["verification"]["byte_notes"] == {
        "IOC-tester-001": f"In value: {NOTE}"
    }
    call = (f"(caseMeta = {json.dumps(meta.json())}, iocsData = {json.dumps(iocs.json())}, "
            "renderIocs(), document.getElementById('iocsBody').innerHTML)")  # fmt: skip
    html = _render(tmp_path, V2, {"calls": [call]})[call]
    shown = NOTE.replace("&", "&amp;").replace(
        "'", "&#39;"
    )  # escapeHtml: no < > " in NOTE
    assert html.count(shown) == 1, html
    rows = html.split('<tr class="ioc-detail"')[1:]
    assert [r.count(f"In value: {shown}") for r in rows] == [1, 0], html
