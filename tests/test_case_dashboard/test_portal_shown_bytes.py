"""The Portal draws a name holding a byte that isn't UTF-8 as the text \\udcxx
its byte note describes, so two different bytes never look alike.

The portal sends a lone surrogate as the JSON escape \\udcff, and the page's
JSON.parse makes it a lone surrogate again: escapeHtml draws it as the six
characters \\udcff (a valid pair stays one character), as a tool reply shows
it. An edit box keeps the raw text, as saving it sends that text back.

The HTML strings the page builds, under Node; how a browser draws them isn't
tested here.
"""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from .conftest import event, finding
from .test_portal_case_text import V2, _render
from .test_portal_ioc_display import CASE_META, DRIVER, PAGE

pytestmark = pytest.mark.skipif(
    not shutil.which("node"), reason="node is not installed"
)

BYTE = "opened a\udcff.db"  # a\xff.db as Python reads it from disk
SHOWN = "opened a\\udcff.db"  # the six characters \udcff, as the note says
PAIR = "opened \U0001f600.db"  # a valid pair: one character, drawn as it is
CASES = [(BYTE, SHOWN), (PAIR, PAIR)]
IDS = ["lone-byte", "valid-pair"]
NO_DELTA = {"version": 1, "case_id": "C-1", "items": []}


def _card(f: dict) -> str:
    """The finding's card, as renderFinding draws it."""
    run = subprocess.run(
        ["node", "-e", DRIVER], capture_output=True, text=True, timeout=120,
        input=json.dumps({"page": str(PAGE), "findings": [f],
                          "caseMeta": CASE_META, "delta": NO_DELTA}),
    )  # fmt: skip
    assert run.returncode == 0, run.stderr
    return json.loads(run.stdout)[f["id"]]


def _title(text: str) -> str:
    return f'<div class="sticky-title">{text} <span class="edit-pencil"'


def _one(tmp_path, call: str, **scenario) -> str:
    html = _render(tmp_path, V2, {**scenario, "calls": [call]})[call]
    assert not html.startswith("THREW"), html
    return html


@pytest.mark.parametrize("text, drawn", CASES, ids=IDS)
def test_a_finding_title_is_drawn_as_its_note_describes(text, drawn):
    html = _card(finding("F-tester-001", title=text))
    assert _title(drawn) in html, html


@pytest.mark.parametrize("text, drawn", CASES, ids=IDS)
def test_an_ioc_value_is_drawn_as_its_note_describes(tmp_path, text, drawn):
    ioc = {"id": "IOC-tester-001", "value": text, "type": "domain",
           "category": "network", "status": "DRAFT", "source_findings": []}  # fmt: skip
    call = (f"(caseMeta = {{}}, iocsData = {json.dumps([ioc])}, renderIocs(), "
            "document.getElementById('iocsBody').innerHTML)")  # fmt: skip
    html = _one(tmp_path, call)
    assert f'margin-bottom:6px">{drawn}</div>' in html, html


def _event(text: str) -> dict:
    return event("T-tester-001", "F-tester-001", description=text)


FOCUSED = "renderTimelineCompactRow(timelineEvents[0], null, true)"


@pytest.mark.parametrize("text, drawn", CASES, ids=IDS)
def test_a_timeline_description_is_drawn_as_its_note_describes(tmp_path, text, drawn):
    html = _one(tmp_path, FOCUSED, timeline=[_event(text)])
    assert f'<div class="tl-exp-body"><div>{drawn} ' in html, html


def test_a_finding_title_drawn_shown_keeps_the_raw_title_in_its_edit_box(tmp_path):
    """Saving the edit box sends its text: the byte, never the text \\udcff."""
    f = finding("F-tester-001", title=BYTE)
    assert _title(SHOWN) in _card(f)
    call = (
        "(editingField = 'title', "
        "renderEditableField('title', findings[0].title, findings[0], null))"
    )
    html = _one(tmp_path, call, findings=[f])
    assert f'<textarea id="editInput-title">{BYTE}</textarea>' in html, html


def test_a_timeline_description_drawn_shown_keeps_the_raw_text_in_its_edit_box(
    tmp_path,
):
    ev = _event(BYTE)
    assert f'<div class="tl-exp-body"><div>{SHOWN} ' in _one(
        tmp_path, FOCUSED, timeline=[ev]
    )
    call = (
        "renderTimelineEditField('description', "
        "timelineEvents[0].description, 'T-tester-001')"
    )
    html = _one(tmp_path, call, timeline=[ev])
    assert f'padding:6px">{BYTE}</textarea>' in html, html


EMOJI = "\U0001f600"  # one character, two UTF-16 units: a valid pair
HALF = "\\ud83d"  # its first unit alone, as the page shows a lone surrogate


def test_a_long_description_is_never_cut_through_an_emoji(tmp_path):
    """The row cuts a long description at 87 units: with an emoji across the
    cut, the emoji goes, never half of it, which would draw as \\ud83d."""
    text = "x" * 86 + EMOJI + "y" * 10
    call = "renderTimelineCompactRow(timelineEvents[0], null, false)"
    html = _one(tmp_path, call, timeline=[_event(text)])
    assert HALF not in html, html
    assert '<span class="tl-desc">' + "x" * 86 + "...</span>" in html, html


def test_a_long_ioc_value_is_never_cut_through_an_emoji(tmp_path):
    """The IOC table cuts a long value at 37 units, the emoji going whole."""
    ioc = {"id": "IOC-tester-001", "value": "x" * 36 + EMOJI + "y" * 10,
           "type": "domain", "category": "network", "status": "DRAFT",
           "source_findings": []}  # fmt: skip
    call = (f"(caseMeta = {{}}, iocsData = {json.dumps([ioc])}, renderIocs(), "
            "document.getElementById('iocsBody').innerHTML)")  # fmt: skip
    html = _one(tmp_path, call)
    assert HALF not in html, html
    assert '">' + "x" * 36 + "...</td>" in html, html


@pytest.mark.parametrize(
    "kind, chip",
    [("abc" + EMOJI, "ABC"), ("a" + EMOJI + "b", "A" + EMOJI + "B")],
    ids=["emoji-across-the-cut", "emoji-inside-the-cut"],
)  # fmt: skip
def test_a_type_chip_is_never_cut_through_an_emoji(tmp_path, kind, chip):
    """The row's type chip keeps the first 4 units of the event type: an
    emoji across the cut goes whole, one inside it stays whole."""
    ev = event("T-tester-001", "F-tester-001", event_type=kind)
    call = "renderTimelineCompactRow(timelineEvents[0], null, false)"
    html = _one(tmp_path, call, timeline=[ev])
    assert HALF not in html, html
    assert f'<span class="tl-type tl-type-{kind}">{chip}</span>' in html, html


NAME = "jdoe\udcff"  # a name holding a byte, as the page gets it
NAME_SHOWN = "jdoe\\udcff"
OPTIONS = (
    "(populateExaminerFilter(), document.getElementById('{}').children"
    ".map(c => c.value + '|' + c.textContent).join('\\n'))"
)


@pytest.mark.parametrize(
    "field, select",
    [("examiner", "filterExaminer"), ("host", "filterHost"),
     ("affected_account", "filterAccount")],
)  # fmt: skip
def test_a_filter_option_draws_a_byte_shown_and_keeps_its_value_raw(
    tmp_path, field, select
):
    """The option's text is what the examiner reads; its value is what the
    filter compares with the record, so it stays raw."""
    f = finding("F-tester-001", **{field: NAME})
    html = _one(tmp_path, OPTIONS.format(select), findings=[f])
    assert f"{NAME}|{NAME_SHOWN}" in html.split("\n"), html


def test_a_timeline_row_keeps_its_id_raw_in_data_id(tmp_path):
    """The page reads data-id back to find the event: the raw id, never
    its shown form."""
    ev = event("T-tester-\udcff", "F-tester-001")
    html = _one(tmp_path, FOCUSED, timeline=[ev])
    assert 'data-id="T-tester-\udcff"' in html, html
    assert 'data-id="T-tester-\\udcff"' not in html, html
