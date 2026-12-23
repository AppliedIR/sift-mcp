"""A staged decision already signed is removed, never signed again.

A Portal approve that couldn't be signed outlived `vhir approve` of the same
finding and the next Commit signed it again. An entry is already decided only
when its item's own valid latest line gives the status it would and was signed
by the examiner who staged it (`decide.moot`): the plan removes such an entry
and refuses only that dialog (ALREADY_DECIDED), and the page drops it from its
copies so signing again sends the rest. A commit takes out its examiner's other
entries for the ids it signed. A status nothing valid backs signs, since
approving again is verify's repair. Values are synthetic.
"""

from __future__ import annotations

import json
import subprocess

import pytest
from vhir_cli import decide
from vhir_cli.ledger_verify import verify_case

from .conftest import enrol, finding, reviewed
from .test_portal_sign_block import _node, block


@pytest.fixture
def case(portal):
    enrol("steve")
    enrol("ana")
    portal.write("findings.json", [finding("F-steve-001"), finding("F-steve-002")])
    portal.write("timeline.json", [])
    return portal


def _sign(case, item_id="F-steve-001", action="approve", **extra):
    e = reviewed(case, item_id, action, **extra)
    case.stage(dict(e, staged_by="steve"))
    r = case.sign_all([e])
    assert r.status_code == 200, r.text


def _patch(case, item_id="F-steve-001", **fields):
    items = case.read("findings.json")
    for x in items:
        if x["id"] == item_id:
            x.update(fields)
    case.write("findings.json", items)


def _ids(case):
    return [e["id"] for e in case.read("pending-reviews.json")["items"]]


def _lines(case):
    return [(ln["item_id"], ln["decision"]) for ln in case.chain()]


def _without_decided(items, gone, examiner):
    """The page's own filter, run in Node."""
    script = block() + (
        "\nconst i = JSON.parse(require('fs').readFileSync(0, 'utf8'));"
        "\nprocess.stdout.write(JSON.stringify(VHIR_SIGN._test.withoutDecided(i.items, i.gone, i.examiner)));"
    )
    out = subprocess.run(
        [_node(), "-e", script],
        input=json.dumps({"items": items, "gone": gone, "examiner": examiner}),
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(out.stdout)


ROWS = {  # the first decision, and the leftover staged after it
    "an approve of an approved finding": ("approve", {}, "approve", {}),
    "a reject of a rejected finding, same reason": (
        "reject",
        {"rejection_reason": "noise"},
        "reject",
        {"rejection_reason": "noise"},
    ),
}


@pytest.mark.parametrize("row", ROWS, ids=list(ROWS))
def test_a_leftover_is_removed_and_the_page_signs_the_rest(case, row):
    first, first_extra, again, again_extra = ROWS[row]
    _sign(case, "F-steve-001", first, **first_extra)
    signed = _lines(case)
    leftover = dict(
        reviewed(case, "F-steve-001", again, **again_extra), staged_by="steve"
    )
    live = dict(reviewed(case, "F-steve-002"), staged_by="steve")
    case.stage(leftover, live)
    r = case.plan([leftover, live])  # as the page posts them
    assert r.status_code == 409 and r.json()["code"] == "ALREADY_DECIDED", r.text
    assert r.json()["items"] == [{"id": "F-steve-001", "staged_by": "steve"}]
    assert _ids(case) == ["F-steve-002"] and _lines(case) == signed  # nothing signed
    rest = _without_decided([leftover, live], r.json()["items"], "steve")
    assert rest == [live]
    r = case.sign_all(rest)
    assert r.status_code == 200, r.text
    assert _lines(case) == signed + [("F-steve-002", "approve")]
    assert _ids(case) == []
    assert verify_case(case.dir).exit_code == 0


def _altered(case):
    _sign(case)
    _patch(case, title="changed after signing")


def _no_line(case):
    _patch(
        case,
        status="APPROVED",
        approved_by="steve",
        approved_at="2026-10-04T00:00:00+00:00",
    )


def _revoked(case):
    _sign(case, action="reject", rejection_reason="noise")
    _patch(case, status="APPROVED")


REPAIRS = {
    "ALTERED_AFTER_APPROVAL": _altered,
    "APPROVED_NO_LINE": _no_line,
    "REVOKED": _revoked,
}


@pytest.mark.parametrize("state", REPAIRS, ids=list(REPAIRS))
def test_approving_again_in_the_portal_repairs_what_verify_reports(case, state):
    REPAIRS[state](case)
    v = verify_case(case.dir)
    assert (v.verdict("F-steve-001").status, v.exit_code) == (state, 2)
    before = len(case.chain())
    e = reviewed(case, "F-steve-001")
    case.stage(dict(e, staged_by="steve"))
    r = case.sign_all([e])
    assert r.status_code == 200, r.text
    assert _lines(case)[before:] == [("F-steve-001", "approve")]
    v = verify_case(case.dir)
    assert (v.verdict("F-steve-001").status, v.exit_code) == ("VALID", 0)


def test_a_commit_leaves_another_examiners_entry_theirs(case):
    mine = reviewed(case, "F-steve-001")
    theirs = dict(reviewed(case, "F-steve-001"), staged_by="ana")
    case.write(
        "pending-reviews.json",
        {"case_id": "C-1", "items": [dict(mine, staged_by="steve"), theirs]},
    )
    r = case.sign_all([mine])
    assert r.status_code == 200, r.text
    assert case.read("pending-reviews.json")["items"] == [theirs]


def test_a_pending_file_that_cant_be_written_is_the_usual_refusal(case, monkeypatch):
    _sign(case)
    leftover = dict(reviewed(case, "F-steve-001"), staged_by="steve")
    case.stage(leftover)

    def full(*_a, **_k):
        raise OSError("disk full")

    monkeypatch.setattr(decide, "_write_delta", full)
    r = case.plan([leftover])
    assert (r.status_code, r.json()["code"]) == (500, "WRITE_FAILED"), r.text
    assert _ids(case) == ["F-steve-001"]


def test_a_case_file_unreadable_under_the_lock_is_the_usual_refusal(case, monkeypatch):
    """The plan never says an entry was removed when it couldn't remove it."""
    _sign(case)
    leftover = dict(reviewed(case, "F-steve-001"), staged_by="steve")
    case.stage(leftover)
    signers = decide.signers

    def then_unreadable(*a, **k):  # between the plan's first read and the lock
        out = signers(*a, **k)
        path = case.dir / "findings.json"
        path.chmod(0o644)  # a commit leaves it read-only
        path.write_text("{not json")
        return out

    monkeypatch.setattr(decide, "signers", then_unreadable)
    r = case.plan([leftover])
    assert (r.status_code, r.json()["code"]) == (409, "CASE_FILE_UNREADABLE"), r.text
    assert _ids(case) == ["F-steve-001"]


def test_an_entry_already_signed_and_cleared_elsewhere_is_never_signed_again(case):
    """The page still holds an approve its examiner signed and cleared meanwhile
    (`vhir approve`, another tab): posting it signs nothing."""
    _sign(case)  # signed, and gone from pending reviews
    signed = _lines(case)
    stale = dict(reviewed(case, "F-steve-001"), staged_by="steve")
    live = dict(reviewed(case, "F-steve-002"), staged_by="steve")
    case.stage(live)
    r = case.plan([stale, live])
    assert (r.status_code, r.json()["code"]) == (409, "ALREADY_DECIDED"), r.text
    assert _lines(case) == signed and _ids(case) == ["F-steve-002"]


DIALOG = """
const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const els = {}, posted = [], seen = [];
let boxes = [];
function el(id) {
  return els[id] || (els[id] = {id: id, style: {}, value: '', innerHTML: '', textContent: '',
    classList: {on: {}, add(c) { this.on[c] = 1; }, remove(c) { delete this.on[c]; }, contains(c) { return !!this.on[c]; }},
    querySelectorAll() {
      if (id !== 'commitOthers') return [];
      boxes = [...this.innerHTML.matchAll(/data-other="(\\d+)"/g)].map(m => ({dataset: {other: m[1]}, checked: false}));
      return boxes;
    }});
}
global.document = {getElementById: el};
global.window = {};
global.fetch = async (path, o) => {
  posted.push(JSON.parse(o.body).entries.map(e => e.id));
  const r = input.replies.shift();
  return {status: r.status, json: async () => r.data};
};
var caseMeta = {case_id: 'C-1', signing: {signing_available: true, examiner: 'steve'}};
var findings = [], timelineEvents = [], iocsData = [], delta = {items: input.items}, buttons = 0;
function escapeHtml(s) { return String(s); }
function updateCommitButton() { buttons++; }
const look = () => seen.push({said: el('commitError').textContent, others: el('commitOthers').innerHTML,
  left: delta.items.map(e => e.id), sign: !el('commitSubmitBtn').disabled, buttons: buttons});
(async () => {
  await VHIR_SIGN.open(); look();
  for (const i of input.ticks) { const b = boxes[i]; b.checked = true; await b.onchange(); look(); }
  process.stdout.write(JSON.stringify({posted, seen}));
})().catch(e => { process.stderr.write(String(e.stack || e)); process.exit(1); });
"""


def test_the_open_dialog_drops_what_was_already_decided():
    """The page's own ALREADY_DECIDED handler: the named entries leave the page and
    the open dialog, and an old tick never carries over to another entry."""

    def e(n, by):
        return {
            "id": f"F-{by}-00{n}",
            "type": "finding",
            "action": "approve",
            "staged_by": by,
        }

    def gone(*items):
        return {"status": 409, "data": {"code": "ALREADY_DECIDED", "error": "gone",
                "items": [{"id": x["id"], "staged_by": x["staged_by"]} for x in items]}}  # fmt: skip

    s1, s2, a1, a2, a3 = (
        e(1, "steve"),
        e(2, "steve"),
        e(1, "ana"),
        e(2, "ana"),
        e(3, "ana"),
    )
    replies = [{"status": 500, "data": {"error": "x"}}, gone(s1, a1), gone(a2, a3)]
    script = (
        "var API_BASE = ''; function apiHeaders() { return {}; }\n" + block() + DIALOG
    )
    r = subprocess.run([_node(), "-e", script], capture_output=True, text=True, timeout=60,
                       input=json.dumps({"items": [s1, s2, a1, a2, a3], "replies": replies, "ticks": [0, 1]}))  # fmt: skip
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["posted"] == [
        ["F-steve-001", "F-steve-002"],
        ["F-steve-001", "F-steve-002", "F-ana-001"],
        ["F-steve-002", "F-ana-003"],  # not F-ana-002, now where F-ana-001 was ticked
    ]
    _, first, second = out["seen"]
    assert first["said"] == "ALREADY_DECIDED: gone" and not first["sign"]
    assert first["left"] == ["F-steve-002", "F-ana-002", "F-ana-003"]
    assert "F-ana-001" not in first["others"] and "F-ana-002" in first["others"]
    assert first["buttons"] == 1  # the page's Commit button is judged again
    assert second["left"] == ["F-steve-002"] and second["others"] == ""


def test_another_examiners_approve_before_the_lock_leaves_the_entry(case, monkeypatch):
    """steve's leftover approve of F-steve-001 is judged already decided (his own
    line). Before the plan takes the lock, ana signs the same approve, so the latest
    valid line is hers: steve's entry stays and nothing is refused as decided."""
    _sign(case)
    leftover = dict(reviewed(case, "F-steve-001"), staged_by="steve")
    theirs = dict(reviewed(case, "F-steve-001"), staged_by="ana")
    case.stage(leftover, theirs)
    signers, calls = decide.signers, []

    def then_ana_signs(*a, **k):  # the plan's first read, before its lock
        out = signers(*a, **k)
        calls.append(1)
        if len(calls) == 1:
            r = case.sign_all([theirs], examiner="ana")
            assert r.status_code == 200, r.text
        return out

    monkeypatch.setattr(decide, "signers", then_ana_signs)
    r = case.plan([leftover])
    assert r.json().get("code") != "ALREADY_DECIDED", r.text
    assert verify_case(case.dir).verdict("F-steve-001").examiner == "ana"
    assert _ids(case) == ["F-steve-001"]  # steve's entry; ana's left when she signed
