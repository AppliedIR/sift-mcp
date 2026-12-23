"""In the Portal too, only a direct decision makes a staged entry already decided.

The same rule as `vhir approve --review` (`decide.signers`): an edit, a cascade,
or an approve signed before its evidence failed a check never drops a staged
approve; the plan asks for its reason and it is signed. An entry with no
examiner's name is the signed-in examiner's, at plan and at commit. Values are
synthetic.
"""

from __future__ import annotations

import json
import subprocess

import pytest
from vhir_cli.ledger_verify import approved_view, verify_case

from .conftest import enrol, entry, event, finding, reviewed
from .test_portal_already_decided import DIALOG, _without_decided
from .test_portal_approval_checks import case as evidence  # noqa: F401
from .test_portal_approval_checks import change_root
from .test_portal_sign_block import _node, block

FID = "F-steve-001"
OLD, NEW = "Known tamper by the lab", "Checked against the original media"


@pytest.fixture
def case(portal):
    enrol("steve")
    portal.write("findings.json", [
        finding(FID, timeline_event_id="T-steve-001"), finding("F-steve-002"),
    ])  # fmt: skip
    portal.write("timeline.json", [event("T-steve-001", FID)])
    portal.write("iocs.json", [])
    return portal


def _sign(case, entries, examiner="steve", reasons=None):
    """Plan with `reasons` (item id: text, for the checks that fail now), then
    sign and commit, as the dialog does."""
    body = {"entries": entries, "include_others": []}
    r = case.post("/api/commit/plan", body, examiner)
    if reasons and r.status_code == 409:
        failed = {i["id"]: i["failed_sha256"] for i in r.json()["items"]}
        body["approval_override_reasons"] = {
            i: {"reason": text, "failed_sha256": failed[i]}
            for i, text in reasons.items()
        }
        r = case.post("/api/commit/plan", body, examiner)
    if r.status_code != 200:
        return r
    key = case.login(r.json(), examiner)
    return case.commit(r.json(), case.sign(r.json(), key.json(), examiner), examiner)


def _mine(case, item_id=FID, action="approve", by="steve", **extra):
    e = reviewed(case, item_id, action, **extra)
    return dict(e, staged_by=by) if by else e


def _pending(case):
    return [e["id"] for e in case.read("pending-reviews.json")["items"]]


def _title(case, to):
    return {"title": {"original": case.item(FID)["title"], "modified": to}}


def _asked_then_signed(case):
    """The staged approve is refused for its checks, not as already decided; with
    a reason it is signed and leaves the file."""
    e = _mine(case)
    case.stage(e)
    r = case.plan([e])
    assert (r.status_code, r.json()["code"]) == (409, "CHECKS_FAILED"), r.text
    assert _pending(case) == [FID]
    before = len(case.chain())
    r = _sign(case, [e], reasons={FID: NEW})
    assert r.status_code == 200, r.text
    (line,) = case.chain()[before:]
    assert (line["decision"], line["examiner"]) == ("approve", "steve")
    assert line["approval_override_reason"] == NEW and _pending(case) == []
    assert verify_case(case.dir).verdict(FID).status == "VALID"


def test_an_approve_after_the_stagers_edit_asks_for_its_reason(evidence):  # noqa: F811
    enrol("ana")
    change_root(evidence)
    theirs = _mine(evidence, by="ana")
    evidence.stage(theirs)
    assert _sign(evidence, [theirs], "ana", {FID: OLD}).status_code == 200
    edit = _mine(evidence, action="edit", modifications=_title(evidence, "x"))
    evidence.stage(edit)
    assert _sign(evidence, [edit]).status_code == 200
    assert evidence.chain()[-1]["decision"] == "edit"
    _asked_then_signed(evidence)


def test_an_approve_whose_evidence_fails_since_asks_for_its_reason(evidence):  # noqa: F811
    e = _mine(evidence)
    evidence.stage(e)
    assert _sign(evidence, [e]).status_code == 200
    change_root(evidence)
    _asked_then_signed(evidence)


@pytest.mark.parametrize("fails", [False, True], ids=["nothing fails", "its reason"])
def test_a_leftover_of_the_same_decision_still_goes_unsigned(evidence, fails):  # noqa: F811
    if fails:
        change_root(evidence)
    e = _mine(evidence)
    evidence.stage(e)
    assert _sign(evidence, [e], reasons={FID: OLD}).status_code == 200
    signed = len(evidence.chain())
    leftover = _mine(evidence)
    evidence.stage(leftover)
    r = evidence.plan([leftover])
    assert (r.status_code, r.json()["code"]) == (409, "ALREADY_DECIDED"), r.text
    assert _pending(evidence) == [] and len(evidence.chain()) == signed


def test_a_direct_approve_after_a_cascade_is_signed_and_reported(case):
    assert _sign(case, [_mine(case)]).status_code == 200
    assert case.chain()[-1]["coupled_from"] == FID  # T-steve-001, through its finding
    items = case.read("findings.json")
    items[0]["title"] = "Altered since"
    case.write("findings.json", items)
    assert approved_view(case.dir)["timeline"] == []
    e = _mine(case, "T-steve-001")
    case.stage(e)
    r = _sign(case, [e])
    assert r.status_code == 200, r.text
    assert (case.chain()[-1]["item_id"], case.chain()[-1]["coupled_from"]) == (
        "T-steve-001", None,
    )  # fmt: skip
    assert [t["id"] for t in approved_view(case.dir)["timeline"]] == ["T-steve-001"]


def test_a_cascade_signed_in_a_commit_leaves_a_staged_approve_pending(case):
    e = _mine(case)
    case.stage(e, dict(entry("T-steve-001"), staged_by="steve"))
    r = _sign(case, [e])
    assert [c["id"] for c in r.json()["cascades"]] == ["T-steve-001"], r.text
    assert _pending(case) == ["T-steve-001"]


def test_an_edit_signed_in_a_commit_leaves_a_staged_approve_pending(case):
    assert _sign(case, [_mine(case)]).status_code == 200
    edit = _mine(case, action="edit", modifications=_title(case, "x"))
    approve = dict(entry(FID), staged_by="steve")
    case.stage(edit, approve)
    assert _sign(case, [edit]).status_code == 200
    assert case.read("pending-reviews.json")["items"] == [approve]


def test_an_entry_with_no_name_is_removed_when_the_plan_says_so(case):
    assert _sign(case, [_mine(case)]).status_code == 200
    unnamed, live = _mine(case, by=None), _mine(case, "F-steve-002")
    case.stage(unnamed, live)
    r = case.plan([unnamed, live])
    assert (r.status_code, r.json()["code"]) == (409, "ALREADY_DECIDED"), r.text
    assert r.json()["items"] == [{"id": FID, "staged_by": "steve"}]
    assert _pending(case) == ["F-steve-002"]  # gone from the file, as it says
    rest = _without_decided([unnamed, live], r.json()["items"], "steve")
    assert rest == [live] and case.plan(rest).status_code == 200


def test_an_entry_with_no_name_goes_when_its_decision_is_signed(case):
    case.stage(entry(FID, note=""), _mine(case, "F-steve-002"))
    assert _sign(case, [_mine(case)]).status_code == 200
    assert _pending(case) == ["F-steve-002"]


def test_an_entry_whose_id_is_a_list_never_makes_a_commit_fail(case):
    odd = dict(entry("F-steve-002"), id=["F-steve-002"], type="finding")
    e = _mine(case)
    case.stage(odd, e)
    r = _sign(case, [e])
    assert r.status_code == 200 and "warning" not in r.json(), r.text
    assert case.read("pending-reviews.json")["items"] == [odd]
    assert verify_case(case.dir).exit_code == 0


def test_the_dialog_forgets_the_reason_of_an_entry_already_decided():
    """A reason was typed for F-steve-001, which the next plan says is already
    decided: that list and its text go, and both the button that was there and a
    ticked entry plan again with reasons only for the entries they send."""

    def e(item_id, by):
        return {"id": item_id, "type": "finding", "action": "approve", "staged_by": by}

    items = [e(FID, "steve"), e("F-steve-002", "steve"), e("F-ana-001", "ana")]
    replies = [
        {"status": 409, "data": {"code": "CHECKS_FAILED", "error": "x", "items": [
            {"id": i, "checks": {"items": []}, "failed_sha256": "0"} for i in (FID, "F-steve-002")]}},
        {"status": 409, "data": {"code": "ALREADY_DECIDED", "error": "gone",
                                 "items": [{"id": FID, "staged_by": "steve"}]}},
        *[{"status": 500, "data": {"error": "stop"}}] * 2,
    ]  # fmt: skip
    drive = DIALOG.replace(".entries.map(e => e.id)", "").replace(
        "  for (const i of input.ticks)",
        "  const again = async () => { await el('commitReplan').onclick(); "
        "seen.push([el('commitList').innerHTML, el('commitSummary').textContent]); };\n"
        "  el('commitList').querySelectorAll = () => [...el('commitList').innerHTML"
        '.matchAll(/data-reason="([^"]+)"/g)].map(m => ({value: \'typed\', dataset: {reason: m[1]}}));\n'
        "  await again(); await again();\n  for (const i of input.ticks)",
    )
    script = ("var API_BASE = ''; function apiHeaders() { return {}; }\n"
              "function escapeRaw(s) { return String(s); }\n" + block() + drive)  # fmt: skip
    r = subprocess.run([_node(), "-e", script], capture_output=True, text=True, timeout=60,
                       input=json.dumps({"items": items, "replies": replies, "ticks": [0]}))  # fmt: skip
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    _, typed, pressed, after = out["posted"]
    assert out["seen"][1] == ["", ""]  # once F-steve-001 was said to be decided
    assert [x["id"] for x in pressed["entries"]] == ["F-steve-002"]
    assert list(pressed["approval_override_reasons"]) == ["F-steve-002"]
    assert sorted(typed["approval_override_reasons"]) == [FID, "F-steve-002"]
    assert [x["id"] for x in after["entries"]] == ["F-steve-002", "F-ana-001"]
    assert list(after["approval_override_reasons"]) == ["F-steve-002"]
