"""A portal edit that carries a rejection reason is refused, by name.

Only a reject line signs a reason. An edit of a REJECTED item keeps it
REJECTED, and the edit's reason was written over the item's while the edit
line signed none. The plan now refuses the entry, so nothing is signed or
written; an edit without a reason is signed as before. Values are synthetic.
"""

from __future__ import annotations

import pytest
from vhir_cli import ledger
from vhir_cli.ledger_verify import verify_case

from .conftest import enrol, finding, reviewed

TITLE = {"title": {"original": "title F-steve-001", "modified": "better title"}}


@pytest.fixture
def rejected(portal):
    enrol("steve")
    portal.write("findings.json", [finding("F-steve-001")])
    portal.write("timeline.json", [])
    r = portal.sign_all(
        [reviewed(portal, "F-steve-001", "reject", rejection_reason="benign")]
    )
    assert r.status_code == 200, r.text
    return portal


def _snapshot(portal) -> dict:
    out = {p.name: p.read_bytes() for p in portal.dir.iterdir() if p.is_file()}
    out["<chain>"] = ledger.chain_path("C-1").read_bytes()
    return out


def test_an_edit_carrying_a_reason_is_refused_and_nothing_is_written(rejected):
    before = _snapshot(rejected)
    e = reviewed(rejected, "F-steve-001", "edit", modifications=TITLE,
                 rejection_reason="confirmed benign by IT")  # fmt: skip
    r = rejected.sign_all([e])
    assert r.json().get("code") == "PLAN_CHANGED", r.text
    assert "an edit can't carry rejection_reason" in r.json()["error"], r.text
    assert _snapshot(rejected) == before
    assert rejected.item("F-steve-001")["rejection_reason"] == "benign"
    assert verify_case(rejected.dir).exit_code == 0


def test_control_a_reason_field_is_refused_as_unknown(rejected):
    before = _snapshot(rejected)
    e = reviewed(rejected, "F-steve-001", "edit", modifications=TITLE, reason="x")
    r = rejected.plan([e])
    assert r.status_code == 400, r.text
    assert "Unknown fields in delta item: reason" in r.json()["error"], r.text
    assert _snapshot(rejected) == before


def test_control_an_edit_without_a_reason_is_signed(rejected):
    e = reviewed(rejected, "F-steve-001", "edit", modifications=TITLE)
    r = rejected.sign_all([e])
    assert r.status_code == 200, r.text
    line = rejected.chain()[-1]
    assert (line["decision"], line["status_after"]) == ("edit", "REJECTED"), line
    f = rejected.item("F-steve-001")
    assert (f["title"], f["rejection_reason"]) == ("better title", "benign")
    assert verify_case(rejected.dir).exit_code == 0


def test_a_signed_edit_writes_no_reason_even_if_one_reaches_the_writer(
    rejected, monkeypatch
):
    """Past the plan's refusal, the writer still takes a reason from a reject
    decision only: an edit of a REJECTED item keeps the item's reason."""
    from case_dashboard import signing

    real = signing._direct

    def carrying_a_reason(*args, **kwargs):
        direct, refused = real(*args, **kwargs)
        for d in direct:
            if d.decision == "edit":
                d.reason = "confirmed benign by IT"
        return direct, refused

    monkeypatch.setattr(signing, "_direct", carrying_a_reason)
    e = reviewed(rejected, "F-steve-001", "edit", modifications=TITLE)
    r = rejected.sign_all([e])
    assert r.status_code == 200, r.text
    line = rejected.chain()[-1]
    assert (line["decision"], line.get("rejection_reason")) == ("edit", None), line
    f = rejected.item("F-steve-001")
    assert (f["title"], f["rejection_reason"]) == ("better title", "benign")
    assert verify_case(rejected.dir).exit_code == 0
