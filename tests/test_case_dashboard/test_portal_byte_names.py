"""The portal with a finding naming a file whose name holds bytes that aren't
UTF-8.

The finding is saved with the JSON escape \\udcff and read back as a lone
surrogate. The portal's JSON replies wrote it as UTF-8, which can't hold it,
so each read was a 500 and the finding couldn't be reviewed. Now the replies
are ASCII JSON carrying the exact text, and the finding is approved, signed
and verified, with or without an edit, as any other.
"""

from __future__ import annotations

import json

import pytest
from vhir_cli.ledger_verify import verify_case

from .conftest import enrol, event, finding, reviewed

BYTE = "evidence/a\udcff.db"  # a\xff.db as Python reads it from disk
EX = "tester"
MINE = {"examiner": EX, "created_by": EX}
FID = "F-tester-001"
TITLE = "opened " + BYTE


@pytest.fixture
def case(portal):
    enrol(EX)
    portal.write("findings.json", [finding(FID, title=TITLE, **MINE)])
    portal.write("timeline.json", [])

    def post(path, body, examiner=EX):  # as the browser's JSON.stringify sends it
        return portal.client.post(path, content=json.dumps(body), headers={
            "x-examiner": examiner, "content-type": "application/json"})  # fmt: skip

    portal.post = post
    return portal


@pytest.mark.parametrize(
    "path", ["/api/findings", f"/api/findings/{FID}", "/api/timeline"]
)
def test_a_read_holding_the_byte_is_ascii_json_of_the_exact_text(case, path):
    if path == "/api/timeline":
        ev = event("T-tester-001", FID, description=TITLE, **MINE)
        case.write("timeline.json", [ev])
    r = case.get(path, EX)
    assert r.status_code == 200, r.text[:200]
    assert r.content.isascii()
    assert TITLE in json.dumps(r.json(), ensure_ascii=False)


def test_a_finding_holding_the_byte_is_approved_signed_and_verified(case):
    r = case.sign_all([reviewed(case, FID)], EX)
    assert r.status_code == 200, r.text[:300]
    f = case.item(FID)
    assert f["status"] == "APPROVED" and f["title"] == TITLE
    result = verify_case(case.dir)
    assert result.exit_code == 0 and result.verdict(FID).status == "VALID"


def test_an_edit_keeps_the_byte(case):
    edited = "edited " + BYTE
    e = reviewed(case, FID, modifications={
        "title": {"original": TITLE, "modified": edited}})  # fmt: skip
    r = case.sign_all([e], EX)
    assert r.status_code == 200, r.text[:300]
    f = case.item(FID)
    assert f["status"] == "APPROVED" and f["title"] == edited
    result = verify_case(case.dir)
    assert result.exit_code == 0 and result.verdict(FID).status == "VALID"
