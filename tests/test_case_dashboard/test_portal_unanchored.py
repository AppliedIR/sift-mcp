"""The portal serves an approval whose key isn't anchored as UNANCHORED.

An approval signed by a key this box doesn't hold, and that no pin covers,
is neither confirmed nor tampered: the page gives it a class of its own.
The case, keys and ledger are scratch (the box fixture redirects them).
"""

from __future__ import annotations

from vhir_cli import keys
from vhir_signing import sign_approved

from .conftest import finding
from .test_portal_case_text import V2, _render


def _approved(portal):
    portal.write("findings.json", [finding("F-steve-001", status="APPROVED")])
    portal.write("timeline.json", [])
    return sign_approved(portal.dir, "steve", held=False)


def _served(portal) -> str:
    served = {f["id"]: f for f in portal.get("/api/findings").json()}
    return served["F-steve-001"]["verification"]


def test_an_unanchored_approval_is_served_as_unanchored(portal):
    _approved(portal)
    assert _served(portal) == "UNANCHORED"


def test_with_the_key_held_here_it_stays_valid(portal):
    key = _approved(portal)
    data = keys.public_only()
    data["keys"] = [{"public_key": keys.b64(keys.public_raw(key)),
                     "wrapped_private": None, "status": "retired",
                     "retired_reason": "forgotten-passphrase reset"}]  # fmt: skip
    keys.save("steve", data)
    assert _served(portal) != "UNANCHORED"
    assert _served(portal).startswith("valid")


def test_unanchored_has_its_own_class(tmp_path):
    call = "verifClassFor('UNANCHORED')"
    cls = _render(tmp_path, V2, {"calls": [call]})[call]
    assert cls not in ("verif-confirmed", "verif-tampered"), cls
    assert f".{cls}" in V2.read_text(), f"no CSS rule for {cls}"
