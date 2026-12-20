"""The Portal signs through the same signer interface as the terminal: it asks
the examiner's signer which route it takes, and takes the key material the
browser needs from it, never from the keys file directly."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest
from case_dashboard import signing
from vhir_cli import keys, ledger, signer
from vhir_cli.ledger_verify import verify_case

from .conftest import enrol, finding, reviewed

SRC = Path(signing.__file__)


@pytest.fixture
def case(portal):
    enrol("steve")
    portal.write("findings.json", [finding("F-steve-001")])
    portal.write("timeline.json", [])
    return portal


def _set_signer(name: str) -> None:
    data = keys.load("steve")
    keys.active(data)["signer"] = name
    keys.save("steve", data)


def test_the_portal_reads_the_key_only_through_the_signer_interface():
    calls = {
        f"{n.func.value.id}.{n.func.attr}"
        for n in ast.walk(ast.parse(SRC.read_text()))
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and isinstance(n.func.value, ast.Name)
    }
    assert "signer.for_examiner" in calls
    assert not calls & {"keys.active", "keys.load"}


def test_a_signer_the_portal_can_t_use_is_refused_naming_the_terminal(case):
    _set_signer("hardware-token")
    state = case.get("/api/case").json()["signing"]
    assert state["signing_available"] is False and state["reason"] == "EXTERNAL_SIGNER"
    assert "vhir approve --review" in state["message"]
    r = case.plan([reviewed(case, "F-steve-001")])
    assert r.status_code == 409 and r.json()["code"] == "EXTERNAL_SIGNER"
    assert "'hardware-token' signer" in r.json()["error"]
    assert "vhir approve --review" in r.json()["error"]
    assert case.chain() == []


def test_a_registered_signer_signs_in_the_portal_with_its_own_material(
    case, monkeypatch
):
    """A signer plugged in by name serves the login and unwrap material; the
    plan, the ledger and verify don't change."""
    served = []

    class Recorded(signer.FileSigner):
        def login_material(self):
            served.append("login")
            return super().login_material()

        def browser_material(self):
            served.append("browser")
            return super().browser_material()

    monkeypatch.setitem(signer.SIGNERS, "recorded", Recorded)
    _set_signer("recorded")
    r = case.sign_all([reviewed(case, "F-steve-001")])
    assert r.status_code == 200, r.text
    assert served == ["login", "browser"]
    (line,) = case.chain()
    assert ledger.signature_valid(line)
    assert verify_case(case.dir).verdict("F-steve-001").status == "VALID"


def test_the_browser_derives_with_the_count_the_terminal_uses(case):
    """A keys file naming another iteration count still signs in: the
    passphrase verifier was made with this release's count."""
    data = keys.load("steve")
    data["kdf"]["iterations"] = keys.ITERATIONS + 1
    keys.save("steve", data)
    plan = case.plan([reviewed(case, "F-steve-001")]).json()
    assert plan["iterations"] == keys.ITERATIONS
    k = case.login(plan).json()
    assert k["iterations"] == keys.ITERATIONS
    assert k["fingerprint"] == keys.key_fingerprint(keys.active(keys.load("steve")))
