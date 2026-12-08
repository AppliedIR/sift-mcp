"""A name first read while ingesting a unit's records (a late name) joins a
machine the examiner settled only through that machine's own names: its
canonical, its former names, or a name of the same unit the examiner bound.
It matches exactly, or through its short name when neither name is flagged,
the domains fit, and that machine is the one holder of the short name in the
case. An alias the examiner confirmed on another unit never pulls it in.
Names are synthetic."""

from __future__ import annotations

import pytest
from sift_common import host_identity as hi

FQDN = "rd01.example.com"


@pytest.fixture
def case(tmp_path):
    d = tmp_path / "case"
    d.mkdir()
    (d / "CASE.yaml").write_text("case_id: c\n")
    hi.ensure_host_files(d)
    return d


def scan(case, unit, *names):
    """What the scan records: the unit and its names, two evidence sources
    each. The first is the hive's ComputerName; the others come from event
    logs only, as a template or build name does."""
    recs = [{"kind": "unit", "unit": unit, "locator": f"evidence/{unit}"}]
    for i, n in enumerate(names):
        evs = ("SYSTEM ComputerName", "Security.evtx Computer")
        if i:
            evs = ("Setup.evtx Computer", "Application.evtx Computer")
        recs += [{"kind": "name", "unit": unit, "raw": n, "evidence": ev,
                  "origin": hi.ARTIFACT} for ev in evs]  # fmt: skip
    hi.append_observations(case, recs)


def settle(case, canonical, *pairs, action="confirm"):
    """The examiner confirms one machine of `pairs` (or starts it now)."""
    key = hi.new_machine_key()
    door = {"door": "start_now"} if action == "start_now" else {}
    hi.append_decision(case, {"action": action, "args": {"machines": [
        {"key": key, "canonical": canonical, "pairs": [list(p) for p in pairs]}]}},
        hi.load(case).obs_offset, **door)  # fmt: skip
    return key


def rd01(case):
    scan(case, "u1", "RD01")
    return settle(case, "RD01", ("u1", "RD01"))


def rd01_on_two_units(case):
    scan(case, "u1", "RD01")
    scan(case, "u2", "RD01")
    key = settle(case, "RD01", ("u1", "RD01"), ("u2", "RD01"))
    scan(case, "u3")  # a unit with no names of its own yet (a memory image)
    return key


def rd01_started_now(case):
    # the measured route: Start now made RD01, then records name its FQDN
    scan(case, "u1", "RD01")
    return settle(case, "RD01", ("u1", "RD01"), action="start_now")


def rd01_by_its_fqdn(case):
    scan(case, "u1", FQDN)
    return settle(case, FQDN, ("u1", FQDN))


def rd01_renamed(case):
    key = rd01(case)
    hi.append_decision(case, {"action": "rename", "args": {
        "machine": key, "canonical": "FIN-RD01"}}, hi.load(case).obs_offset,
        door="R")  # fmt: skip
    return key


def rd01_with_alias(alias):
    """RD01 confirmed with an alias of its unit u1; WKSTN05 confirmed on u2."""

    def setup(case):
        scan(case, "u1", "RD01", alias)
        key = settle(case, "RD01", ("u1", "RD01"), ("u1", alias))
        scan(case, "u2", "WKSTN05")
        settle(case, "WKSTN05", ("u2", "WKSTN05"))
        return key

    return setup


def rd01_and_an_unbound_holder(case):
    key = rd01(case)
    scan(case, "u9", "rd01.east.test")  # not bound: a second holder of rd01
    return key


def rd01_read_by_nobody_settled(case):
    scan(case, "u1", "RD01")
    return hi.get_or_mint(case, "u1", "RD01")[0]  # state new: nobody settled it


def generic_ubuntu(case):
    scan(case, "u1", "ubuntu")
    return settle(case, "ubuntu", ("u1", "ubuntu"))


def rd01_and_a_rival_holding_its_fqdn_as(how):
    """RD01 settled by its FQDN; WKSTN05, settled too, also holds that FQDN
    through a name of its unit: an ordinary one, or one that never counts as
    a holder (matched during ingest, or marked not a host). A unit with no
    names reads the FQDN late."""

    def setup(case):
        scan(case, "u1", FQDN)
        key = settle(case, FQDN, ("u1", FQDN))
        scan(case, "u2", "WKSTN05")
        rival = settle(case, "WKSTN05", ("u2", "WKSTN05"))
        flags = [hi.FLAG_MATCHED_DURING_INGEST] if how == "matched" else []
        hi.append_observations(case, [
            {"kind": "name", "unit": "u2", "raw": FQDN, "origin": hi.ARTIFACT,
             "evidence": "Security.evtx Computer"},
            {"kind": "bind", "unit": "u2", "raw": FQDN, "key": rival, "flags": flags}])  # fmt: skip
        if how == "not a host":
            hi.append_decision(case, {"action": "not_a_host", "args": {
                "pairs": [["u2", FQDN]]}}, hi.load(case).obs_offset)  # fmt: skip
        scan(case, "u3")
        return key

    return setup


def rd01_and_a_rival_holding_its_fqdn_as_a_former_name(case):
    """WKSTN05 was confirmed under RD01's FQDN, then renamed, so it holds the
    FQDN only as a former name; RD01 is settled under the FQDN since."""
    scan(case, "u2", "WKSTN05")
    rival = settle(case, FQDN, ("u2", "WKSTN05"))
    hi.append_decision(case, {"action": "rename", "args": {
        "machine": rival, "canonical": "WKSTN05"}}, hi.load(case).obs_offset,
        door="R")  # fmt: skip
    scan(case, "u1", FQDN)
    key = settle(case, FQDN, ("u1", FQDN))
    state = hi.load(case)
    assert state.machine_of_key(rival).former == [FQDN]
    assert state.machine_of_key(key).canonical == FQDN
    scan(case, "u3")
    return key


@pytest.mark.parametrize(
    ("setup", "unit", "raw"),
    [(rd01, "u1", FQDN),
     (rd01_on_two_units, "u3", FQDN),
     (rd01_started_now, "u1", FQDN),
     (rd01_by_its_fqdn, "u1", "RD01"),
     (rd01, "u2", "rd01."),
     (rd01_with_alias("tpl-packer"), "u1", "TPL-PACKER"),
     (rd01_with_alias("tpl-packer"), "u3", "RD01"),
     (rd01_renamed, "u2", "RD01"),
     (rd01_and_a_rival_holding_its_fqdn_as("matched"), "u3", FQDN),
     (rd01_and_a_rival_holding_its_fqdn_as("not a host"), "u3", FQDN)],
    ids=["its-own-fqdn", "fqdn-from-a-unit-with-no-names", "fqdn-of-a-started-machine",
         "bare-name-of-a-machine-settled-by-fqdn", "canonical-spelled-another-way",
         "own-units-alias-spelled-another-way", "canonical-from-another-unit",
         "former-name-from-another-unit", "rival-holds-it-only-matched-during-ingest",
         "rival-holds-it-only-as-not-a-host"],
)  # fmt: skip
def test_a_late_name_joins_the_settled_machine_it_names(case, setup, unit, raw):
    key = setup(case)
    machines = len(hi.load(case).machines)
    assert hi.get_or_mint(case, unit, raw)[0] == key
    state = hi.load(case)
    assert hi.FLAG_MATCHED_DURING_INGEST in state.pair_flags.get((unit, raw), [])
    assert len(state.machines) == machines


@pytest.mark.parametrize(
    ("setup", "unit", "raw", "origin"),
    [(rd01_with_alias("tpl-packer"), "u2", "tpl-packer", hi.ARTIFACT),
     (rd01_with_alias("OFFDEVS-TUHMGJE"), "u2", "OFFDEVS-TUHMGJE", hi.ARTIFACT),
     (rd01_with_alias("rd01-old"), "u2", "rd01-old", hi.ARTIFACT),
     (rd01_with_alias("build01.corp.local"), "u2", "build01.corp.local", hi.ARTIFACT),
     (rd01_by_its_fqdn, "u2", "rd01.otherdomain.com", hi.ARTIFACT),
     (rd01_and_an_unbound_holder, "u2", FQDN, hi.ARTIFACT),
     (rd01_read_by_nobody_settled, "u2", FQDN, hi.ARTIFACT),
     (rd01, "u2", FQDN, "argument"),
     (rd01_with_alias("tpl-packer"), "u3", "HOST-09", hi.ARTIFACT),
     (generic_ubuntu, "u2", "ubuntu.corp.local", hi.ARTIFACT),
     (rd01_with_alias("build01.corp.local"), "u2", "BUILD01", hi.ARTIFACT),
     (rd01_and_a_rival_holding_its_fqdn_as_a_former_name, "u3", FQDN, hi.ARTIFACT),
     (rd01_and_a_rival_holding_its_fqdn_as("its own name"), "u3", FQDN, hi.ARTIFACT)],
    ids=["another-units-template-alias", "another-units-build-alias",
         "another-units-old-name-alias", "another-units-alias-with-a-domain",
         "fqdn-in-another-domain", "short-name-with-two-holders",
         "machine-nobody-settled", "ai-origin-fqdn", "unknown-name",
         "generic-short-name", "bare-short-name-of-another-units-alias",
         "a-rival-holds-it-as-a-former-name", "a-rival-holds-it-as-its-units-name"],
)  # fmt: skip
def test_a_late_name_gets_a_machine_of_its_own(case, setup, unit, raw, origin):
    setup(case)
    before = {k for m in hi.load(case).machines.values() for k in m.keys}
    key, _ = hi.get_or_mint(case, unit, raw, origin=origin)
    assert key not in before
    assert hi.load(case).machine_of_pair(unit, raw).state == hi.NEW
