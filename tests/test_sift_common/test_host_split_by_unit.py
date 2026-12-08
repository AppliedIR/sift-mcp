"""A machine split by unit: the examiner moves one or more of its evidence
units, with every name on them, to a new machine under a new key (minted by
the caller), even when the machine has one key. The other units stay. Each
moved name keeps the key its records were first stored under, so a doc's id
doesn't change: it is folded from the logged decisions, never logged itself.
A late name a confirm from an older page left flagged keeps the flag when its
unit is split out. Names are synthetic."""

from __future__ import annotations

import pytest
from sift_common import host_identity as hi


@pytest.fixture
def case(tmp_path):
    d = tmp_path / "case"
    d.mkdir()
    (d / "CASE.yaml").write_text("case_id: c\n")
    hi.ensure_host_files(d)
    return d


def scan(case, unit, name):
    recs = [{"kind": "unit", "unit": unit, "locator": f"evidence/{unit}"}]
    recs += [{"kind": "name", "unit": unit, "raw": name, "evidence": ev,
              "origin": hi.ARTIFACT}
             for ev in ("SYSTEM ComputerName", "Security.evtx Computer")]  # fmt: skip
    hi.append_observations(case, recs)


PAIRS = [("u1", "RD01"), ("u2", "WKSTN05"), ("u3", "HOST-06")]


def joined(case):
    """Three units the examiner wrongly confirmed as one machine: one key."""
    for p in PAIRS:
        scan(case, *p)
    key = hi.new_machine_key()
    hi.append_decision(case, {"action": "confirm", "args": {"machines": [
        {"key": key, "canonical": "RD01", "pairs": [list(p) for p in PAIRS]}]}},
        hi.load(case).obs_offset)  # fmt: skip
    return key


def split(case, machine, units, key=None, canonical="WKSTN05"):
    """The decision line the job appends once the docs are relabelled."""
    key = hi.new_machine_key() if key is None else key
    args = {"machine": machine, "units": units, "key": key, "canonical": canonical}
    hi.append_decision(
        case, {"action": "split", "args": args}, hi.load(case).obs_offset, door="R"
    )
    return key


def test_a_split_by_unit_moves_only_that_units_names(case):
    key = joined(case)
    new = split(case, key, ["u2"])
    s = hi.load(case)
    assert s.bindings == {
        ("u1", "RD01"): key, ("u2", "WKSTN05"): new, ("u3", "HOST-06"): key}  # fmt: skip
    assert len(s.machines) == 2
    m, src = s.machine_of_key(new), s.machine_of_key(key)
    assert (m.id, m.canonical, m.state) == (new, "WKSTN05", hi.CONFIRMED)
    assert m.keys == [new] and m.pairs == [("u2", "WKSTN05")]
    assert src.keys == [key] and src.pairs == [("u1", "RD01"), ("u3", "HOST-06")]
    assert src.canonical == "RD01"
    # what the write path binds a later record of the moved unit to
    assert hi.get_or_mint(case, "u2", "WKSTN05") == (new, "WKSTN05")


IGNORED = pytest.mark.parametrize(
    "units, key",
    [
        ([], None),  # none
        (["u1", "u2", "u3"], None),  # all
        (["u9"], None),  # a unit with no name on the machine
        (["u2", "u9"], None),
        (["u2"], ""),  # no new key
        (["u2"], "joined"),  # a key the case already has
    ],
)


def ignored(case, units, key):
    old = joined(case)
    split(case, old, units, key=old if key == "joined" else key)
    return old, hi.load(case)


@IGNORED
def test_a_split_by_unit_that_moves_none_all_or_a_stranger_is_ignored(case, units, key):
    old, s = ignored(case, units, key)
    assert list(s.machines) == [old]
    assert s.bindings == {p: old for p in PAIRS}


@IGNORED
def test_an_ignored_split_by_unit_records_no_first_key(case, units, key):
    _, s = ignored(case, units, key)
    assert s.first_key == {}


def test_a_moved_name_keeps_the_key_its_records_were_first_stored_under(case):
    key = joined(case)
    new = split(case, key, ["u2"])
    assert hi.load(case).first_key == {("u2", "WKSTN05"): key}
    assert hi.id_key(case, "u2", "WKSTN05") == key
    assert hi.id_key(case, "u1", "RD01") == key  # never moved: its binding


def test_a_unit_split_twice_keeps_its_first_key(case):
    key = joined(case)
    new = split(case, key, ["u2", "u3"], canonical="WKSTN")
    again = split(case, new, ["u3"], canonical="HOST-06")
    s = hi.load(case)
    assert s.bindings[("u3", "HOST-06")] == again
    assert s.bindings[("u2", "WKSTN05")] == new
    assert s.first_key == {("u2", "WKSTN05"): key, ("u3", "HOST-06"): key}
    assert hi.id_key(case, "u3", "HOST-06") == key


def test_a_late_name_a_stale_confirm_left_flagged_keeps_it_through_a_split(case):
    late, matched = "rd01.corp.test", hi.FLAG_MATCHED_DURING_INGEST
    key = joined(case)
    page = hi.load(case)
    assert hi.get_or_mint(case, "u1", late)[0] == key  # bound after the page
    hi.append_decision(case, {"action": "confirm", "args": {"machines": [
        {"key": key, "canonical": "RD01", "pairs": []}]}}, page.obs_offset)  # fmt: skip
    assert matched in hi.load(case).pair_flags.get(("u1", late), [])
    new = split(case, key, ["u1"], canonical="RD01-B")
    s = hi.load(case)
    assert s.bindings[("u1", late)] == new
    assert matched in s.pair_flags.get(("u1", late), [])
    # a confirm of the new machine from a page that shows the name lifts it
    hi.append_decision(case, {"action": "confirm", "args": {"machines": [
        {"key": new, "canonical": "RD01-B", "pairs": []}]}}, s.obs_offset)  # fmt: skip
    assert matched not in hi.load(case).pair_flags.get(("u1", late), [])


def split_by_keys(case):
    """RD01 and WKSTN05 confirmed apart, merged, then split by WKSTN05's key."""
    for p in PAIRS[:2]:
        scan(case, *p)
    a, b = hi.new_machine_key(), hi.new_machine_key()
    hi.append_decision(case, {"action": "confirm", "args": {"machines": [
        {"key": a, "canonical": "RD01", "pairs": [["u1", "RD01"]]},
        {"key": b, "canonical": "WKSTN05", "pairs": [["u2", "WKSTN05"]]}]}},
        hi.load(case).obs_offset)  # fmt: skip
    size = hi.load(case).obs_offset
    hi.append_decision(case, {"action": "merge", "args": {"into": a, "from": [b]}},
                       size, door="R")  # fmt: skip
    hi.append_decision(case, {"action": "split", "args": {
        "machine": a, "keys": [b], "canonical": "WKSTN05"}}, size, door="R")  # fmt: skip
    return b, hi.load(case)


def test_a_split_by_keys_is_unchanged(case):
    b, s = split_by_keys(case)
    assert s.machine_of_key(b).canonical == "WKSTN05"
    assert s.bindings[("u2", "WKSTN05")] == b


def test_a_split_by_keys_records_no_first_key(case):
    b, s = split_by_keys(case)
    assert s.first_key == {}
    assert hi.id_key(case, "u2", "WKSTN05") == b


def test_a_cold_fold_and_a_resumed_load_agree_on_the_first_keys(case):
    key = joined(case)
    new = split(case, key, ["u2", "u3"], canonical="WKSTN")
    split(case, new, ["u3"], canonical="HOST-06")
    hi.load(case)  # cached, then the log grows
    scan(case, "u4", "HOST-07")
    resumed = hi.load(case)
    cold = hi.fold(
        (case / hi.OBSERVATIONS).read_bytes(), (case / hi.DECISIONS).read_bytes()
    )
    want = {("u2", "WKSTN05"): key, ("u3", "HOST-06"): key}
    assert resumed.first_key == cold.first_key == want
    assert resumed.bindings == cold.bindings
    hi._cache.clear()
    assert hi.id_key(case, "u3", "HOST-06") == key
