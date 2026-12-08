"""A late name the examiner confirms counts as the machine's own name.

A name read while ingesting joins a settled machine flagged "matched during
ingest", and a flagged name never matches a later name for its unit. The
examiner confirms that machine from its row in the portal: the confirm names
the machine and no pairs, and the row lists every name of the machine, the
late one included. That confirm lifts the flag from every name of the machine
(only that flag), so a later spelling of the name joins it; Start now never
lifts it. The flag is kept per name, so a split keeps it lifted. Confirm all
and a group confirm lift it the same way. A confirm lifts only the names bound
by the offset its page was read at: a name bound between the page and the
click stays flagged, through every confirm door, and so does a name the page
showed that is flagged again after it. A name a merge brought to the machine
after the page stays flagged too: the decision-log offset the page was read
at says which merges it showed. A confirm logged without an offset lifts them
all, as before. Names are synthetic.
"""

from __future__ import annotations

import json

import pytest
from sift_common import host_identity as hi

LATE = "rd01.corp.test"
MATCHED = hi.FLAG_MATCHED_DURING_INGEST


@pytest.fixture
def case(tmp_path):
    d = tmp_path / "case"
    d.mkdir()
    (d / "CASE.yaml").write_text("case_id: c\n")
    hi.ensure_host_files(d)
    return d


def scan(case, unit, name):
    """The scan's records: the unit and the hive's name for it."""
    recs = [{"kind": "unit", "unit": unit, "locator": f"evidence/{unit}"}]
    recs += [{"kind": "name", "unit": unit, "raw": name, "evidence": ev,
              "origin": hi.ARTIFACT}
             for ev in ("SYSTEM ComputerName", "Security.evtx Computer")]  # fmt: skip
    hi.append_observations(case, recs)


def started_now(case, unit, name):
    """Start now makes the machine, then its records name its FQDN late."""
    scan(case, unit, name)
    hi.append_decision(case, {"action": "start_now", "args": {"machines": [
        {"key": hi.new_machine_key(), "canonical": name, "pairs": [[unit, name]]}]}},
        hi.load(case).obs_offset, door="start_now")  # fmt: skip
    late = f"{name.lower()}.corp.test"
    key = hi.get_or_mint(case, unit, late)[0]
    assert MATCHED in hi.load(case).pair_flags.get((unit, late), [])
    return key


def confirm_row(case, unit, name):
    """The portal's Confirm on a machine's row: the machine, and no pairs."""
    m = hi.load(case).machine_of_pair(unit, name)
    hi.append_decision(case, {"action": "confirm", "args": {"machines": [
        {"key": m.keys[0], "canonical": m.canonical, "pairs": []}]}},
        hi.load(case).obs_offset)  # fmt: skip


def not_a_host(case, *pairs):
    hi.append_decision(case, {"action": "not_a_host", "args": {
        "pairs": [list(p) for p in pairs]}}, hi.load(case).obs_offset)  # fmt: skip


def waiting(case, unit, *names):
    """A later scan's names for the unit, not yet on any machine."""
    hi.append_observations(case, [
        {"kind": "name", "unit": unit, "raw": n, "evidence": "System.evtx Computer",
         "origin": hi.ARTIFACT} for n in names])  # fmt: skip


def second_holder(case):
    """Another unit's name in another domain: its own machine, and a second
    holder of the short name rd01."""
    key = hi.get_or_mint(case, "u2", "rd01.other.test")[0]
    assert hi.load(case).machine_of_pair("u2", "rd01.other.test").state == hi.NEW
    return key


def test_a_late_name_confirmed_from_the_machines_row_lets_its_variant_join(case):
    key = started_now(case, "u1", "RD01")
    confirm_row(case, "u1", "RD01")
    state = hi.load(case)
    assert state.machine_of_pair("u1", LATE).state == hi.CONFIRMED
    assert MATCHED not in state.pair_flags.get(("u1", LATE), [])
    second_holder(case)
    machines = len(hi.load(case).machines)
    assert hi.get_or_mint(case, "u1", "RD01.CORP.TEST")[0] == key
    assert len(hi.load(case).machines) == machines


def test_guard_a_late_name_not_confirmed_stays_flagged_and_its_variant_mints(case):
    key = started_now(case, "u1", "RD01")
    second_holder(case)
    assert MATCHED in hi.load(case).pair_flags[("u1", LATE)]
    assert hi.get_or_mint(case, "u1", "RD01.CORP.TEST")[0] != key


def test_guard_confirming_one_machine_leaves_another_machines_late_name_flagged(case):
    started_now(case, "u1", "RD01")
    started_now(case, "u2", "WKSTN05")
    confirm_row(case, "u2", "WKSTN05")
    state = hi.load(case)
    assert state.machine_of_pair("u1", "RD01").state == hi.STARTED_NOW
    assert MATCHED in state.pair_flags[("u1", LATE)]


def test_guard_a_late_name_marked_not_a_host_after_the_confirm_never_matches(case):
    # there is no undo of a confirm: not a host is how a name is taken back.
    # The second holder comes first, while RD01 still holds its domain: with
    # two holders of rd01, the not-a-host name is the variant's only path
    key = started_now(case, "u1", "RD01")
    confirm_row(case, "u1", "RD01")
    second_holder(case)
    not_a_host(case, ("u1", LATE))
    variant = hi.get_or_mint(case, "u1", "RD01.CORP.TEST")[0]
    assert variant != key
    assert hi.load(case).machine_of_key(variant).state == hi.NEW


def test_guard_a_late_name_lifted_by_a_confirm_stays_lifted_after_a_split(case):
    # a split is the examiner's too; the flags are kept per name, not per machine
    key = started_now(case, "u1", "RD01")
    confirm_row(case, "u1", "RD01")
    other = hi.get_or_mint(case, "u3", "SRV9")[0]
    hi.append_decision(case, {"action": "merge", "args": {
        "into": key, "from": [other]}}, hi.load(case).obs_offset, door="R")  # fmt: skip
    hi.append_decision(case, {"action": "split", "args": {
        "machine": key, "keys": [key], "canonical": "RD01-B"}},
        hi.load(case).obs_offset, door="R")  # fmt: skip
    state = hi.load(case)
    assert state.machine_of_pair("u1", LATE).id == key
    assert state.machine_of_pair("u3", "SRV9").id == other
    assert MATCHED not in state.pair_flags.get(("u1", LATE), [])
    assert hi.get_or_mint(case, "u1", "RD01.CORP.TEST")[0] == key


def test_a_units_own_confirmed_name_respelled_joins_the_machine_it_was_merged_into(
    case,
):
    # another holder of the short name makes a short-name join ambiguous, not
    # the unit's own confirmed spelling of the name on a machine of two units
    rd01 = started_now(case, "u1", "RD01")
    srv9 = hi.get_or_mint(case, "u3", "SRV9")[0]
    hi.append_decision(case, {"action": "merge", "args": {
        "into": srv9, "from": [rd01]}}, hi.load(case).obs_offset, door="R")  # fmt: skip
    confirm_row(case, "u3", "SRV9")
    state = hi.load(case)
    assert state.machine_of_pair("u1", LATE).id == srv9
    assert MATCHED not in state.pair_flags.get(("u1", LATE), [])
    second_holder(case)
    assert hi.get_or_mint(case, "u1", "RD01.CORP.TEST")[0] == srv9


def test_guard_confirm_all_lifts_the_late_names_of_every_machine_it_confirms(case):
    # Confirm all sends each machine with only its waiting names
    key = started_now(case, "u1", "RD01")
    started_now(case, "u3", "FS02")
    not_a_host(case, ("u3", "fs02.corp.test"))
    waiting(case, "u1", "rd01")
    waiting(case, "u3", "fs02")
    state = hi.load(case)
    items = [
        {"key": state.machine_of_pair(u, n).keys[0], "canonical": n,
         "pairs": [[u, n.lower()]]}
        for u, n in (("u1", "RD01"), ("u3", "FS02"))
    ]  # fmt: skip
    out = hi.append_decision_items(case, {"action": "confirm", "args": {
        "machines": items, "proposed": True}}, state.obs_offset)  # fmt: skip
    assert not out.get("refused"), out
    flags = hi.load(case).pair_flags
    assert MATCHED not in flags.get(("u1", LATE), [])
    assert flags[("u3", "fs02.corp.test")] == [hi.FLAG_NOT_A_HOST]
    second_holder(case)
    assert hi.get_or_mint(case, "u1", "RD01.CORP.TEST")[0] == key


def test_guard_a_group_confirm_joining_a_machine_in_use_lifts_all_its_names(case):
    # the group names only the names it joins; the machine's late name is lifted
    key = started_now(case, "u1", "RD01")
    waiting(case, "u1", "rd01", "rd01-old")
    not_a_host(case, ("u1", "rd01-old"))
    m = hi.load(case).machine_of_pair("u1", "RD01")
    hi.append_decision(case, {"action": "confirm", "args": {"machines": [
        {"key": m.keys[0], "canonical": m.canonical,
         "pairs": [["u1", "rd01"], ["u1", "rd01-old"]]}]}},
        hi.load(case).obs_offset)  # fmt: skip
    state = hi.load(case)
    assert state.machine_of_pair("u1", "rd01").id == m.id
    assert MATCHED not in state.pair_flags.get(("u1", LATE), [])
    assert state.pair_flags[("u1", "rd01-old")] == [hi.FLAG_NOT_A_HOST]
    second_holder(case)
    assert hi.get_or_mint(case, "u1", "RD01.CORP.TEST")[0] == key


def bound_after_the_page(case):
    """Start now, the page renders, then the machine's FQDN is bound late, so
    the page never showed it. Returns the page and the late name's key."""
    scan(case, "u1", "RD01")
    hi.append_decision(case, {"action": "start_now", "args": {"machines": [
        {"key": hi.new_machine_key(), "canonical": "RD01",
         "pairs": [["u1", "RD01"]]}]}},
        hi.load(case).obs_offset, door="start_now")  # fmt: skip
    page = hi.load(case)
    key = hi.get_or_mint(case, "u1", LATE)[0]
    assert MATCHED in hi.load(case).pair_flags[("u1", LATE)]
    return page, key


def confirm_from(case, page):
    """The Confirm on the machine's row of ``page``, logged at its offset."""
    m = page.machine_of_pair("u1", "RD01")
    hi.append_decision(case, {"action": "confirm", "args": {"machines": [
        {"key": m.keys[0], "canonical": m.canonical, "pairs": []}]}},
        page.obs_offset)  # fmt: skip


def test_a_name_bound_between_the_page_and_the_click_stays_flagged(case):
    # the confirm lifts only the names bound by the offset its page was read at
    page, _ = bound_after_the_page(case)
    confirm_from(case, page)
    state = hi.load(case)
    assert state.machine_of_pair("u1", "RD01").state == hi.CONFIRMED
    assert MATCHED in state.pair_flags[("u1", LATE)]
    confirm_from(case, state)  # a page that shows it: that confirm lifts it
    assert MATCHED not in hi.load(case).pair_flags.get(("u1", LATE), [])


def test_a_variant_of_a_name_the_page_never_showed_doesnt_join_on_that_click(case):
    # RD01, then rd01.corp.test bound after the page, then RD01.CORP.TEST
    page, key = bound_after_the_page(case)
    confirm_from(case, page)
    second_holder(case)
    assert hi.get_or_mint(case, "u1", "RD01.CORP.TEST")[0] != key


def test_guard_a_confirm_logged_without_an_offset_lifts_as_before(case):
    # a decision logged before offsets were kept: nothing says what its page
    # showed, so it lifts every name of the machine
    key = started_now(case, "u1", "RD01")
    m = hi.load(case).machine_of_pair("u1", "RD01")
    rec = {"t": "2026-01-01T00:00:00Z", "action": "confirm", "args": {"machines": [
        {"key": m.keys[0], "canonical": m.canonical, "pairs": []}]}}  # fmt: skip
    with open(case / hi.DECISIONS, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")
    assert MATCHED not in hi.load(case).pair_flags.get(("u1", LATE), [])
    second_holder(case)
    assert hi.get_or_mint(case, "u1", "RD01.CORP.TEST")[0] == key


def bound_late(case, raw, key):
    """The lines get_or_mint writes for a late name joining ``key``'s machine:
    its name, then its bind flagged matched during ingest. Written here, as
    get_or_mint mints while rd01 waits (a second holder of the short name)."""
    hi.append_observations(case, [
        {"kind": "name", "unit": "u1", "raw": raw, "origin": hi.ARTIFACT,
         "evidence": "System.evtx Computer"},
        {"kind": "bind", "unit": "u1", "raw": raw, "key": key,
         "flags": [MATCHED]}])  # fmt: skip


def stale_page_with_rd01_waiting(case):
    """Start now on RD01; rd01 waits; LATE is bound, last before the page;
    the page renders; RD01.CORP.TEST is bound after it, so the page never
    showed it. Returns the page."""
    scan(case, "u1", "RD01")
    hi.append_decision(case, {"action": "start_now", "args": {"machines": [
        {"key": hi.new_machine_key(), "canonical": "RD01",
         "pairs": [["u1", "RD01"]]}]}},
        hi.load(case).obs_offset, door="start_now")  # fmt: skip
    waiting(case, "u1", "rd01")
    key = hi.load(case).machine_of_pair("u1", "RD01").keys[0]
    bound_late(case, LATE, key)
    page = hi.load(case)
    bound_late(case, "RD01.CORP.TEST", key)
    return page


@pytest.mark.parametrize("door", ["confirm all", "group confirm"])
def test_a_stale_confirm_lifts_only_the_names_its_page_could_show(case, door):
    # Confirm all sends the machine with its waiting names, as proposed; a
    # group confirm names the names it joins
    page = stale_page_with_rd01_waiting(case)
    m = page.machine_of_pair("u1", "RD01")
    item = {"key": m.keys[0], "canonical": m.canonical, "pairs": [["u1", "rd01"]]}
    args = {"machines": [item]}
    if door == "confirm all":
        rec = {"action": "confirm", "args": {**args, "proposed": True}}
        out = hi.append_decision_items(case, rec, page.obs_offset)
        assert not out.get("refused"), out
    else:
        hi.append_decision(case, {"action": "confirm", "args": args}, page.obs_offset)
    state = hi.load(case)
    assert state.machine_of_pair("u1", "rd01").id == m.id
    assert MATCHED not in state.pair_flags.get(("u1", LATE), [])
    assert MATCHED in state.pair_flags[("u1", "RD01.CORP.TEST")]


def test_a_name_the_page_showed_flagged_again_after_it_stays_flagged(case):
    # the page showed it lifted; a bind after the page flags it again; the
    # confirm from that page keeps the new flag
    key = started_now(case, "u1", "RD01")
    confirm_row(case, "u1", "RD01")
    page = hi.load(case)
    assert MATCHED not in page.pair_flags.get(("u1", LATE), [])
    bind = {"kind": "bind", "unit": "u1", "raw": LATE, "key": key, "flags": [MATCHED]}
    hi.append_observations(case, [bind])
    assert MATCHED in hi.load(case).pair_flags[("u1", LATE)]
    confirm_from(case, page)
    assert MATCHED in hi.load(case).pair_flags[("u1", LATE)]


def test_guard_a_confirm_keeps_a_not_a_host_flag(case):
    started_now(case, "u1", "RD01")
    not_a_host(case, ("u1", LATE))
    confirm_row(case, "u1", "RD01")
    state = hi.load(case)
    assert state.machine_of_pair("u1", LATE) is not None
    assert hi.FLAG_NOT_A_HOST in state.pair_flags[("u1", LATE)]


def merge(case, into, other):
    """R's merge of ``other``'s machine into ``into``'s."""
    rec = {"action": "merge", "args": {"into": into, "from": [other]}}
    hi.append_decision(case, rec, hi.load(case).obs_offset, door="R")


def two_machines(case):
    """RD01 started now, its FQDN bound late and flagged, and SRV9 on its own.
    Returns SRV9's key and RD01's."""
    rd01 = started_now(case, "u1", "RD01")
    return hi.get_or_mint(case, "u3", "SRV9")[0], rd01


def confirm_seen(case, page, key):
    """The Confirm on ``key``'s row of ``page``, logged at both its offsets."""
    item = {"key": key, "canonical": page.machine_of_key(key).canonical, "pairs": []}
    hi.append_decision(
        case, {"action": "confirm", "args": {"machines": [item]}},
        page.obs_offset, seen_decisions=page.dec_offset,
    )  # fmt: skip


def test_a_name_merged_in_between_the_page_and_the_click_stays_flagged(case):
    # SRV9's row on the page listed none of RD01's names: its confirm lifts none
    srv9, rd01 = two_machines(case)
    page = hi.load(case)
    merge(case, srv9, rd01)
    confirm_seen(case, page, srv9)
    state = hi.load(case)
    assert state.machine_of_pair("u1", LATE).id == srv9
    assert MATCHED in state.pair_flags[("u1", LATE)]
    second_holder(case)
    assert hi.get_or_mint(case, "u1", "RD01.CORP.TEST")[0] != srv9


def test_guard_a_respelling_held_only_by_a_flagged_late_name_stays_out(case):
    # SRV9 holds RD01 and its late FQDN, merged in and still flagged; another
    # machine holds rd01. Confirm all brings a respelling of that FQDN: a
    # flagged name isn't the unit's confirmed spelling, so the join goes
    # through the short name, which another machine also holds
    srv9, rd01 = two_machines(case)
    merge(case, srv9, rd01)
    second_holder(case)
    waiting(case, "u1", "RD01.CORP.TEST")
    state = hi.load(case)
    assert MATCHED in state.pair_flags[("u1", LATE)]
    item = {"key": srv9, "canonical": "SRV9", "pairs": [["u1", "RD01.CORP.TEST"]]}
    out = hi.append_decision_items(case, {"action": "confirm", "args": {
        "machines": [item], "proposed": True}}, state.obs_offset)  # fmt: skip
    assert [r["reason"] for r in out["refused"]] == [
        "'RD01.CORP.TEST' would join through a short name another machine or"
        " unit in the case also holds"
    ], out
    assert hi.load(case).machine_of_pair("u1", "RD01.CORP.TEST") is None


def test_a_respelling_of_a_merged_in_machines_former_name_joins_it(case):
    # RD01's machine was named by its FQDN, which its late read also gave
    # (flagged); merged into a confirmed SRV9 that name is a former name of
    # SRV9's. A former name counts exactly, so its respelling joins SRV9 though
    # another machine holds rd01
    scan(case, "u1", "RD01")
    hi.append_decision(case, {"action": "start_now", "args": {"machines": [
        {"key": hi.new_machine_key(), "canonical": LATE, "pairs": [["u1", "RD01"]]}]}},
        hi.load(case).obs_offset, door="start_now")  # fmt: skip
    rd01 = hi.get_or_mint(case, "u1", LATE)[0]
    srv9 = hi.get_or_mint(case, "u3", "SRV9")[0]
    confirm_row(case, "u3", "SRV9")
    merge(case, srv9, rd01)
    state = hi.load(case)
    assert state.machine_of_key(srv9).state == hi.CONFIRMED
    assert LATE in state.machine_of_key(srv9).former
    assert MATCHED in state.pair_flags[("u1", LATE)]
    second_holder(case)
    assert hi.get_or_mint(case, "u1", "RD01.CORP.TEST")[0] == srv9


def test_guard_a_name_merged_in_before_the_page_is_lifted(case):
    # nothing is logged between the merge and the page: the page's decision
    # offset is where the merge's line ends
    srv9, rd01 = two_machines(case)
    merge(case, srv9, rd01)
    page = hi.load(case)
    confirm_seen(case, page, srv9)
    assert MATCHED not in hi.load(case).pair_flags.get(("u1", LATE), [])


def test_guard_a_confirm_lifts_the_names_it_joins_itself(case):
    """No shipped door writes this; the library accepts it."""
    # a machine with no names yet, then a confirm of it that takes RD01's
    # machine in under RD01's name: the guard judges only machines in use
    started_now(case, "u1", "RD01")
    spare = hi.new_machine_key()
    hi.append_decision(case, {"action": "confirm", "args": {"machines": [
        {"key": spare, "canonical": "SPARE", "pairs": []}]}},
        hi.load(case).obs_offset)  # fmt: skip
    page = hi.load(case)
    hi.append_decision(case, {"action": "confirm", "args": {"machines": [
        {"key": spare, "canonical": "RD01", "pairs": [["u1", "RD01"]]}]}},
        page.obs_offset, seen_decisions=page.dec_offset)  # fmt: skip
    state = hi.load(case)
    assert state.machine_of_pair("u1", LATE).id == spare
    assert MATCHED not in state.pair_flags.get(("u1", LATE), [])


@pytest.mark.parametrize("where", ["before", "past", "text"])
def test_a_decision_log_offset_outside_the_log_is_refused(case, where):
    key = started_now(case, "u1", "RD01")
    size = hi.load(case).dec_offset
    seen = {"before": -1, "past": size + 1, "text": str(size)}[where]
    item = {"key": key, "canonical": "RD01", "pairs": []}
    with pytest.raises(hi.HostLogError, match="decision-log offset"):
        hi.append_decision(
            case, {"action": "confirm", "args": {"machines": [item]}},
            hi.load(case).obs_offset, seen_decisions=seen,
        )  # fmt: skip
    assert MATCHED in hi.load(case).pair_flags[("u1", LATE)]
