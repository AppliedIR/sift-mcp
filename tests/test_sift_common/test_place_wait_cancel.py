"""A run can be cancelled until it starts writing: while it waits for its
hosts, and while it waits for a place among the running ingests, whether or
not it ever waited for its hosts. Recording that its hosts passed does not end
the wait. Names are synthetic (RFC 2606 domains)."""

from __future__ import annotations

import pytest
from sift_common import host_gate as hg
from sift_common import host_guard
from sift_common import host_identity as hi


@pytest.fixture
def case(tmp_path):
    d = tmp_path / "case"
    d.mkdir()
    (d / "CASE.yaml").write_text("case_id: c\n")
    hi.ensure_host_files(d)
    return d


def _decisions(case) -> bytes:
    p = case / hi.DECISIONS
    return p.read_bytes() if p.exists() else b""


def _passed(case, run="run-1"):
    """The gate waits on a unit; the examiner chooses Start now while it
    waits, and the run passes (opensearch-mcp then looks for a place)."""
    u = hi.unit_key("evidence/WKS01")
    name = {"unit": u, "raw": "WKS01"}
    hi.append_observations(
        case,
        [
            {"kind": "unit", "unit": u, "locator": "evidence/WKS01"},
            {"kind": "name", **name, "evidence": "folder name", "origin": "folder"},
            {"kind": "name", **name, "evidence": "SYSTEM", "origin": "artifact"},
        ],
    )
    calls = []

    def start_it(summary):
        calls.append(summary)
        if len(calls) == 1:
            assert hg.start_now(case, run, "ex1")["refused"] == []

    hg.wait_for_hosts(case, run, [u], start_it, poll=0.01)
    assert len(calls) == 1  # it waited once, then passed


def test_a_run_whose_hosts_passed_can_be_cancelled_before_it_writes(case):
    _passed(case)
    hg.cancel(case, "run-1", "ex1")
    assert "run-1" in hi.load(case).cancelled


def test_a_run_cancelled_while_it_waits_for_a_place_cannot_start_writing(case):
    _passed(case)
    hg.record_place_wait(case, "run-1")
    hg.cancel(case, "run-1", "ex1")
    size = (case / hi.OBSERVATIONS).stat().st_size
    with pytest.raises(
        hg.RunCancelled, match="run run-1 was cancelled in the Hosts tab"
    ):
        hg.start_writing(case, "run-1")
    assert (case / hi.OBSERVATIONS).stat().st_size == size  # no start recorded


def test_a_run_that_started_writing_cannot_be_cancelled(case):
    _passed(case)
    hg.start_writing(case, "run-1")
    before = _decisions(case)
    with pytest.raises(hi.HostLogError, match="no run 'run-1' is waiting"):
        hg.cancel(case, "run-1", "ex1")
    assert _decisions(case) == before
    assert "run-1" not in hi.load(case).cancelled


def test_a_cancel_made_on_a_view_from_before_the_start_is_refused_when_written(case):
    """The page showed the run waiting; it started before the cancel reached
    the log: the cancel is judged again under the log lock, and refused."""
    _passed(case)
    seen = hi.load(case).obs_offset
    hg.start_writing(case, "run-1")
    record = {"action": "cancel_run", "examiner": "ex1", "args": {"run_id": "run-1"}}
    with pytest.raises(host_guard.Refused, match="no run 'run-1' is waiting"):
        hi.append_decision(case, record, seen)
    assert "run-1" not in hi.load(case).cancelled


def test_a_run_that_never_waited_for_hosts_can_be_cancelled_in_its_place_wait(case):
    hg.record_place_wait(case, "run-1")
    hg.cancel(case, "run-1", "ex1")
    with pytest.raises(hg.RunCancelled):
        hg.start_writing(case, "run-1")


def test_a_run_that_never_waited_starts_writing_and_is_then_not_cancellable(case):
    hg.start_writing(case, "run-1")
    with pytest.raises(hi.HostLogError, match="no run 'run-1' is waiting"):
        hg.cancel(case, "run-1", "ex1")


def test_the_fold_keeps_a_passed_run_waiting_for_a_place_until_it_starts(case):
    hi.append_observations(
        case,
        [
            {"kind": "run_wait", "run_id": "run-1", "units": ["u1"]},
            {"kind": "run_passed", "run_id": "run-1"},
            {"kind": "run_place_wait", "run_id": "run-2"},  # never waited for hosts
            {"kind": "run_place_wait", "run_id": ["run-3"]},  # malformed: ignored
            {"kind": "run_passed", "run_id": "run-9"},  # never waited: nothing
        ],
    )
    state = hi.load(case)
    assert state.waits == {}
    assert state.placing == {"run-1": False, "run-2": True}  # True: it said so
    hi.append_observations(
        case,
        [
            {"kind": "run_place_wait", "run_id": "run-1"},
            {"kind": "run_started", "run_id": "run-2"},
        ],
    )
    assert hi.load(case).placing == {"run-1": True}
    hi.append_observations(
        case, [{"kind": "run_wait", "run_id": "run-1", "units": ["u3"]}]
    )
    state = hi.load(case)  # waiting for its hosts again: no longer for a place
    assert state.waits == {"run-1": ["u3"]} and state.placing == {}
