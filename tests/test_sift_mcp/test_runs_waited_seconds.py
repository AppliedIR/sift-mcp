"""A call that never got the run lock says how long it waited for it: Runs.bounded's
(False, seconds) is the time it actually waited, measured when it stopped waiting, in
whole seconds to the nearest (halves up), never negative, whatever budget it started
with. The clock and the lock wait are faked: each row says how long the wait took."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest
from sift_mcp import runs

START = 100.0


@pytest.fixture
def waits(monkeypatch):
    """`waits(took, until=...)`: (ran, waited) from Runs.bounded when the lock never
    comes and its wait ends `took` seconds after the call began."""
    now = [START]
    monkeypatch.setattr(runs, "time", SimpleNamespace(monotonic=lambda: now[0]))

    def run(took: float, until: float | None = None):
        async def never_granted(lock, bound):
            now[0] += took
            return False

        monkeypatch.setattr(runs, "acquire_within", never_granted)
        now[0] = START

        async def call():
            raise AssertionError("a call that never got the lock ran")

        return asyncio.run(runs.Runs().bounded("check_tools", call, until=until))

    return run


def _seconds(result) -> int:
    ran, waited = result
    assert ran is False
    assert type(waited) is int, waited  # whole seconds, not a float or a bool
    return waited


TOOK = {"0.4 s": (0.4, 0), "0.5 s": (0.5, 1), "1.51 s": (1.51, 2), "2.5 s": (2.5, 3)}


@pytest.mark.parametrize("until", [None, START + 5], ids=["B", "deadline"])
@pytest.mark.parametrize("took,said", TOOK.values(), ids=TOOK.keys())
def test_a_fractional_wait_is_said_to_the_nearest_second_halves_up(
    waits, took, until, said
):
    assert _seconds(waits(took, until)) == said


@pytest.mark.parametrize("took", [0.0, 0.2])
def test_a_deadline_already_spent_says_the_wait_it_took_never_a_negative_one(
    waits, took
):
    """Its budget is -2.3 s when it begins: it says the time it waited, 0 s here."""
    assert _seconds(waits(took, until=START - 2.3)) == 0


def test_a_wait_that_runs_past_its_budget_says_the_time_it_took(waits):
    """A 1 s budget whose wait ended 2.6 s on (the loop was late to wake it): 3 s."""
    assert _seconds(waits(2.6, until=START + 1)) == 3
