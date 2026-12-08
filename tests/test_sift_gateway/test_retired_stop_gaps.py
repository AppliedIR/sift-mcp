"""The gateway's stop and the retired copies another stop has in hand, on
both loops: a stop of several copies that takes them one at a time while the
gateway's stop waits, and that stop cancelled while the gateway's stop waits.

The rows step the loop, so each runs on asyncio's loop and on uvloop, as
test_examiner_stop_holds's own do (its helpers are used as they are).
"""

import asyncio
import logging

import pytest
from sift_gateway import server

from . import test_examiner_stop_holds as holds
from .conftest import MockBackend, make_tool


@pytest.mark.parametrize("ends", ["stopped", "outlasts"])
@holds.on_both_loops
async def test_the_gateways_stop_waits_on_a_copy_another_stop_takes_on_both_loops(
    ends, monkeypatch, caplog
):
    """The row of the same name in test_examiner_stop_holds, on each loop."""
    row = holds.test_the_gateways_stop_waits_on_a_copy_another_stop_takes_while_it_waits
    await row(ends, monkeypatch, caplog)


@pytest.mark.parametrize("ends", ["stopped", "outlasts"])
@holds.on_both_loops
async def test_the_gateways_stop_waits_through_a_stop_that_takes_three_copies(
    ends, monkeypatch, caplog
):
    """A stop of three retired copies takes each in turn while the gateway's
    stop waits: that stop waits on each, within the one bound, and logs the
    one still in hand by name when the bound runs out."""
    if ends == "outlasts":
        monkeypatch.setattr(server, "_OTHER_STOP_WAIT", 1.0)
    gw = holds._gateway("backend-a")
    copies = [holds._StopWaits("stopped") for _ in range(3)]
    for copy in (gw.backends["backend-a"], *copies):
        await copy.start()
    gw._retired += copies
    owner = asyncio.ensure_future(gw.stop_retired("backend-a"))
    await holds._until(copies[0].stopping.is_set)
    shutdown = asyncio.ensure_future(gw.stop())
    await holds._until(lambda: not gw.backends["backend-a"].started)
    await asyncio.sleep(0.05)  # it reaches its wait on the first
    for done, taken in zip(copies[:-1], copies[1:], strict=True):
        done.go.set()  # that stop ends, and takes the next
        await holds._until(taken.stopping.is_set)
        assert not shutdown.done(), "the gateway's stop ended with a copy stopping"
    assert gw._retired == []
    last = copies[-1]
    if ends == "stopped":
        finished, _ = await asyncio.wait({shutdown}, timeout=0.05)
        assert not finished, "the gateway's stop ended with the third still stopping"
        last.go.set()
        await asyncio.wait_for(shutdown, timeout=5)
    else:
        with caplog.at_level(logging.ERROR, logger="sift_gateway.server"):
            await asyncio.wait_for(shutdown, timeout=5)
        assert (
            "Backend backend-a: another stop of an older copy still runs after "
            "1.0s; it may still be running" in caplog.text
        )
        assert not owner.done() and last.started  # left to that stop
        last.go.set()
    assert await owner == (True, True)
    assert [c.stop_calls for c in copies] == [1, 1, 1]
    assert not any(c.started for c in copies)


@holds.on_both_loops
async def test_the_gateways_stop_stops_a_copy_whose_stop_is_cancelled_while_it_waits(
    caplog,
):
    """The stop that has a retired copy in hand is cancelled while the
    gateway's stop waits on it: the copy goes back on, still running, and the
    gateway's stop stops it, and the copy no stop had, with nothing logged as
    left running."""
    gw = holds._gateway("backend-a")
    held = holds._StopWaits("stopped")
    left = MockBackend("backend-a", tools=[make_tool("backend-a_tool")])
    for copy in (gw.backends["backend-a"], held, left):
        await copy.start()
    gw._retired += [held, left]
    owner = asyncio.ensure_future(gw.stop_retired("backend-a"))
    await holds._until(held.stopping.is_set)
    assert gw._retired == [left]  # the stop has the first, the second next
    shutdown = asyncio.ensure_future(gw.stop())
    await holds._until(lambda: not gw.backends["backend-a"].started)
    await asyncio.sleep(0.05)  # it reaches its wait on the copy in hand
    with caplog.at_level(logging.ERROR, logger="sift_gateway.server"):
        owner.cancel()
        await asyncio.wait_for(shutdown, timeout=5)
    with pytest.raises(asyncio.CancelledError):
        await owner
    assert "still runs after" not in caplog.text
    assert (held.stop_calls, held.started) == (2, False)  # the gateway stopped it
    assert not left.started


# The chain row's bound and how long it holds the first copy. Test scopes can
# be frozen for a second or more: a stall under HELD anywhere leaves its
# result as it is. Before the second is taken, the first is held HELD plus the
# stall, under BOUND; after, the gateway's stop is seen ending HELD (less the
# stall before) short of the second's whole bound, more than the stall after
BOUND, HELD = 4.0, 2.0


@holds.on_both_loops
async def test_the_gateways_stop_waits_on_a_chain_within_one_bound_not_one_each(
    monkeypatch, caplog
):
    """A stop of two retired copies holds each for less than the bound, and
    both for more: the gateway's stop waits on the first, then on the second
    only up to the one bound it set at its start, and logs the second by name
    there, while that copy's own stop is still under a bound."""
    monkeypatch.setattr(server, "_OTHER_STOP_WAIT", BOUND)
    loop = asyncio.get_running_loop()
    gw = holds._gateway("backend-a")
    first, second = holds._StopWaits("stopped"), holds._StopWaits("stopped")
    for copy in (gw.backends["backend-a"], first, second):
        await copy.start()
    gw._retired += [first, second]
    owner = asyncio.ensure_future(gw.stop_retired("backend-a"))
    await holds._until(first.stopping.is_set)
    began = loop.time()  # the gateway's stop sets its bound after this
    shutdown = asyncio.ensure_future(gw.stop())
    await asyncio.sleep(HELD)  # the first is held HELD, under the bound
    released = loop.time()  # the second is taken after this
    first.go.set()  # that stop ends, and takes the second
    await holds._until(second.stopping.is_set)
    assert not shutdown.done(), "the gateway's stop ended with a copy stopping"
    with caplog.at_level(logging.ERROR, logger="sift_gateway.server"):
        done, _ = await asyncio.wait({shutdown}, timeout=2 * BOUND)
    ended = loop.time()
    assert done, "the gateway's stop never ended with the second in hand"
    assert ended - began >= BOUND - 0.05  # it waited on both up to the bound
    # a bound of the second's own would end a whole bound after its take, and
    # that is after `released`: the one bound ends while it is held less
    assert ended - released < BOUND, "the gateway's stop gave the second its own bound"
    assert (
        "Backend backend-a: another stop of an older copy still runs after "
        f"{BOUND}s; it may still be running" in caplog.text
    )
    assert not owner.done() and second.started  # left to that stop
    second.go.set()
    assert await owner == (True, True)
    assert [c.stop_calls for c in (first, second)] == [1, 1]
