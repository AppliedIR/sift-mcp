"""A backend that keeps failing to start is retried less often, and its error is
logged once until it changes.

Before this change the late-start checker tried a stopped backend on every
30 s pass and logged the same warning each time: on an image without the
Windows triage databases that was 2,880 tries a day, each with three journal
lines. Now the waits double from 30 s to 10 min, the warning is logged when the
error is new, and a start by a call or by the examiner (`vhir service start`)
runs at once and ends the back-off.

The checker's interval waits are the rows' own: each pass is run by hand, at
the time (30 s apart) the row records its tries at, so no row waits.
"""

from __future__ import annotations

import asyncio
import logging
from unittest.mock import AsyncMock

import anyio
import pytest
from sift_gateway import server as server_mod
from sift_gateway.server import Gateway

from .conftest import MockBackend

pytestmark = pytest.mark.timeout(60)


class Passes:
    """``server.anyio`` for the checker: each interval wait ends when a row runs a pass."""

    def __init__(self):
        self.waits = 0
        self.waiting = asyncio.Event()
        self._next: asyncio.Future | None = None

    async def sleep(self, _seconds) -> None:
        self.waits += 1
        self._next = asyncio.get_running_loop().create_future()
        self.waiting.set()
        try:
            await self._next
        finally:
            self.waiting.clear()

    def __getattr__(self, name):
        return getattr(anyio, name)


class Failing(MockBackend):
    """Fails each start with ``why`` (None: starts), and records when it was tried."""

    def __init__(self, clock):
        super().__init__("b")
        self.why: str | None = "no database"
        self.tries: list[float] = []
        self._clock = clock

    async def start(self) -> None:
        self.tries.append(self._clock.now)
        if self.why:
            raise RuntimeError(self.why)
        self._started = True


class Clock:
    now = 0.0

    def __call__(self) -> float:
        return self.now


class Rig:
    def __init__(self, monkeypatch):
        self.clock = Clock()
        self.passes = Passes()
        monkeypatch.setattr(server_mod, "anyio", self.passes)
        self.gw = Gateway({"backends": {}})
        self.backend = Failing(self.clock)
        self.gw.backends["b"] = self.backend
        self.gw._build_tool_map = AsyncMock()
        self.gw.sync_case_after_start = AsyncMock()
        self.task: asyncio.Task | None = None

    async def begin(self) -> None:
        self.task = asyncio.create_task(self.gw._late_start_checker())
        await asyncio.wait_for(self.passes.waiting.wait(), 5)

    async def pass_at(self, t: float) -> None:
        """Run one checker pass at time ``t`` and wait until it waits again."""
        self.clock.now = t
        n = self.passes.waits
        self.passes._next.set_result(None)
        for _ in range(500):
            await asyncio.sleep(0)
            if self.passes.waits > n and self.passes.waiting.is_set():
                return
        raise AssertionError(f"the pass at {t} s didn't end")

    async def passes_until(self, end: float) -> None:
        t = self.clock.now
        while t + 30 <= end:
            t += 30
            await self.pass_at(t)

    async def end(self) -> None:
        if self.task is not None:
            await self.gw.stop_late_start_checker(self.task)


@pytest.fixture
async def rig(monkeypatch):
    r = Rig(monkeypatch)
    yield r
    await r.end()


def _warnings(caplog) -> list[str]:
    return [
        r.getMessage()
        for r in caplog.records
        if r.levelno >= logging.WARNING and "Late-start failed for b" in r.getMessage()
    ]


async def test_the_waits_double_from_30_s_to_10_min(rig):
    await rig.begin()
    await rig.passes_until(3000)
    # each wait twice the last, from the first failure, up to 10 min
    assert rig.backend.tries == [30, 60, 120, 240, 480, 960, 1560, 2160, 2760]


async def test_the_same_error_is_logged_once_until_it_changes(rig, caplog):
    caplog.set_level(logging.DEBUG, logger="sift_gateway")
    await rig.begin()
    await rig.passes_until(1000)
    assert len(rig.backend.tries) == 6
    said = _warnings(caplog)
    assert len(said) == 1, said
    assert "no database" in said[0]
    rig.backend.why = "another reason"
    await rig.passes_until(1600)
    said = _warnings(caplog)
    assert len(said) == 2 and "another reason" in said[1], said


async def test_the_boot_start_failure_counts_as_logged(rig, caplog):
    caplog.set_level(logging.DEBUG, logger="sift_gateway")
    await rig.gw._start_all()
    assert [r for r in caplog.records if "Failed to start backend b" in r.getMessage()]
    await rig.begin()
    await rig.pass_at(30)  # the boot start's own error again: not logged again
    assert rig.backend.tries == [0, 30]
    assert _warnings(caplog) == []


async def test_a_start_by_a_call_runs_at_once_and_ends_the_back_off(rig):
    await rig.begin()
    await rig.passes_until(1000)  # backed off: the next try is at 1560 s
    rig.backend.why = None
    rig.clock.now = 1010
    _, started = await rig.gw.ensure_backend_started(
        "b"
    )  # a call, or vhir service start
    assert started and rig.backend.tries[-1] == 1010
    # it stops again, and fails: tried on the next pass, then 30 s on
    rig.backend._started = False
    rig.backend.why = "gone"
    await rig.passes_until(1100)  # passes at 1040, 1070, 1100
    assert rig.backend.tries[-2:] == [1040, 1070]


async def test_a_restart_ends_the_back_off_too(rig, caplog):
    # vhir service restart (and the loader's starts) start it without the
    # start path that ends the back-off: the checker's next pass sees it running
    caplog.set_level(logging.DEBUG, logger="sift_gateway")
    await rig.begin()
    await rig.passes_until(1000)  # backed off: the next try is at 1560 s
    rig.backend.why = None
    rig.clock.now = 1010
    await rig.gw.restart_backend("b")
    await rig.pass_at(1040)  # running
    rig.backend._started = False  # it dies, for the same reason as before
    rig.backend.why = "no database"
    await rig.pass_at(1070)
    assert rig.backend.tries[-2:] == [1010, 1070]
    said = _warnings(caplog)
    assert len(said) == 2 and "no database" in said[1], said


async def test_a_restart_that_stops_before_the_next_pass_is_tried_on_it(rig):
    await rig.begin()
    await rig.passes_until(1000)  # backed off: the next try is at 1560 s
    rig.backend.why = None
    rig.clock.now = 1010
    await rig.gw.restart_backend("b")
    rig.backend._started = False  # it dies before the checker sees it running
    rig.backend.why = "no database"
    await rig.pass_at(1040)
    assert rig.backend.tries[-2:] == [1010, 1040]


async def test_a_backend_that_starts_on_a_late_pass_is_tried_from_scratch_next_time(
    rig,
):
    await rig.begin()
    await rig.passes_until(130)  # tries at 30, 60, 120; the next is at 240
    rig.backend.why = None
    await rig.passes_until(240)
    assert rig.backend.started and rig.backend.tries[-1] == 240
    rig.backend._started = False
    rig.backend.why = "gone"
    await rig.passes_until(330)  # 270, then 30 s on; 330 waits for 360
    assert rig.backend.tries[4:] == [270, 300]


async def test_a_stdio_backend_logs_the_same_start_failure_once(caplog):
    """The backend's own error line, under the checker's warning: a child that
    exits at once fails each start the same way, logged at the first."""
    import sys

    from sift_gateway.backends.base import in_own_task
    from sift_gateway.backends.stdio_backend import StdioMCPBackend

    caplog.set_level(logging.DEBUG, logger="sift_gateway")
    child = {
        "type": "stdio",
        "command": sys.executable,
        "args": ["-c", "raise SystemExit(3)"],
    }
    backend = StdioMCPBackend("x", child)
    for _ in range(3):
        with pytest.raises(Exception):  # noqa: B017 - the transport's own error
            await in_own_task(backend.start())
    failed = [
        r for r in caplog.records if "Backend x failed to start" in r.getMessage()
    ]
    assert len(failed) == 3, [r.getMessage() for r in failed]
    assert [r.levelno for r in failed] == [logging.ERROR, logging.DEBUG, logging.DEBUG]


async def test_an_initialize_timeout_is_logged_once_too(caplog, monkeypatch):
    """A child that never answers initialize: the same timeout each start."""
    import sys

    from sift_gateway.backends import stdio_backend
    from sift_gateway.backends.base import in_own_task
    from sift_gateway.backends.stdio_backend import StdioMCPBackend

    monkeypatch.setattr(stdio_backend, "_INITIALIZE_TIMEOUT", 0.5)
    caplog.set_level(logging.DEBUG, logger="sift_gateway")
    child = {
        "type": "stdio",
        "command": sys.executable,
        "args": ["-c", "import time; time.sleep(30)"],
    }
    backend = StdioMCPBackend("x", child)
    for _ in range(2):
        with pytest.raises(asyncio.TimeoutError):
            await in_own_task(backend.start())
    said = [r for r in caplog.records if "timed out" in r.getMessage()]
    assert [r.levelno for r in said] == [logging.ERROR, logging.DEBUG], [
        r.getMessage() for r in said
    ]
    assert "Backend x failed to start" in said[0].getMessage()
