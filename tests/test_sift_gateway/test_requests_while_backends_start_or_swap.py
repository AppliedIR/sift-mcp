"""The gateway's open port and its starts: three answers a request could get
wrong while a start or a reload runs.

1. While the boot start runs, a bare tool name waits for it: another backend
   still starting may serve the same name, and then only
   ``<backend>__name`` is routed. A ``<backend>__name`` doesn't wait, a call
   after the boot start waits for nothing, and a boot start that fails or
   doesn't end releases the waiting call with an answer.
2. A REST restart of an HTTP backend refuses one the loader replaced while
   the restart waited for its start lock, as the stdio path does: 503
   "reloading", nothing stopped.
3. A REST start whose backend the loader removed while it waited answers
   that the backend is unknown, not "already_running".
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import pytest
import sift_gateway.rest as rest_mod
import sift_gateway.server as server_mod
from sift_gateway.rest import restart_service, start_service

from .conftest import make_tool
from .test_one_start_path import (
    SOON,
    Gated,
    Link,
    Rig,
    ShortWaits,
    _Row,
    outcome,
    settles,
    until,
)

pytestmark = pytest.mark.timeout(60)


@pytest.fixture
async def rig(caplog, monkeypatch):
    r = Rig(caplog, monkeypatch)
    yield r
    await r.close()


class Serves(Gated):
    """A Gated backend serving the named tools, counting the calls it is sent."""

    def __init__(self, name: str, tools: list[str], script=()):
        super().__init__(name, script)
        self._mock_tools = [make_tool(t) for t in tools]
        self.calls: list[str] = []

    async def call_tool(self, name: str, arguments: dict) -> list:
        self.calls.append(name)
        return await super().call_tool(name, arguments)


async def booting(rig, slow: Gated, *others: Gated, mapped=()):
    """A gateway whose boot start blocks in ``slow``'s start, once each of
    ``mapped`` is in the map the other starts rebuilt."""
    gw = rig.gateway(slow, *others)
    gw._tool_map.clear()  # as at boot: nothing started, nothing listed
    boot = rig.spawn("boot", gw.start)
    await until(slow.entered.is_set, "the boot start entered the slow start")
    await until(lambda: all(m in gw._tool_map for m in mapped), f"mapped {mapped}")
    return gw, boot


def _call(rig, gw, tool: str) -> asyncio.Task:
    return rig.spawn("call", gw.call_tool, tool, {})


# --- 1. a bare name during the boot start --------------------------------------


async def test_a_bare_name_two_backends_serve_waits_and_is_then_unknown(rig):
    """a is up and maps t; b, which serves t too, is still starting."""
    a, b = Serves("a", ["t"]), Serves("b", ["t"], ["block"])
    gw, boot = await booting(rig, b, a, mapped=["t"])
    row = _Row()
    call = _call(rig, gw, "t")
    row.check("it waits for the boot start", not await settles(call.done, 0.2), 0)
    b.release()
    row.check("boot start ends", await settles(boot.done), outcome(boot))
    row.check("it ends", await settles(call.done), outcome(call))
    row.check("a not reached", a.calls == [], a.calls)
    row.check("unknown tool", isinstance(outcome(call), KeyError), outcome(call))
    row.check("the final map", set(gw._tool_map) == {"a__t", "b__t"}, gw._tool_map)
    row.done()


async def test_a_bare_name_one_backend_serves_waits_then_runs_there(rig):
    a, b = Serves("a", ["t", "a_only"]), Serves("b", ["t"], ["block"])
    gw, boot = await booting(rig, b, a, mapped=["a_only"])
    row = _Row()
    call = _call(rig, gw, "a_only")
    row.check("it waits for the boot start", not await settles(call.done, 0.2), 0)
    b.release()
    row.check("it ends", await settles(call.done), outcome(call))
    answered = not isinstance(outcome(call), BaseException)
    row.check("its answer", answered, outcome(call))
    row.check("on a", a.calls == ["a_only"], a.calls)
    row.done()


async def test_a_qualified_name_during_the_boot_start_runs_at_once(rig):
    """a and c are up and both serve t (so the map holds a__t); b is starting."""
    a, c = Serves("a", ["t"]), Serves("c", ["t"])
    b = Serves("b", ["b_tool"], ["block"])
    gw, boot = await booting(rig, b, a, c, mapped=["a__t", "c__t"])
    row = _Row()
    call = _call(rig, gw, "a__t")
    row.check("it ends at once", await settles(call.done, 0.5), outcome(call))
    row.check("on a, as t", a.calls == ["t"], a.calls)
    row.check("the boot start still runs", not boot.done(), outcome(boot))
    b.release()
    row.check("boot start ends", await settles(boot.done), outcome(boot))
    row.done()


async def test_a_call_after_the_boot_start_has_no_added_wait(rig):
    a = Serves("a", ["a_tool"])
    gw = rig.gateway(a)
    await asyncio.wait_for(gw.start(), SOON)
    row = _Row()
    call = _call(rig, gw, "a_tool")
    row.check("it ends at once", await settles(call.done, 0.2), outcome(call))
    row.check("on a", a.calls == ["a_tool"], a.calls)
    row.done()


async def test_a_failed_boot_start_releases_a_waiting_call(rig):
    """b's start fails: the call for a tool only b serves ends, unknown."""
    a = Serves("a", ["t"])
    b = Serves("b", ["t", "b_only"], ["block-raise"])
    gw, boot = await booting(rig, b, a, mapped=["t"])
    row = _Row()
    call = _call(rig, gw, "b_only")
    row.check("it waits for the boot start", not await settles(call.done, 0.2), 0)
    b.release()
    row.check("boot start ends", await settles(boot.done), outcome(boot))
    row.check("it ends", await settles(call.done), outcome(call))
    row.check("unknown tool", isinstance(outcome(call), KeyError), outcome(call))
    row.done()


async def test_a_boot_start_that_does_not_end_releases_a_waiting_bare_call(
    rig, monkeypatch
):
    """The boot start's case sync never ends (a holds its start lock): the
    wait for the boot start ends (cut here from 60 s) with an answer."""
    monkeypatch.setattr(server_mod, "asyncio", ShortWaits())
    a = Serves("a", ["a_tool"])
    gw = rig.gateway(a)
    gw._tool_map.clear()
    gw._notify_backend_case.blocks = True
    boot = rig.spawn("boot", gw.start)
    await until(gw._notify_backend_case.entered.is_set, "a's case sync entered")
    row = _Row()
    call = _call(rig, gw, "a_tool")
    row.check("it ends, not hangs", await settles(call.done, 2), outcome(call))
    got = outcome(call)
    row.check("an error", isinstance(got, RuntimeError), got)
    row.check("says the backends are starting", "starting" in str(got), got)
    row.check("a not reached", a.calls == [], a.calls)
    row.check("the boot start still runs", not boot.done(), outcome(boot))
    row.done()


# --- 2. an HTTP restart behind a replacement ------------------------------------


def _request(gw, name: str):
    state = SimpleNamespace(gateway=gw)
    return SimpleNamespace(app=SimpleNamespace(state=state), path_params={"name": name})


def _answer(task: asyncio.Task):
    reply = outcome(task)
    if hasattr(reply, "body"):
        return reply.status_code, json.loads(reply.body)
    return reply


async def test_an_http_restart_waiting_on_a_start_lock_whose_backend_is_replaced(
    rig, monkeypatch
):
    """The loader replaces wintools-mcp while a REST restart waits for its
    start lock: the restart stops neither, queues no reload, and says it is
    reloading, as a stdio restart does."""
    monkeypatch.setattr(rest_mod, "_RESTART_WAIT", 0.3)
    first, other = Link(), Link()
    gw = rig.gateway(first)
    rig.backends.append(other)
    await asyncio.wait_for(first.start(), SOON)
    await asyncio.wait_for(other.start(), SOON)
    lock = gw._start_locks["wintools-mcp"]
    await lock.acquire()  # as a start of wintools-mcp holds it
    row = _Row()
    rest = rig.spawn("rest", restart_service, _request(gw, "wintools-mcp"))
    await until(lambda: "rest" in lock.slow, "it waits")
    gw.backends["wintools-mcp"] = other
    lock.release()
    row.check("it ends", await settles(rest.done, 5), outcome(rest))
    text = "Backend wintools-mcp is reloading; retry shortly"
    row.check("its answer", _answer(rest) == (503, {"error": text}), _answer(rest))
    row.check("the new one: untouched", other.started and other.connects == 1, 0)
    row.check("the old one: not stopped", first.started, first.started)
    pending = gw._pending_backends
    row.check("no reload queued", "wintools-mcp" not in pending, pending)
    row.done()


# --- 3. a REST start behind a removal --------------------------------------------


async def test_a_rest_start_whose_backend_is_removed_while_it_waits(rig):
    a = Gated("a")
    gw = rig.gateway(a)
    lock = gw._start_locks["a"]
    await lock.acquire()  # as the loader holds it around its read of prev
    row = _Row()
    rest = rig.spawn("rest", start_service, _request(gw, "a"))
    await until(lambda: "rest" in lock.slow, "it waits")
    del gw.backends["a"]
    lock.release()
    row.check("it ends", await settles(rest.done, 5), outcome(rest))
    text = "Unknown backend: a (removed while this start waited)"
    row.check("its answer", _answer(rest) == (404, {"error": text}), _answer(rest))
    row.check("nothing started", a.starts == 0, a.who)
    row.done()


async def test_a_rest_start_behind_another_start_of_it_is_already_running(rig):
    """A control: the start it waited behind started a."""
    a = Gated("a")
    gw = rig.gateway(a)
    lock = gw._start_locks["a"]
    await lock.acquire()  # as another start of a holds it
    row = _Row()
    rest = rig.spawn("rest", start_service, _request(gw, "a"))
    await until(lambda: "rest" in lock.slow, "it waits")
    await a.start()  # that start ends
    lock.release()
    row.check("it ends", await settles(rest.done, 5), outcome(rest))
    want = (200, {"status": "already_running", "name": "a"})
    row.check("its answer", _answer(rest) == want, _answer(rest))
    row.check("one start", a.starts == 1, a.who)
    row.done()


async def test_a_rest_start_of_a_running_backend_is_already_running(rig):
    a = Gated("a")
    gw = rig.gateway(a)
    await a.start()
    reply = await start_service(_request(gw, "a"))
    body = (reply.status_code, json.loads(reply.body))
    assert body == (200, {"status": "already_running", "name": "a"}), body
