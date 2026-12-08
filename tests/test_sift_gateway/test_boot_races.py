"""Races the open port makes with a start: the case sync, the tool map and
the REST handlers.

The gateway listens while its backends start, so a request can arrive while
a start is still running. Whatever starts a backend (the boot start, a call,
a REST start or the checker), no call reaches it before that start's case
sync ends; the tool map after the boot start holds every started backend's
tools; and a REST start, restart or stop takes the backend's start lock.
"""

from __future__ import annotations

import asyncio
import json
import logging
from functools import partial
from types import SimpleNamespace

import mcp.types as mcp_types
import pytest
import sift_gateway.rest as rest_mod
import sift_gateway.server as server_mod
from sift_gateway.health import health_endpoint
from sift_gateway.mcp_endpoint import create_backend_mcp_server
from sift_gateway.rest import call_tool as rest_call_tool
from sift_gateway.rest import restart_service, start_service, stop_service
from starlette.requests import Request

from .conftest import make_tool
from .test_one_start_path import (
    LOGGER,
    SHORT,
    CaseSync,
    Gated,
    Link,
    Rig,
    _Row,
    outcome,
    reach,
    settles,
    until,
)

pytestmark = pytest.mark.timeout(60)

STARTERS = ["boot", "call", "rest", "checker"]
ROUTES = ["agg", "call"]


@pytest.fixture
async def rig(caplog, monkeypatch):
    caplog.set_level(logging.INFO, logger=LOGGER)
    r = Rig(caplog, monkeypatch)
    yield r
    await r.close()


def _request(gw, name: str):
    state = SimpleNamespace(gateway=gw)
    return SimpleNamespace(app=SimpleNamespace(state=state), path_params={"name": name})


def _body(task: asyncio.Task):
    reply = outcome(task)
    return json.loads(reply.body) if hasattr(reply, "body") else reply


class Synced(CaseSync):
    """A case sync that blocks until released, and counts the syncs ended."""

    def __init__(self):
        super().__init__()
        self.blocks = True
        self.ended = 0

    async def __call__(self, backend) -> None:
        await super().__call__(backend)
        self.ended += 1


class Recorded(Link):
    """wintools-mcp that records, for each call it is sent, the case syncs
    ended by then."""

    def __init__(self, sync: Synced):
        super().__init__()
        self.sync = sync
        self.seen: list[int] = []

    async def call_tool(self, name: str, arguments: dict) -> list:
        self.seen.append(self.sync.ended)
        return await super().call_tool(name, arguments)


async def begin(rig: Rig, gw, starter: str, route: str) -> list[asyncio.Task]:
    if starter == "boot":
        return [rig.spawn("boot", gw.start)]
    if starter == "call":
        return [rig.spawn("call", reach, gw, route, "wintools-mcp")]
    if starter == "rest":
        return [rig.spawn("rest", start_service, _request(gw, "wintools-mcp"))]
    rig.checker(gw)
    await rig.waiting()
    rig.passes.go()
    return []


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("starter", STARTERS)
async def test_no_call_reaches_a_backend_before_its_start_syncs_the_case(
    rig, starter, route
):
    row = _Row()
    sync = Synced()
    link = Recorded(sync)
    gw = rig.gateway(link)
    gw._notify_backend_case = sync
    rig.syncs.append(sync)
    tasks = await begin(rig, gw, starter, route)
    await until(lambda: link.started, "the start connected")
    later = rig.spawn("later", reach, gw, route, "wintools-mcp")
    await asyncio.sleep(0.2)
    row.check("a sync was entered", sync.entries >= 1, sync.entries)
    sync.gate.set()
    row.check("the later call ends", await settles(later.done), outcome(later))
    row.check("its answer", outcome(later) == "ok", outcome(later))
    for task in tasks:
        row.check("the starter ends", await settles(task.done), outcome(task))
    row.check(
        "every call after the case sync",
        link.seen and all(n >= 1 for n in link.seen),
        link.seen,
    )
    row.done()


class ListsLate(Gated):
    """A backend whose first tool listing blocks until ``list_gate`` is set,
    and whose later ones take a moment."""

    def __init__(self, name: str):
        super().__init__(name)
        self.lists = 0
        self.listing = asyncio.Event()
        self.list_gate = asyncio.Event()

    def release(self) -> None:
        super().release()
        self.list_gate.set()

    async def list_tools(self):
        self.lists += 1
        if self.lists == 1:
            self.listing.set()
            await self.list_gate.wait()
        else:
            await asyncio.sleep(0.05)
        return await super().list_tools()


async def test_the_tool_map_after_the_boot_start_holds_every_backend(rig):
    """Two boot starts' rebuilds end out of order: the older one, which saw
    only b started, ends last."""
    row = _Row()
    a, b = Gated("a", ["block"]), ListsLate("b")
    gw = rig.gateway(a, b)
    gw._tool_map.clear()
    boot = rig.spawn("boot", gw.start)
    await until(b.listing.is_set, "b's rebuild lists b")
    a.release()
    await until(lambda: "a_tool" in gw._tool_map, "a's rebuild ended")
    b.list_gate.set()
    row.check("boot start ends", await settles(boot.done), outcome(boot))
    row.check(
        "both maps", set(gw._tool_map) == {"a_tool", "b_tool"}, dict(gw._tool_map)
    )
    row.done()


class Answers(Gated):
    """A Gated backend that counts the calls it is sent."""

    def __init__(self, name: str, script=()):
        super().__init__(name, script)
        self.calls = 0

    async def call_tool(self, name: str, arguments: dict) -> list:
        self.calls += 1
        return await super().call_tool(name, arguments)


def _tool_request(gw, tool: str) -> Request:
    """A REST tool call from localhost, as AuthMiddleware hands it on."""

    async def receive():
        return {"type": "http.request", "body": b'{"arguments": {}}'}

    app = SimpleNamespace(state=SimpleNamespace(gateway=gw))
    scope = {
        "type": "http",
        "method": "POST",
        "headers": [],
        "client": ("127.0.0.1", 1),
        "path_params": {"tool_name": tool},
        "app": app,
        "state": {},
    }
    return Request(scope, receive)


def _status(task: asyncio.Task):
    body = _body(task)
    return body.get("status") if isinstance(body, dict) else body


async def booting(rig, *backends, listed: bool = True):
    """A gateway whose boot start is starting its first backend, blocked."""
    gw = rig.gateway(*backends)
    if not listed:
        gw._tool_map.clear()  # as at boot: nothing started, nothing listed
    boot = rig.spawn("boot", gw.start)
    await until(backends[0].entered.is_set, "the boot start entered")
    return gw, boot


async def waits_then_ends(row, boot, task, release) -> None:
    row.check("it waits", not await settles(task.done, 0.2), outcome(task))
    release()
    row.check("boot start ends", await settles(boot.done), outcome(boot))
    row.check("it ends (no deadlock)", await settles(task.done, 5), outcome(task))


async def mcp_call(rig, row, mp):
    """Two starts' rebuilds end out of order, as in the map row above, so the
    map holds only b's tool until the boot start's own last rebuild ends."""
    a, b = Gated("a", ["block"]), ListsLate("b")
    gw, boot = await booting(rig, a, b, listed=False)
    await until(b.listing.is_set, "b's rebuild lists b")
    call = rig.spawn("call", reach, gw, "agg", "a")
    row.check("it waits", not await settles(call.done, 0.2), outcome(call))
    a.release()
    await until(lambda: "a_tool" in gw._tool_map, "a's rebuild ended")
    b.list_gate.set()  # b's rebuild, which saw only b, ends last
    row.check("boot start ends", await settles(boot.done), outcome(boot))
    row.check("it ends (no deadlock)", await settles(call.done, 5), outcome(call))
    row.check("its answer", outcome(call) == "ok", outcome(call))
    row.check("one start", a.starts == 1, a.who)


async def behind_a_reload(rig, row, mp, boot_start):
    """The boot start blocks in a's start, and a reload of a waits for it."""
    a, new = Answers("a", [boot_start, "ok"]), Answers("a")
    rig.backends.append(new)
    mp.setattr(server_mod, "create_backend", lambda name, conf: new)
    gw, boot = await booting(rig, a)
    lock = gw._start_locks["a"]
    rig.spawn("loader", gw._backend_loader)
    reload = rig.spawn("reload", gw.reload_backend, "a", {"type": "stdio"})
    loader_waits = await settles(lambda: "loader" in lock.slow, 0.5)
    row.check("the loader waits for a's start", loader_waits, lock.slow)
    return gw, boot, reload, a, new


async def reloaded(rig, row, mp, route, boot_start="block"):
    """A reload of a waits for the boot start's start of a, and a call waits
    behind the reload: the boot's a is retired, or left stopped if its start
    failed, and the call reaches the new a without starting the old one."""
    gw, boot, reload, a, new = await behind_a_reload(rig, row, mp, boot_start)
    call = rig.spawn("call", reach, gw, route, "a")
    await waits_then_ends(row, boot, call, a.release)
    row.check("the reload ends", await settles(reload.done), outcome(reload))
    row.check("its answer", outcome(call) == "ok", outcome(call))
    row.check("served: the new a", gw.backends["a"] is new, gw.backends["a"])
    row.check("the new a got the call", (new.calls, a.calls) == (1, 0), a.calls)
    row.check("the old a: one start", a.starts == 1, a.who)
    await gw.stop()
    row.check("the boot's a stopped at shutdown", not a.started, a.started)


async def listed_after_a_reload(rig, row, mp, boot_start):
    """A per-backend tools/list waits behind the reload: it lists the new a,
    not the boot's."""
    gw, boot, reload, a, new = await behind_a_reload(rig, row, mp, boot_start)
    new._mock_tools = [make_tool("new_tool")]
    handler = create_backend_mcp_server(gw, "a").request_handlers
    request = mcp_types.ListToolsRequest(method="tools/list")
    listing = rig.spawn("list", handler[mcp_types.ListToolsRequest], request)
    await waits_then_ends(row, boot, listing, a.release)
    row.check("the reload ends", await settles(reload.done), outcome(reload))
    answer = getattr(outcome(listing), "root", None)
    names = [t.name for t in answer.tools] if answer else outcome(listing)
    row.check("the list: the new a's", names == ["new_tool"], names)
    row.check("the old a: one start", a.starts == 1, a.who)


async def rest_after_a_reload(rig, row, mp, handler, new_start):
    """A REST stop or restart (stdio) waits behind the reload. The loader lets
    go of a's lock before it loads, so the wait ends with the new a loading
    or loaded: the loader's, which the handler leaves alone. A stop holds a
    first, so the loader loads the new a and doesn't start it."""
    gw, boot, reload, a, new = await behind_a_reload(rig, row, mp, "block")
    new.script = [new_start, "ok"]
    rest = rig.spawn("rest", handler, _request(gw, "a"))
    await waits_then_ends(row, boot, rest, a.release)
    new.release()
    row.check("the reload ends", await settles(reload.done), outcome(reload))
    code = getattr(outcome(rest), "status_code", None)
    if handler is stop_service:
        text = (
            "Backend a is reloading: it stays held and won't be restarted; "
            "it may still be running"
        )
        row.check("its answer", (code, _body(rest)) == (503, {"error": text}), code)
        row.check("nothing started the new a", new.who == [], new.who)
        row.check("the new a: loaded", gw.backends["a"] is new and not new.started, 0)
        old_gone = not a.started and gw._retired == []
        row.check("the boot's a: stopped", old_gone, (a.started, gw._retired))
        return
    text = "Backend a is reloading; retry shortly"
    row.check("its answer", (code, _body(rest)) == (503, {"error": text}), code)
    row.check("only the loader started the new a", new.who == ["loader"], new.who)
    row.check("the new a serves", gw.backends["a"] is new and new.started, 0)


async def joined(rig, row, mp):
    """wintools-mcp joins again while the boot start connects the one it has:
    that one is retired once connected, and the joined one serves."""
    first, second = Link(["block"]), Link()
    rig.backends.append(second)
    mp.setattr(server_mod, "create_backend", lambda name, conf: second)
    mp.setattr(server_mod, "save_joined_backend", lambda name, conf: conf)
    gw, boot = await booting(rig, first)
    lock = gw._start_locks["wintools-mcp"]
    rig.spawn("loader", gw._backend_loader)
    gw._pending_backends["wintools-mcp"] = {"type": "http", "joined": True}
    gw._reload_event.set()
    loader_waits = await settles(lambda: "loader" in lock.slow, 0.5)
    row.check("the loader waits for the connect", loader_waits, lock.slow)
    first.release()
    row.check("boot start ends", await settles(boot.done), outcome(boot))
    loads = await settles(lambda: "wintools-mcp" not in gw._pending_backends, 5)
    row.check("the join loads", loads, dict(gw._pending_backends))
    row.check("served: the joined one", gw.backends["wintools-mcp"] is second, 0)
    row.check("the joined one started", second.started, second.started)
    await gw.stop()
    row.check("the boot's one stopped at shutdown", not first.started, first.started)


async def mcp_list(rig, row, mp):
    a = Gated("a", ["block"])
    gw, boot = await booting(rig, a, listed=False)
    listing = rig.spawn("list", gw.get_tools_list)
    await waits_then_ends(row, boot, listing, a.release)
    names = [t.name for t in outcome(listing)] if listing.done() else listing
    row.check("the list", names == ["a_tool"], names)


async def rest_call(rig, row, mp):
    a = Gated("a", ["block"])
    gw, boot = await booting(rig, a, listed=False)
    call = rig.spawn("rest", rest_call_tool, _tool_request(gw, "a_tool"))
    await waits_then_ends(row, boot, call, a.release)
    code = getattr(outcome(call), "status_code", None)
    row.check("its answer", code == 200, _body(call))
    row.check("one start", a.starts == 1, a.who)


async def rest_stdio(
    rig, row, mp, handler, starts, answer, started, script=("block", "ok")
):
    a = Gated("a", script)
    gw, boot = await booting(rig, a)
    rest = rig.spawn("rest", handler, _request(gw, "a"))
    await waits_then_ends(row, boot, rest, a.release)
    row.check("one start at a time", a.most == 1, a.who)
    row.check("starts", a.starts == starts, a.who)
    row.check("answer", _status(rest) == answer, _body(rest))
    row.check("started after", a.started == started, a.started)


async def rest_restart_fails(rig, row, mp):
    """A REST restart whose start fails: the map no longer holds its tool."""
    a = Gated("a", ["block", "raise"])
    gw, boot = await booting(rig, a)
    rest = rig.spawn("rest", restart_service, _request(gw, "a"))
    await waits_then_ends(row, boot, rest, a.release)
    code = getattr(outcome(rest), "status_code", None)
    row.check("its answer", code == 500, _body(rest))
    row.check("starts", a.starts == 2, a.who)
    row.check("its tool left the map", "a_tool" not in gw._tool_map, gw._tool_map)


async def rest_http(rig, row, mp, handler, answer, new):
    """A REST handler for wintools-mcp (HTTP). A restart reloads it as a new
    one through the loader, after the boot start: the one that start made is
    the one it stops."""
    first, second = Link(["block"]), Link()
    rig.backends.append(second)
    mp.setattr(server_mod, "create_backend", lambda name, conf: second)
    gw, boot = await booting(rig, first)
    rig.spawn("loader", gw._backend_loader)
    rest = rig.spawn("rest", handler, _request(gw, "wintools-mcp"))
    await waits_then_ends(row, boot, rest, first.release)
    row.check("one connect at a time", first.most == 1, first.who)
    row.check("answer", _status(rest) == answer, _body(rest))
    served = gw.backends["wintools-mcp"]
    row.check("served", served is (second if new else first), served)
    row.check("the new one started", second.started == new, second.started)
    want = answer == "already_running"
    row.check("the boot's one started after", first.started == want, first.started)


async def shutdown(rig, row, mp):
    """The lifespan's shutdown while the boot start blocks and a call waits
    for it: the call makes no start of its own."""
    a = Gated("a", ["block", "ok"])
    gw, boot = await booting(rig, a)
    checker = rig.checker(gw)
    call = rig.spawn("call", reach, gw, "call", "a")
    await until(lambda: "call" in gw._start_locks["a"].slow, "the call waits")
    await gw.stop_late_start_checker(checker)  # as the lifespan, in its order
    boot.cancel()
    row.check("boot start ends", await settles(boot.done), outcome(boot))
    row.check("the call ends", await settles(call.done), outcome(call))
    row.check("its answer", "shutting down" in str(outcome(call)), outcome(call))
    row.check("starts", a.starts == 1, a.who)
    row.check("not started", not a.started, a.started)


async def shutdown_bare_call(rig, row, mp):
    """The lifespan's shutdown while a bare tool name waits for the boot start,
    nothing listed yet: the boot start's end wakes it to a map without the
    tool, so it is an unknown tool. It makes no start of its own."""
    a = Gated("a", ["block", "ok"])
    gw, boot = await booting(rig, a, listed=False)
    checker = rig.checker(gw)
    call = rig.spawn("call", reach, gw, "agg", "a")
    row.check("it waits", not await settles(call.done, 0.2), outcome(call))
    await gw.stop_late_start_checker(checker)  # as the lifespan, in its order
    boot.cancel()
    row.check("boot start ends", await settles(boot.done), outcome(boot))
    row.check("the call ends", await settles(call.done), outcome(call))
    row.check("its answer", "Unknown tool: a_tool" in str(outcome(call)), outcome(call))
    row.check("starts", a.starts == 1, a.who)
    row.check("not started", not a.started, a.started)


async def health(rig, row, mp):
    a = Gated("a", ["block"])
    gw, boot = await booting(rig, a, listed=False)
    reply = rig.spawn("health", health_endpoint, _request(gw, "a"))
    row.check("/health answers at once", await settles(reply.done, 0.2), "pending")
    row.check("status", _status(reply) == "starting", _body(reply))
    a.release()
    row.check("boot start ends", await settles(boot.done), outcome(boot))


# route -> the row: what it sends while the boot start is still starting
DURING_BOOT = {
    "mcp-call": mcp_call,
    "mcp-call-behind-a-reload": partial(reloaded, route="agg"),
    "mcp-backend-call-behind-a-reload": partial(reloaded, route="call"),
    "mcp-call-behind-a-reload-boot-failed": partial(
        reloaded, route="agg", boot_start="block-raise"
    ),
    "mcp-list": mcp_list,
    "mcp-backend-list-behind-a-reload": partial(
        listed_after_a_reload, boot_start="block"
    ),
    "mcp-backend-list-behind-a-reload-boot-failed": partial(
        listed_after_a_reload, boot_start="block-raise"
    ),
    "rest-call": rest_call,
    "rest-start-stdio": partial(
        rest_stdio,
        handler=start_service,
        starts=1,
        answer="already_running",
        started=True,
    ),
    "rest-restart-stdio": partial(
        rest_stdio,
        handler=restart_service,
        starts=2,
        answer="restarted",
        started=True,
    ),
    "rest-restart-stdio-start-fails": rest_restart_fails,
    "rest-stop-stdio": partial(
        rest_stdio, handler=stop_service, starts=1, answer="stopped", started=False
    ),
    "rest-stop-stdio-boot-start-fails": partial(
        rest_stdio,
        handler=stop_service,
        starts=1,
        answer="already_stopped",
        started=False,
        script=["block-raise"],
    ),
    "rest-stop-stdio-behind-a-reload": partial(
        rest_after_a_reload, handler=stop_service, new_start="ok"
    ),
    "rest-stop-stdio-behind-a-reload-new-start-blocks": partial(
        rest_after_a_reload, handler=stop_service, new_start="block"
    ),
    "rest-restart-stdio-behind-a-reload": partial(
        rest_after_a_reload, handler=restart_service, new_start="ok"
    ),
    "rest-restart-stdio-behind-a-reload-new-start-blocks": partial(
        rest_after_a_reload, handler=restart_service, new_start="block"
    ),
    "rest-start-http": partial(
        rest_http, handler=start_service, answer="already_running", new=False
    ),
    "rest-restart-http": partial(
        rest_http, handler=restart_service, answer="restarted", new=True
    ),
    "rest-stop-http": partial(
        rest_http, handler=stop_service, answer="stopped", new=False
    ),
    "loader-join": joined,
    "shutdown": shutdown,
    "shutdown-bare-aggregate-call": shutdown_bare_call,
    "health": health,
}


@pytest.mark.parametrize("route", list(DURING_BOOT))
async def test_during_the_boot_start(rig, monkeypatch, route):
    row = _Row()
    await DURING_BOOT[route](rig, row, monkeypatch)
    row.done()


class Stops(Gated):
    """A Gated whose stops follow ``stops``: "ok", "raise" or "block"."""

    def __init__(self, name: str, script=(), stops=()):
        super().__init__(name, script)
        self.stops = list(stops)

    async def stop(self) -> None:
        step = self.stops.pop(0) if self.stops else "ok"
        if step == "raise":
            raise ConnectionError("refused")
        if step == "block":
            await asyncio.Event().wait()
        await super().stop()


class CutWaits:
    """``asyncio`` for server and rest, with every stop and start bound cut
    to SHORT."""

    async def wait_for(self, aw, timeout):
        cut = timeout in (10.0, 20.0, 30.0, 60.0)
        return await asyncio.wait_for(aw, SHORT if cut else timeout)

    def __getattr__(self, name):
        return getattr(asyncio, name)


# route-failure -> (handler, started before, start steps, stop steps, code,
# error text). A restart whose start raises is rest-restart-stdio-start-fails.
FAILS = {
    "start-start-raises": (
        start_service,
        False,
        ["raise"],
        [],
        500,
        "Failed to start service a",
    ),
    "start-start-times-out": (
        start_service,
        False,
        ["block"],
        [],
        500,
        "Failed to start service a",
    ),
    "stop-stop-raises": (
        stop_service,
        True,
        [],
        ["raise"],
        500,
        "Failed to stop service a: it stays held and won't be restarted; "
        "it may still be running",
    ),
    "stop-stop-times-out": (
        stop_service,
        True,
        [],
        ["block"],
        504,
        "Stop timed out for a: it stays held and won't be restarted; "
        "it may still be running",
    ),
    "restart-start-times-out": (
        restart_service,
        True,
        ["block"],
        [],
        504,
        "Restart timed out for a",
    ),
    "restart-stop-raises": (
        restart_service,
        True,
        [],
        ["raise"],
        500,
        "Failed to restart service a",
    ),
    "restart-stop-times-out": (
        restart_service,
        True,
        [],
        ["block"],
        504,
        "Restart timed out for a",
    ),
}


@pytest.mark.parametrize("case", list(FAILS))
async def test_a_rest_handler_whose_start_or_stop_fails(rig, monkeypatch, case):
    handler, started, script, stops, code, text = FAILS[case]
    monkeypatch.setattr(server_mod, "asyncio", CutWaits())
    monkeypatch.setattr(rest_mod, "asyncio", CutWaits())
    a = Stops("a", script, stops)
    a._started = started
    gw = rig.gateway(a)
    row = _Row()
    rest = rig.spawn("rest", handler, _request(gw, "a"))
    row.check("it ends", await settles(rest.done, 5), outcome(rest))
    row.check(
        "its code", getattr(outcome(rest), "status_code", None) == code, _body(rest)
    )
    row.check("its text", _body(rest).get("error") == text, _body(rest))
    stop_failed = bool(stops)  # a failed stop leaves it running
    row.check("started after", a.started == stop_failed, a.started)
    if handler is restart_service:  # its map is rebuilt either way
        listed = "a_tool" in gw._tool_map
        row.check("its tool in the map", listed == stop_failed, gw._tool_map)
    row.done()


def served(backend: Gated) -> list[str]:
    """Record on ``backend`` each call or listing it serves."""
    backend.served = []
    call, listing = backend.call_tool, backend.list_tools

    async def call_tool(name, arguments):
        backend.served.append("call")
        return await call(name, arguments)

    async def list_tools():
        backend.served.append("list")
        return await listing()

    backend.call_tool, backend.list_tools = call_tool, list_tools
    return backend.served


@pytest.mark.parametrize("swap", ["removed", "replaced"])
@pytest.mark.parametrize("route", [*ROUTES, "list"])
async def test_a_request_waiting_on_a_start_lock_whose_backend_is_swapped(
    rig, route, swap
):
    """The loader drops a (its fresh load failed) or replaces it while a
    request waits for a's start lock: the request never reaches the old a.
    Dropped, it says a isn't served; replaced, the new a serves it."""
    a, other = Gated("a"), Gated("a")
    gw = rig.gateway(a)
    old, new = served(a), served(other)
    lock = gw._start_locks["a"]
    await lock.acquire()  # as the loader holds it around its read of prev
    row = _Row()
    call = rig.spawn("call", reach, gw, route, "a")
    await until(lambda: "call" in lock.slow, "the call waits")
    if swap == "removed":
        del gw.backends["a"]
    else:
        gw.backends["a"] = other
    lock.release()
    row.check("it ends", await settles(call.done, 5), outcome(call))
    gone = {"agg": "'a'", "call": "Error: a is not joined to this gateway"}
    gone["list"] = gw.not_loaded_text("a")
    want = gone[route] if swap == "removed" else "ok"
    row.check("its answer", outcome(call) == want, outcome(call))
    row.check("the old a: not reached", (a.starts, old) == (0, []), (a.who, old))
    # its start, the map rebuild's listing, then the request
    reached = (1, ["list", "list" if route == "list" else "call"])
    if swap == "removed":
        reached = (0, [])
    row.check("the new a", (other.starts, new) == reached, (other.who, new))
    row.done()


@pytest.mark.parametrize("swap", ["removed", "replaced"])
@pytest.mark.parametrize(
    "handler", [stop_service, restart_service], ids=["stop", "restart"]
)
async def test_a_rest_handler_waiting_on_a_start_lock_whose_backend_is_swapped(
    rig, handler, swap
):
    """The loader drops or replaces a, its slot already cleared, while a REST
    stop or restart (stdio) waits for a's start lock: it stops and starts
    neither a, and says a is reloading."""
    a, other = Gated("a"), Gated("a")
    gw = rig.gateway(a)
    await a.start()
    await other.start()
    lock = gw._start_locks["a"]
    await lock.acquire()  # as a start of a holds it
    row = _Row()
    rest = rig.spawn("rest", handler, _request(gw, "a"))
    await until(lambda: "rest" in lock.slow, "it waits")
    if swap == "removed":
        del gw.backends["a"]
    else:
        gw.backends["a"] = other
    lock.release()
    row.check("it ends", await settles(rest.done, 5), outcome(rest))
    code = getattr(outcome(rest), "status_code", None)
    text = "Backend a is reloading; retry shortly"
    if handler is stop_service:  # the stop's hold stands
        text = (
            "Backend a is reloading: it stays held and won't be restarted; "
            "it may still be running"
        )
    row.check("its answer", (code, _body(rest)) == (503, {"error": text}), code)
    row.check("the old a: untouched", a.started and a.starts == 1, a.who)
    row.check("the other a: untouched", other.started and other.starts == 1, 0)
    row.done()
