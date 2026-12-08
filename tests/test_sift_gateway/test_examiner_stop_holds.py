"""A backend the examiner stops stays stopped until the examiner starts it:
no late-start pass, boot start or call starts it again, across a gateway
restart too. A stop that fails says the backend stays held. A reload loads
a held backend without starting it, and a call to its tools names the stop."""

import asyncio
import contextlib
import inspect
import json
import logging
from types import SimpleNamespace

import httpx
import pytest
from mcp.shared.memory import create_connected_server_and_client_session
from sift_gateway import rest, server
from sift_gateway.mcp_endpoint import create_backend_mcp_server, create_mcp_server
from sift_gateway.server import Gateway

from .conftest import MockBackend, make_tool
from .test_rest import _make_test_app

try:
    import uvloop
except ImportError:
    uvloop = None

_HELD_A = (
    "backend-a was stopped by the examiner; tell the examiner. "
    "`vhir service status` shows its state."
)
_RELOADING_A = (
    "Backend backend-a is reloading: it stays held and won't be restarted; "
    "it may still be running"
)


def _gateway(*names: str) -> Gateway:
    gw = Gateway({"gateway": {}, "api_keys": {}, "backends": {}})
    gw.backends = {n: MockBackend(n, tools=[make_tool(f"{n}_tool")]) for n in names}
    return gw


async def _rest(gw: Gateway, action: str, name: str) -> tuple[int, dict]:
    handler = getattr(rest, f"{action}_service")
    request = SimpleNamespace(
        app=SimpleNamespace(state=SimpleNamespace(gateway=gw)),
        path_params={"name": name},
    )
    resp = await handler(request)
    return resp.status_code, json.loads(resp.body)


async def _checker_passes(gw: Gateway, monkeypatch, passes: int = 2) -> None:
    """Run the late-start checker for ``passes`` passes, with no wait."""
    slept = 0

    async def sleep(_seconds):
        nonlocal slept
        slept += 1
        if slept > passes:
            gw._checker_stopping = True

    monkeypatch.setattr(server.anyio, "sleep", sleep)
    await gw._late_start_checker()


async def _load(gw: Gateway) -> dict[str, bool]:
    """Run the loader until nothing is pending: which backends it left started,
    read before it ends (its finally closes what it started)."""
    loader = asyncio.ensure_future(gw._backend_loader())
    for _ in range(200):
        await asyncio.sleep(0.01)
        if not gw._pending_backends:
            break
    started = {n: b.started for n, b in gw.backends.items()}
    loader.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await loader
    return started


async def _until(check) -> None:
    for _ in range(200):
        if check():
            return
        await asyncio.sleep(0.01)
    raise AssertionError("the loader never got there")


# The loops a row that steps the loop runs on: asyncio's own, and uvloop, the
# one the gateway runs on (uvicorn takes it whenever it is installed)
def _uvloop() -> asyncio.AbstractEventLoop:
    if uvloop is None:  # a row on it fails, never skips
        pytest.fail("uvloop not importable: the gateway runs on uvloop in production")
    return uvloop.new_event_loop()


LOOPS = {"asyncio": asyncio.new_event_loop, "uvloop": _uvloop}


def on_both_loops(row):
    """The async ``row`` as a test run once on each loop of LOOPS, its own
    parameters kept: a row whose meaning rests on the order within a loop
    step holds on both."""

    def test(loop: str, **kwargs) -> None:
        on = LOOPS[loop]()
        try:
            on.run_until_complete(row(**kwargs))
        finally:
            left = asyncio.all_tasks(on)
            for task in left:
                task.cancel()
            if left:
                on.run_until_complete(asyncio.gather(*left, return_exceptions=True))
            on.run_until_complete(on.shutdown_asyncgens())
            on.close()

    takes = inspect.signature(row).parameters.values()
    first = inspect.Parameter("loop", inspect.Parameter.POSITIONAL_OR_KEYWORD)
    test.__signature__ = inspect.Signature([first, *takes])
    test.__name__ = test.__qualname__ = row.__name__
    test.__doc__ = row.__doc__
    return pytest.mark.parametrize("loop", list(LOOPS))(test)


async def test_the_checker_leaves_a_backend_the_examiner_stopped(monkeypatch):
    gw = _gateway("backend-a", "backend-b")
    await gw.backends["backend-a"].start()
    assert await _rest(gw, "stop", "backend-a") == (
        200,
        {"status": "stopped", "name": "backend-a"},
    )
    await _checker_passes(gw, monkeypatch)
    assert not gw.backends["backend-a"].started
    assert gw.backends["backend-b"].started  # control: one nobody stopped starts


async def test_a_stop_of_a_backend_already_down_holds_it_too(monkeypatch):
    gw = _gateway("backend-a")
    status, body = await _rest(gw, "stop", "backend-a")
    assert (status, body["status"]) == (200, "already_stopped")
    await _checker_passes(gw, monkeypatch)
    assert not gw.backends["backend-a"].started


async def test_the_stop_survives_a_gateway_restart(held_file):
    gw = _gateway("backend-a", "backend-b")
    await gw.backends["backend-a"].start()
    await _rest(gw, "stop", "backend-a")
    assert json.loads(held_file.read_text(encoding="utf-8")) == ["backend-a"]

    again = _gateway("backend-a", "backend-b")  # reads the file at its start
    await again._start_all()
    assert not again.backends["backend-a"].started
    assert again.backends["backend-b"].started


async def test_a_call_to_a_held_backend_is_refused_naming_the_stop():
    gw = _gateway("backend-a")
    await _rest(gw, "stop", "backend-a")
    with pytest.raises(RuntimeError) as refused:
        await gw.ensure_backend_started("backend-a")
    assert str(refused.value) == (
        "backend-a was stopped by the examiner; tell the examiner. "
        "`vhir service status` shows its state."
    )
    assert not gw.backends["backend-a"].started


@pytest.mark.parametrize("action", ["start", "restart"])
async def test_a_start_or_restart_ends_the_hold(action, held_file, monkeypatch):
    gw = _gateway("backend-a")
    await _rest(gw, "stop", "backend-a")
    status, body = await _rest(gw, action, "backend-a")
    assert status == 200, body
    assert gw.backends["backend-a"].started
    assert json.loads(held_file.read_text(encoding="utf-8")) == []

    await gw.backends["backend-a"].stop()  # a crash, not the examiner's stop
    await _checker_passes(gw, monkeypatch)
    assert gw.backends["backend-a"].started


async def test_the_checker_does_not_reload_a_held_join(held_file, monkeypatch):
    held_file.parent.mkdir(parents=True)
    held_file.write_text('["backend-a"]', encoding="utf-8")
    gw = _gateway()
    gw._unloaded = {"backend-a": {"type": "http"}, "backend-c": {"type": "http"}}
    await _checker_passes(gw, monkeypatch, passes=1)
    assert "backend-a" not in gw._pending_backends
    assert "backend-c" in gw._pending_backends  # control: one not held is retried


@pytest.mark.parametrize("text", ["{not json", '{"backend-a": 1}', "[1]", "\xff"])
async def test_a_hold_file_that_cant_be_used_holds_nothing_and_says_so(
    text, held_file, caplog
):
    held_file.parent.mkdir(parents=True)
    held_file.write_bytes(text.encode("latin-1"))
    with caplog.at_level(logging.ERROR, logger="sift_gateway.server"):
        gw = _gateway("backend-a")
    assert f"{held_file}" in caplog.text
    assert "no backend is held stopped" in caplog.text
    await gw._start_all()
    assert gw.backends["backend-a"].started


@pytest.mark.parametrize(
    ("fails", "status"), [(asyncio.TimeoutError, 504), (RuntimeError, 500)]
)
async def test_a_stop_that_fails_says_the_backend_stays_held(
    fails, status, held_file, monkeypatch
):
    gw = _gateway("backend-a")
    backend = gw.backends["backend-a"]
    await backend.start()

    async def stop():
        raise fails("synthetic stop failure")

    monkeypatch.setattr(backend, "stop", stop)
    got, body = await _rest(gw, "stop", "backend-a")
    assert got == status, body
    assert body["error"].endswith(
        ": it stays held and won't be restarted; it may still be running"
    ), body
    assert json.loads(held_file.read_text(encoding="utf-8")) == ["backend-a"]


async def test_a_reload_loads_a_held_backend_and_doesnt_start_it(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / ".vhir").mkdir()
    (tmp_path / ".vhir" / "gateway.yaml").write_text("{}", encoding="utf-8")
    confs = {"backend-a": {"type": "http"}, "backend-c": {"type": "http"}}
    monkeypatch.setattr(
        "sift_gateway.config.load_config", lambda path: {"backends": confs}
    )
    made = {n: MockBackend(n, tools=[make_tool(f"{n}_tool")]) for n in confs}
    monkeypatch.setattr(server, "create_backend", lambda name, conf: made[name])
    gw = _gateway()
    gw.hold("backend-a", True)
    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(gateway=gw)))
    resp = await rest.reload_backends(request)
    assert json.loads(resp.body)["pending"] == ["backend-a", "backend-c"]
    started = await _load(gw)
    assert gw.backends["backend-a"] is made["backend-a"]
    assert started == {"backend-a": False, "backend-c": True}  # control: c starts


async def test_a_stop_while_it_reloads_holds_it_and_the_load_starts_nothing(
    held_file, monkeypatch
):
    gw = _gateway("backend-a")
    await gw.backends["backend-a"].start()
    gw._pending_backends["backend-a"] = {"type": "http"}  # a reload queued
    want = (
        "Backend backend-a is reloading: it stays held and won't be restarted; "
        "it may still be running"
    )
    assert await _rest(gw, "stop", "backend-a") == (503, {"error": want})
    new = MockBackend("backend-a", tools=[make_tool("backend-a_tool")])
    monkeypatch.setattr(server, "create_backend", lambda name, conf: new)
    gw._reload_event.set()
    started = await _load(gw)
    assert gw.backends["backend-a"] is new
    assert started == {"backend-a": False}
    assert json.loads(held_file.read_text(encoding="utf-8")) == ["backend-a"]


async def test_a_call_to_a_held_backends_tool_names_the_stop():
    gw = _gateway("backend-a", "backend-b")
    for backend in gw.backends.values():
        await backend.start()
    await gw._build_tool_map()
    await _rest(gw, "stop", "backend-a")
    with pytest.raises(RuntimeError) as refused:
        await gw.call_tool("backend-a_tool", {})
    assert str(refused.value) == (
        "backend-a was stopped by the examiner; tell the examiner. "
        "`vhir service status` shows its state."
    )
    with pytest.raises(KeyError):  # control: a tool no backend has
        await gw.call_tool("no_such_tool", {})


def _unlisted_note(*names: str) -> str:
    return " ".join(
        f"{n} is held by the examiner and its tools aren't listed, so this name "
        "may belong to it."
        for n in names
    )


async def _held_since_boot(held_file, held: list[str], *names: str) -> Gateway:
    """A gateway of ``names`` whose ``held`` were stopped before this boot:
    not started, so their tools were never listed."""
    held_file.parent.mkdir(parents=True)
    held_file.write_text(json.dumps(held), encoding="utf-8")
    gw = _gateway(*names)
    await gw._start_all()
    assert [n for n in names if not gw.backends[n].started] == held
    return gw


async def test_a_call_by_a_backend_held_since_boots_prefix_names_the_stop(held_file):
    gw = await _held_since_boot(held_file, ["backend-a"], "backend-a", "backend-b")
    with pytest.raises(RuntimeError) as refused:
        await gw.call_tool("backend-a__backend-a_tool", {})
    assert str(refused.value) == _HELD_A
    assert await gw.call_tool("backend-b_tool", {})  # control: one not held


async def test_a_bare_name_while_a_backend_is_held_unlisted_is_unknown_with_a_note(
    held_file,
):
    """The bare name says nothing of whose it is: it is unknown, and the reply
    says which held backends' tools weren't listed, never that it is theirs."""
    gw = await _held_since_boot(held_file, ["backend-a"], "backend-a", "backend-b")
    for name in ("backend-a_tool", "no_such_tool"):
        with pytest.raises(KeyError):
            await gw.call_tool(name, {})
        want = f"Tool {name} was not found. {_unlisted_note('backend-a')}"
        assert gw.unserved_text(name) == want
    transport = httpx.ASGITransport(app=_make_test_app(gw))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
        typo = await client.post("/api/v1/tools/no_such_tool", json={"arguments": {}})
    assert (typo.status_code, typo.json()) == (
        404,
        {"error": f"Tool no_such_tool was not found. {_unlisted_note('backend-a')}"},
    )


async def test_a_bare_name_names_every_backend_held_unlisted(held_file):
    gw = await _held_since_boot(
        held_file, ["backend-a", "backend-c"], "backend-a", "backend-b", "backend-c"
    )
    with pytest.raises(KeyError):
        await gw.call_tool("no_such_tool", {})
    assert gw.unserved_text("no_such_tool") == (
        f"Tool no_such_tool was not found. {_unlisted_note('backend-a', 'backend-c')}"
    )


async def test_a_bare_name_with_nothing_held_is_plainly_unknown(held_file):
    gw = await _held_since_boot(held_file, [], "backend-a")
    with pytest.raises(KeyError):
        await gw.call_tool("no_such_tool", {})
    assert gw.unserved_text("no_such_tool") is None
    transport = httpx.ASGITransport(app=_make_test_app(gw))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
        typo = await client.post("/api/v1/tools/no_such_tool", json={"arguments": {}})
    assert (typo.status_code, typo.json()) == (
        404,
        {"error": "Tool not found: no_such_tool"},
    )


async def test_a_stop_that_cant_be_recorded_stops_nothing(held_file, monkeypatch):
    held_file.parent.parent.mkdir(parents=True, exist_ok=True)
    held_file.parent.write_text("a file where the folder goes", encoding="utf-8")
    gw = _gateway("backend-a")
    await gw.backends["backend-a"].start()
    status, body = await _rest(gw, "stop", "backend-a")
    assert status == 500
    want = "backend-a not stopped: the stop couldn't be recorded ("
    assert body["error"].startswith(want), body
    assert gw.backends["backend-a"].started
    await _checker_passes(gw, monkeypatch)
    assert gw.backends["backend-a"].started


class _StoppedWhile(MockBackend):
    """backend-a, which the examiner stops while the loader starts it: before
    it runs ("before-start") or once it runs ("start"), or lists its tools
    ("list"). It keeps the stop's answer, and whether it ran each time its
    tools were listed."""

    def __init__(self, gw: Gateway, during: str):
        super().__init__("backend-a", tools=[make_tool("backend-a_tool")])
        self.gw, self.during = gw, during
        self.stops: list[tuple[int, dict]] = []
        self.listed_running: list[bool] = []

    async def start(self) -> None:
        if self.during == "before-start":
            self.stops.append(await _rest(self.gw, "stop", self.name))
        await super().start()
        if self.during == "start":
            self.stops.append(await _rest(self.gw, "stop", self.name))

    async def list_tools(self):
        self.listed_running.append(self._started)
        if self.during == "list" and not self.stops:
            self.stops.append(await _rest(self.gw, "stop", self.name))
        return await super().list_tools()


@pytest.mark.parametrize("during", ["start", "list"])
async def test_a_stop_while_the_loader_loads_it_leaves_it_stopped(during, monkeypatch):
    gw = _gateway()
    backend = _StoppedWhile(gw, during)
    monkeypatch.setattr(server, "create_backend", lambda name, conf: backend)
    gw._pending_backends["backend-a"] = {"type": "http"}
    gw._reload_event.set()
    started = await _load(gw)
    assert backend.stops == [(503, {"error": _RELOADING_A})]
    assert started == {"backend-a": False}
    # stopped during its start: closed before its tools were listed
    assert backend.listed_running == ([] if during == "start" else [True])
    with pytest.raises(RuntimeError) as refused:  # its tools may never be listed
        await gw.call_tool("backend-a__backend-a_tool", {})
    assert str(refused.value) == _HELD_A


async def test_a_stop_while_a_boot_backend_reloads_stops_the_old_one_too(monkeypatch):
    gw = _gateway("backend-a")
    old = gw.backends["backend-a"]
    await old.start()
    gw._pending_backends["backend-a"] = {"type": "http"}  # a reload queued
    assert await _rest(gw, "stop", "backend-a") == (503, {"error": _RELOADING_A})
    new = MockBackend("backend-a", tools=[make_tool("backend-a_tool")])
    monkeypatch.setattr(server, "create_backend", lambda name, conf: new)
    gw._reload_event.set()
    assert await _load(gw) == {"backend-a": False}
    assert not old.started
    assert gw._retired == []  # nothing left for the gateway's own stop
    assert await _rest(gw, "stop", "backend-a") == (
        200,
        {"status": "already_stopped", "name": "backend-a"},
    )


async def test_a_stop_before_the_new_one_runs_still_stops_the_old_one(monkeypatch):
    gw = _gateway("backend-a")
    old = gw.backends["backend-a"]
    await old.start()
    new = _StoppedWhile(gw, "before-start")  # served, not yet started
    monkeypatch.setattr(server, "create_backend", lambda name, conf: new)
    gw._pending_backends["backend-a"] = {"type": "http"}
    gw._reload_event.set()
    assert await _load(gw) == {"backend-a": False}
    assert new.stops == [(200, {"status": "already_stopped", "name": "backend-a"})]
    assert not old.started
    assert gw._retired == []


class _StoppedDuringItsStop(MockBackend):
    """backend-a, running: the examiner's stop comes while the loader's stop
    of it is still running."""

    def __init__(self, gw: Gateway):
        super().__init__("backend-a", tools=[make_tool("backend-a_tool")])
        self.gw = gw
        self.stop_calls = 0
        self.examiners: list[asyncio.Task] = []

    async def stop(self) -> None:
        self.stop_calls += 1
        if self.stop_calls == 1:  # the examiner's stop, a request of its own
            self.examiners.append(
                asyncio.ensure_future(_rest(self.gw, "stop", self.name))
            )
            await asyncio.sleep(0.05)  # it reaches this copy's stop
        await super().stop()


@on_both_loops
async def test_an_examiners_stop_during_the_old_ones_stop_stops_it_once(monkeypatch):
    gw = _gateway()
    old = gw.backends["backend-a"] = _StoppedDuringItsStop(gw)
    await old.start()
    gw._pending_backends["backend-a"] = {"type": "http"}  # a reload queued
    assert await _rest(gw, "stop", "backend-a") == (503, {"error": _RELOADING_A})
    new = MockBackend("backend-a", tools=[make_tool("backend-a_tool")])
    monkeypatch.setattr(server, "create_backend", lambda name, conf: new)
    gw._reload_event.set()
    assert await _load(gw) == {"backend-a": False}  # the loader didn't fail
    assert [await examiner for examiner in old.examiners] == [
        (200, {"status": "already_stopped", "name": "backend-a"})
    ]
    assert (old.stop_calls, old.started) == (1, False)
    assert gw._retired == []


class _StopFailsOnce(MockBackend):
    """backend-a, whose first stop fails and leaves it running."""

    def __init__(self):
        super().__init__("backend-a", tools=[make_tool("backend-a_tool")])
        self.stop_calls = 0

    async def stop(self) -> None:
        self.stop_calls += 1
        if self.stop_calls == 1:
            raise ConnectionError("synthetic: backend-a's stop failed")
        await super().stop()


async def test_an_old_backend_whose_stop_fails_is_stopped_with_the_gateway(
    monkeypatch,
):
    gw = _gateway()
    old = gw.backends["backend-a"] = _StopFailsOnce()
    await old.start()
    gw._pending_backends["backend-a"] = {"type": "http"}  # a reload queued
    assert await _rest(gw, "stop", "backend-a") == (503, {"error": _RELOADING_A})
    new = MockBackend("backend-a", tools=[make_tool("backend-a_tool")])
    monkeypatch.setattr(server, "create_backend", lambda name, conf: new)
    gw._reload_event.set()
    assert await _load(gw) == {"backend-a": False}
    assert old.stop_calls == 1
    assert old.started  # its stop failed: still running
    assert gw._retired == [old]  # kept for the gateway's own stop
    await gw.stop()
    assert old.stop_calls == 2
    assert not old.started


async def test_a_second_stop_stops_an_old_backend_still_running(monkeypatch):
    gw = _gateway()
    old = gw.backends["backend-a"] = _StopFailsOnce()
    await old.start()
    gw._pending_backends["backend-a"] = {"type": "http"}  # a reload queued
    assert await _rest(gw, "stop", "backend-a") == (503, {"error": _RELOADING_A})
    new = MockBackend("backend-a", tools=[make_tool("backend-a_tool")])
    monkeypatch.setattr(server, "create_backend", lambda name, conf: new)
    gw._reload_event.set()
    assert await _load(gw) == {"backend-a": False}
    assert old.started  # its first stop failed
    assert await _rest(gw, "stop", "backend-a") == (
        200,
        {"status": "stopped", "name": "backend-a"},
    )
    assert (old.stop_calls, old.started) == (2, False)
    assert gw._retired == []
    assert await _rest(gw, "stop", "backend-a") == (
        200,
        {"status": "already_stopped", "name": "backend-a"},
    )


@pytest.mark.parametrize("then", ["service stop", "gateway stop"])
async def test_an_old_copy_the_loader_cant_stop_is_logged_and_the_next_stop_stops_it(
    then, monkeypatch, caplog
):
    gw = _gateway()
    old = gw.backends["backend-a"] = _StopFailsOnce()
    await old.start()
    gw._pending_backends["backend-a"] = {"type": "http"}  # a reload queued
    assert await _rest(gw, "stop", "backend-a") == (503, {"error": _RELOADING_A})
    new = MockBackend("backend-a", tools=[make_tool("backend-a_tool")])
    monkeypatch.setattr(server, "create_backend", lambda name, conf: new)
    gw._reload_event.set()
    with caplog.at_level(logging.WARNING, logger="sift_gateway.server"):
        assert await _load(gw) == {"backend-a": False}
    assert (
        "Backend backend-a not stopped: synthetic: backend-a's stop failed"
        in caplog.text
    )
    assert old.started and gw._retired == [old]  # back on, still running
    if then == "service stop":
        assert await _rest(gw, "stop", "backend-a") == (
            200,
            {"status": "stopped", "name": "backend-a"},
        )
        assert gw._retired == []
    else:
        await gw.stop()
    assert (old.stop_calls, old.started) == (2, False)


class _StopHangsOnce(MockBackend):
    """backend-a, whose first stop never ends: only a cancel ends it."""

    def __init__(self):
        super().__init__("backend-a", tools=[make_tool("backend-a_tool")])
        self.stop_calls = 0
        self.stopping = asyncio.Event()

    async def stop(self) -> None:
        self.stop_calls += 1
        if self.stop_calls == 1:
            self.stopping.set()
            await asyncio.Event().wait()
        await super().stop()


async def test_an_old_copy_whose_stop_is_cancelled_goes_back_for_the_gateways_stop(
    monkeypatch,
):
    gw = _gateway()
    old = gw.backends["backend-a"] = _StopHangsOnce()
    await old.start()
    gw._pending_backends["backend-a"] = {"type": "http"}  # a reload queued
    assert await _rest(gw, "stop", "backend-a") == (503, {"error": _RELOADING_A})
    new = MockBackend("backend-a", tools=[make_tool("backend-a_tool")])
    monkeypatch.setattr(server, "create_backend", lambda name, conf: new)
    gw._reload_event.set()
    loader = asyncio.ensure_future(gw._backend_loader())
    await _until(old.stopping.is_set)
    assert gw._retired == []  # the loader has it
    loader.cancel()  # as the gateway's shutdown does
    with contextlib.suppress(asyncio.CancelledError):
        await loader
    assert old.started and gw._retired == [old]  # back on, still running
    await gw.stop()
    assert (old.stop_calls, old.started) == (2, False)


class _OtherStopDuringItsStop(MockBackend):
    """A retired copy of backend-a: with ``gw``, a second stop of backend-a's
    retired copies comes, as a task of its own, while its first stop runs,
    which then ends as ``ends`` says: stopped, or failed and still running."""

    def __init__(self, gw: Gateway | None = None, ends: str = "stopped"):
        super().__init__("backend-a", tools=[make_tool("backend-a_tool")])
        self.gw = gw
        self.ends = ends
        self.stop_calls = 0
        self.others: list[asyncio.Task] = []

    async def stop(self) -> None:
        self.stop_calls += 1
        if self.gw is not None and self.stop_calls == 1:
            self.others.append(asyncio.ensure_future(self.gw.stop_retired(self.name)))
            await asyncio.sleep(0.05)  # it takes the second, then waits on this
            if self.ends == "fails":
                raise ConnectionError("synthetic: backend-a's stop failed")
        await super().stop()


@pytest.mark.parametrize(
    ("first_ends", "said"), [("stopped", (True, True)), ("fails", (False, False))]
)
@on_both_loops
async def test_a_retired_copy_another_stop_took_is_left_to_it_not_a_failure(
    first_ends, said
):
    gw = _gateway()
    first = _OtherStopDuringItsStop(gw, first_ends)
    second = _OtherStopDuringItsStop()
    for copy in (first, second):
        await copy.start()
    gw._retired += [first, second]
    # the second was taken, and stopped, by the stop that came meanwhile,
    # which waits on the first's stop and says how that one ended
    assert await gw.stop_retired("backend-a") == said
    assert [await other for other in first.others] == [(True, first_ends == "stopped")]
    assert (first.stop_calls, second.stop_calls) == (1, 1)
    assert first.started == (first_ends == "fails") and not second.started
    assert gw._retired == ([first] if first_ends == "fails" else [])


class _StopWaits(MockBackend):
    """A retired copy of backend-a whose first stop waits for ``go``, then
    stops it or fails; a cancel of that stop leaves it running."""

    def __init__(self, ends: str):
        super().__init__("backend-a", tools=[make_tool("backend-a_tool")])
        self.ends = ends
        self.stop_calls = 0
        self.stopping = asyncio.Event()
        self.go = asyncio.Event()

    async def stop(self) -> None:
        self.stop_calls += 1
        if self.stop_calls == 1:
            self.stopping.set()
            await self.go.wait()
            if self.ends == "fails":
                raise ConnectionError("synthetic: backend-a's stop failed")
        await super().stop()


@pytest.mark.parametrize("ends", ["stopped", "fails", "cancelled"])
@on_both_loops
async def test_a_stop_during_another_stop_of_a_retired_copy_answers_by_how_it_ends(
    ends,
):
    """A service stop that comes while another stop has a retired copy waits
    for that stop and answers by its end: stopped, already_stopped with the
    copy down; failed or cancelled, the warning the first stop's reply has."""
    gw = _gateway("backend-a")  # the current one is down
    old = _StopWaits(ends)
    await old.start()
    gw._retired.append(old)
    owner = asyncio.ensure_future(gw.stop_retired("backend-a"))
    await _until(old.stopping.is_set)
    assert gw._retired == []  # the first stop has it

    async def other_stop():
        reply = await _rest(gw, "stop", "backend-a")
        return reply, old.started  # whether the copy still ran at the reply

    other = asyncio.ensure_future(other_stop())
    await asyncio.sleep(0.05)  # it reaches the first stop's copy
    if ends == "cancelled":
        owner.cancel()
    else:
        old.go.set()
    body = {"status": "already_stopped", "name": "backend-a"}
    if ends != "stopped":
        body["warning"] = _OLD_RUNS_A
    assert await other == ((200, body), ends != "stopped")
    if ends == "cancelled":
        with pytest.raises(asyncio.CancelledError):
            await owner
    else:
        assert await owner == ((True, True) if ends == "stopped" else (False, False))
    assert old.stop_calls == 1
    assert old.started == (ends != "stopped")
    assert gw._retired == ([] if ends == "stopped" else [old])


@on_both_loops
async def test_a_stop_that_waits_past_its_bound_on_another_stop_warns_and_leaves_it_be(
    monkeypatch,
):
    """A service stop that waits on another stop of a retired copy past its
    bound answers with the warning, and leaves that stop to end on its own:
    its wait running out never cancels the other stop."""
    monkeypatch.setattr(server, "_OTHER_STOP_WAIT", 0.05)
    gw = _gateway("backend-a")  # the current one is down
    old = _StopWaits("stopped")
    await old.start()
    gw._retired.append(old)
    owner = asyncio.ensure_future(gw.stop_retired("backend-a"))
    await _until(old.stopping.is_set)
    assert gw._retired == []  # the first stop has it
    assert await asyncio.wait_for(_rest(gw, "stop", "backend-a"), timeout=5) == (
        200,
        {"status": "already_stopped", "name": "backend-a", "warning": _OLD_RUNS_A},
    )
    assert not owner.done() and old.started  # the first stop still runs
    old.go.set()
    assert await owner == (True, True)
    assert (old.stop_calls, old.started) == (1, False)
    assert gw._retired == []


@pytest.mark.parametrize("ends", ["fails", "outlasts"])
@on_both_loops
async def test_the_gateways_stop_waits_on_a_retired_copys_stop_in_flight(
    ends, monkeypatch, caplog
):
    """The gateway's stop also covers a retired copy another stop has in
    hand: it waits for that stop, within the bound, and stops the copy when
    that stop leaves it running; past the bound it logs that the copy may
    still run, and goes on."""
    await _stop_waits_in_flight(ends, monkeypatch, caplog)


@pytest.mark.parametrize("ends", ["fails", "outlasts"])
async def test_the_gateways_stop_waits_on_a_retired_copys_stop_in_flight_plain(
    ends, monkeypatch, caplog
):
    """The same, on the test's own loop only: it needs no uvloop."""
    await _stop_waits_in_flight(ends, monkeypatch, caplog)


async def _stop_waits_in_flight(ends: str, monkeypatch, caplog) -> None:
    if ends == "outlasts":
        monkeypatch.setattr(server, "_OTHER_STOP_WAIT", 0.05)
    gw = _gateway("backend-a")
    old = _StopWaits("fails" if ends == "fails" else "stopped")
    await old.start()
    gw._retired.append(old)
    owner = asyncio.ensure_future(gw.stop_retired("backend-a"))
    await _until(old.stopping.is_set)
    assert gw._retired == []  # the first stop has it
    shutdown = asyncio.ensure_future(gw.stop())
    if ends == "fails":
        old.go.set()  # that stop fails: the copy goes back on, still running
        await asyncio.wait_for(shutdown, timeout=5)
        assert await owner == (False, False)
        assert (old.stop_calls, old.started) == (2, False)  # the gateway stopped it
        return
    with caplog.at_level(logging.ERROR, logger="sift_gateway.server"):
        await asyncio.wait_for(shutdown, timeout=5)
    assert (
        "Backend backend-a: another stop of an older copy still runs after "
        "0.05s; it may still be running" in caplog.text
    )
    assert not owner.done() and old.started  # left to that stop
    old.go.set()
    assert await owner == (True, True)
    assert (old.stop_calls, old.started) == (1, False)


async def test_the_gateways_stop_goes_on_past_a_wait_that_runs_out(monkeypatch, caplog):
    """A wait on another stop that runs past the bound is logged, and the
    gateway's stop still stops the retired copies no stop has in hand."""
    monkeypatch.setattr(server, "_OTHER_STOP_WAIT", 0.05)
    gw = _gateway("backend-a")
    held = _StopWaits("stopped")
    await held.start()
    left = MockBackend("backend-a", tools=[make_tool("backend-a_tool")])
    await left.start()
    gw._retired.append(held)
    owner = asyncio.ensure_future(gw.stop_retired("backend-a"))
    await _until(held.stopping.is_set)
    gw._retired.append(left)  # a copy no stop has in hand
    with caplog.at_level(logging.ERROR, logger="sift_gateway.server"):
        await asyncio.wait_for(gw.stop(), timeout=5)
    assert "another stop of an older copy still runs after 0.05s" in caplog.text
    assert not left.started  # stopped after the log
    assert not owner.done() and held.started  # left to that stop
    held.go.set()
    assert await owner == (True, True)
    assert (held.stop_calls, held.started) == (1, False)


@pytest.mark.parametrize("ends", ["stopped", "outlasts"])
async def test_the_gateways_stop_waits_on_a_copy_another_stop_takes_while_it_waits(
    ends, monkeypatch, caplog
):
    """A stop of two retired copies takes the second while the gateway's stop
    waits on the first: the gateway's stop waits on the second too, within
    the same bound, and logs it by name when that runs out; it never ends
    with a copy still stopping and nothing said."""
    if ends == "outlasts":
        monkeypatch.setattr(server, "_OTHER_STOP_WAIT", 0.5)
    gw = _gateway("backend-a")
    first, second = _StopWaits("stopped"), _StopWaits("stopped")
    for copy in (gw.backends["backend-a"], first, second):
        await copy.start()
    gw._retired += [first, second]
    owner = asyncio.ensure_future(gw.stop_retired("backend-a"))
    await _until(first.stopping.is_set)
    assert gw._retired == [second]  # the stop has the first, the second next
    shutdown = asyncio.ensure_future(gw.stop())
    await _until(lambda: not gw.backends["backend-a"].started)
    await asyncio.sleep(0.05)  # it reaches its wait on the first
    first.go.set()  # that stop takes the second
    await _until(second.stopping.is_set)
    assert gw._retired == []
    if ends == "stopped":
        done, _ = await asyncio.wait({shutdown}, timeout=0.05)
        assert not done, "the gateway's stop ended with the second still stopping"
        second.go.set()
        await asyncio.wait_for(shutdown, timeout=5)
        assert await owner == (True, True)
        assert (first.stop_calls, second.stop_calls) == (1, 1)
        assert not first.started and not second.started
        return
    with caplog.at_level(logging.ERROR, logger="sift_gateway.server"):
        await asyncio.wait_for(shutdown, timeout=5)
    assert (
        "Backend backend-a: another stop of an older copy still runs after "
        "0.5s; it may still be running" in caplog.text
    )
    assert not owner.done() and second.started  # left to that stop
    second.go.set()
    assert await owner == (True, True)
    assert (second.stop_calls, second.started) == (1, False)


async def test_a_held_backend_whose_reload_fails_isnt_started_again(monkeypatch):
    gw = _gateway()
    first = MockBackend("backend-a", tools=[make_tool("backend-a_tool")])
    made = [first]

    def create(name, conf):
        if not made:
            raise ConnectionError("synthetic: backend-a can't be reached")
        return made.pop()

    monkeypatch.setattr(server, "create_backend", create)
    loader = asyncio.ensure_future(gw._backend_loader())
    try:
        gw._pending_backends["backend-a"] = {"type": "http"}
        gw._reload_event.set()
        await _until(lambda: first.started and not gw._pending_backends)
        assert await _rest(gw, "stop", "backend-a") == (
            200,
            {"status": "stopped", "name": "backend-a"},
        )
        again = {"type": "http"}  # a reload of the stopped one, which fails
        gw._single_attempt["backend-a"] = again
        gw._pending_backends["backend-a"] = again
        gw._reload_event.set()
        await _until(lambda: not gw._pending_backends)
    finally:
        loader.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await loader
    assert gw.backends["backend-a"] is first
    assert not first.started


async def test_a_stop_during_a_reload_that_never_loads_stops_the_old_one(
    held_file, monkeypatch
):
    gw = _gateway("backend-a")
    old = gw.backends["backend-a"]
    await old.start()
    gw._pending_backends["backend-a"] = {"type": "http"}  # a reload queued
    assert await _rest(gw, "stop", "backend-a") == (503, {"error": _RELOADING_A})

    def create(name, conf):
        raise ConnectionError("synthetic: backend-a can't be reached")

    monkeypatch.setattr(server, "create_backend", create)
    monkeypatch.setattr(server, "_LOAD_RETRY_SECONDS", 0)
    gw._reload_event.set()
    assert await _load(gw) == {"backend-a": False}
    assert gw.backends["backend-a"] is old  # put back, as it was: stopped
    assert not old.started
    assert json.loads(held_file.read_text(encoding="utf-8")) == ["backend-a"]


async def test_a_rest_call_to_a_held_backends_tool_names_the_stop():
    gw = _gateway("backend-a", "backend-b")
    for backend in gw.backends.values():
        await backend.start()
    await gw._build_tool_map()
    await _rest(gw, "stop", "backend-a")
    transport = httpx.ASGITransport(app=_make_test_app(gw))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
        held = await client.post("/api/v1/tools/backend-a_tool", json={"arguments": {}})
        served = await client.post(
            "/api/v1/tools/backend-b_tool", json={"arguments": {}}
        )
    assert (held.status_code, held.json()) == (
        404,
        {"error": _HELD_A, "tool": "backend-a_tool"},
    )
    assert served.status_code == 200, served.text  # control: one nobody stopped


async def test_a_rest_call_to_a_crashed_held_backends_tool_names_the_stop():
    gw = _gateway("backend-a")
    await gw.backends["backend-a"].start()
    await gw._build_tool_map()
    await gw.backends["backend-a"].stop()  # a crash: its tool stays in the map
    assert await _rest(gw, "stop", "backend-a") == (
        200,
        {"status": "already_stopped", "name": "backend-a"},
    )
    transport = httpx.ASGITransport(app=_make_test_app(gw))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
        held = await client.post("/api/v1/tools/backend-a_tool", json={"arguments": {}})
    assert (held.status_code, held.json()) == (
        404,
        {"error": _HELD_A, "tool": "backend-a_tool"},
    )


@pytest.mark.parametrize("route", ["aggregate", "per-backend"])
async def test_an_mcp_call_to_a_held_backends_tool_names_the_stop(route):
    gw = _gateway("backend-a")
    await gw.backends["backend-a"].start()
    await gw._build_tool_map()
    await _rest(gw, "stop", "backend-a")
    mcp = (
        create_mcp_server(gw)
        if route == "aggregate"
        else create_backend_mcp_server(gw, "backend-a")
    )
    async with create_connected_server_and_client_session(mcp) as client:
        result = await client.call_tool("backend-a_tool", {})
    text = " | ".join(getattr(c, "text", repr(c)) for c in result.content)
    assert result.isError, text
    assert _HELD_A in text


_OLD_RUNS_A = (
    "an older copy of backend-a left from a reload didn't stop and may still "
    "be running."
)
_STOP_FAILED_A = (
    "Failed to stop service backend-a: it stays held and won't be restarted; "
    "it may still be running"
)


@pytest.mark.parametrize(
    ("running", "status"), [(True, "stopped"), (False, "already_stopped")]
)
async def test_an_old_copy_that_wont_stop_leaves_the_current_one_stopped_and_says_so(
    running, status, held_file, monkeypatch
):
    gw = _gateway("backend-a")
    current = gw.backends["backend-a"]
    if running:
        await current.start()
    old = MockBackend("backend-a", tools=[make_tool("backend-a_tool")])
    await old.start()
    gw._retired.append(old)  # a copy a reload retired, still running
    current_ran: list[bool] = []

    async def stop():
        current_ran.append(current.started)
        raise ConnectionError("synthetic: the old copy's stop failed")

    monkeypatch.setattr(old, "stop", stop)
    assert await _rest(gw, "stop", "backend-a") == (
        200,
        {"status": status, "name": "backend-a", "warning": _OLD_RUNS_A},
    )
    assert current_ran == [False]  # the current one was stopped first
    assert not current.started
    assert old.started and gw._retired == [old]  # kept for the gateway's own stop
    assert json.loads(held_file.read_text(encoding="utf-8")) == ["backend-a"]


async def test_a_current_backend_that_wont_stop_is_a_500(held_file, monkeypatch):
    gw = _gateway("backend-a")
    current = gw.backends["backend-a"]
    await current.start()
    old = MockBackend("backend-a", tools=[make_tool("backend-a_tool")])
    await old.start()
    gw._retired.append(old)

    async def stop():
        raise RuntimeError("synthetic stop failure")

    monkeypatch.setattr(current, "stop", stop)
    assert await _rest(gw, "stop", "backend-a") == (500, {"error": _STOP_FAILED_A})
    assert current.started
    assert json.loads(held_file.read_text(encoding="utf-8")) == ["backend-a"]


async def test_a_held_backend_a_failed_stop_left_running_isnt_served(
    held_file, monkeypatch
):
    gw = _gateway("backend-a", "backend-b")
    for backend in gw.backends.values():
        await backend.start()
    await gw._build_tool_map()
    current = gw.backends["backend-a"]

    async def stop():
        raise RuntimeError("synthetic stop failure")

    monkeypatch.setattr(current, "stop", stop)
    status, body = await _rest(gw, "stop", "backend-a")
    assert status == 500, body
    assert current.started  # held, and still running
    with pytest.raises(RuntimeError) as refused:
        await gw.call_tool("backend-a_tool", {})
    assert str(refused.value) == _HELD_A
    assert await gw.ensure_backend_started("backend-a", "checker") == (current, False)
    assert await gw.call_tool("backend-b_tool", {})  # control: one not held


async def test_a_held_backend_a_failed_reload_left_running_isnt_served(
    held_file, monkeypatch
):
    gw = _gateway()
    old = gw.backends["backend-a"] = _StopFailsOnce()
    await old.start()
    gw._pending_backends["backend-a"] = {"type": "http"}  # a reload queued
    assert await _rest(gw, "stop", "backend-a") == (503, {"error": _RELOADING_A})

    def create(name, conf):
        raise ConnectionError("synthetic: backend-a can't be reached")

    monkeypatch.setattr(server, "create_backend", create)
    monkeypatch.setattr(server, "_LOAD_RETRY_SECONDS", 0)
    gw._reload_event.set()
    assert await _load(gw) == {"backend-a": True}  # its stop failed: still running
    assert gw.backends["backend-a"] is old and old.stop_calls == 1
    with pytest.raises(RuntimeError) as refused:
        await gw.call_tool("backend-a_tool", {})
    assert str(refused.value) == _HELD_A
    assert await _rest(gw, "stop", "backend-a") == (
        200,
        {"status": "stopped", "name": "backend-a"},
    )
    assert (old.stop_calls, old.started) == (2, False)


async def test_a_stop_rebuilds_the_tool_map_without_the_held_backends_tools(held_file):
    gw = _gateway("backend-a", "backend-b")
    for backend in gw.backends.values():
        await backend.start()
    await gw._build_tool_map()
    assert gw._tool_map == {
        "backend-a_tool": "backend-a",
        "backend-b_tool": "backend-b",
    }
    assert await _rest(gw, "stop", "backend-a") == (
        200,
        {"status": "stopped", "name": "backend-a"},
    )
    assert gw._tool_map == {"backend-b_tool": "backend-b"}
    assert gw._held_tools == {"backend-a_tool": "backend-a"}


def _refused(gw: Gateway, name: str) -> str:
    """Mark ``name`` down with its token refused, as its connect leaves it."""
    why = (
        f"{name} rejected the gateway's token (401 Unauthorized): the bearer "
        "token in gateway.yaml is wrong"
    )
    gw.backends[name]._started = False
    gw.backends[name].last_error = why
    return why


async def test_a_refused_token_and_a_held_unlisted_backend_are_both_said(held_file):
    gw = await _held_since_boot(held_file, ["backend-a"], "backend-a", "backend-b")
    why = _refused(gw, "backend-b")
    with pytest.raises(KeyError):
        await gw.call_tool("no_such_tool", {})
    assert gw.unserved_text("no_such_tool") == (
        f"Tool no_such_tool was not found. {why}. Until that's fixed, backend-b's "
        f"tools can't be listed. {_unlisted_note('backend-a')}"
    )


async def test_a_held_backend_whose_token_was_refused_gets_the_held_line_only(
    held_file,
):
    """Fixing its token lists nothing while it is held: no "until that's
    fixed" line for it, only that its token was also refused."""
    gw = await _held_since_boot(held_file, ["backend-a"], "backend-a", "backend-b")
    _refused(gw, "backend-a")
    assert gw.unserved_text("no_such_tool") == (
        f"Tool no_such_tool was not found. {_unlisted_note('backend-a')} "
        "Its token was also refused."
    )

    why = _refused(gw, "backend-b")  # one not held still gets its own line
    assert gw.unserved_text("no_such_tool") == (
        f"Tool no_such_tool was not found. {why}. Until that's fixed, backend-b's "
        f"tools can't be listed. {_unlisted_note('backend-a')} "
        "Its token was also refused."
    )


async def test_a_held_listed_backends_prefix_names_the_stop_and_its_bare_name_doesnt(
    held_file,
):
    gw = _gateway("backend-a", "backend-b")
    for backend in gw.backends.values():
        await backend.start()
    await gw._build_tool_map()
    await _rest(gw, "stop", "backend-a")  # listed before its stop
    with pytest.raises(RuntimeError) as refused:
        await gw.call_tool("backend-a__typo", {})
    assert str(refused.value) == _HELD_A
    with pytest.raises(KeyError):  # its own name is no tool of its
        await gw.call_tool("backend-a", {})
    assert gw.unserved_text("backend-a") is None


async def test_a_held_name_the_gateway_doesnt_know_answers_nothing(held_file):
    held_file.parent.mkdir(parents=True)
    held_file.write_text('["backend-x"]', encoding="utf-8")  # neither loaded nor joined
    gw = _gateway("backend-a")
    await gw._start_all()
    with pytest.raises(KeyError):
        await gw.call_tool("backend-x__x_tool", {})
    assert gw.unserved_text("backend-x__x_tool") is None


async def test_the_note_names_held_backends_in_sorted_order(held_file):
    held = ["backend-c", "backend-a", "backend-b"]  # stopped in this order
    gw = await _held_since_boot(held_file, held, *held, "backend-d")
    assert gw.unserved_text("no_such_tool") == (
        "Tool no_such_tool was not found. "
        f"{_unlisted_note('backend-a', 'backend-b', 'backend-c')}"
    )
