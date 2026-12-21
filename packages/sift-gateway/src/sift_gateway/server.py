"""Gateway class: backend management, tool aggregation, Starlette app."""

import asyncio
import contextlib
import json
import logging
import os
import sys
import time
from pathlib import Path
from typing import Literal

import anyio
from mcp.types import Tool
from sift_common.audit import AuditWriter
from starlette.applications import Starlette
from starlette.routing import Mount

from sift_gateway.auth import AuthMiddleware

if sys.version_info < (3, 11):
    from exceptiongroup import BaseExceptionGroup


class _NormalizeMCPPath:
    """Append trailing slash to per-backend MCP paths.

    Starlette Mount("/mcp/name") returns a 307 redirect for the exact
    path /mcp/name (no trailing slash). MCP streaming clients don't
    follow redirects, so the request falls through to the aggregate
    /mcp mount instead. This middleware rewrites the path in-place.
    """

    def __init__(self, app, backend_paths: frozenset[str] = frozenset()):
        self.app = app
        self.backend_paths = backend_paths

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope.get("path", "") in self.backend_paths:
            scope = dict(scope)
            scope["path"] += "/"
            if scope.get("raw_path"):
                scope["raw_path"] = scope["raw_path"] + b"/"
        await self.app(scope, receive, send)


from sift_gateway.audit_helpers import (
    POLL_TOOLS,
    _extract_audit_id,
    _summarize_result,
    _truncate_params,
)
from sift_gateway.backends import MCPBackend, create_backend
from sift_gateway.backends.base import BackendHeld, CallTimeout, in_own_task
from sift_gateway.backends.http_backend import TOKEN_REFUSED, HttpMCPBackend
from sift_gateway.health import health_routes
from sift_gateway.mcp_endpoint import (
    ANALYST_TOOLS,
    MCPAuthASGIApp,
    create_backend_mcp_server,
    create_mcp_server,
    create_session_manager,
)
from sift_gateway.rest import rest_routes, save_joined_backend
from sift_gateway.unsendable import UnsendableArguments, check_sendable

logger = logging.getLogger(__name__)

# A backend's earlier name, still served as a route to it when only the new
# name is configured.
BACKEND_ALIASES: dict[str, str] = {"threatintel-mcp": "opencti-mcp"}

# Pause between attempts to load a backend that joined after boot
_LOAD_RETRY_SECONDS = 10

# How often the late-start checker runs, and retries a join that isn't loaded
_LATE_START_SECONDS = 30
# A backend that keeps failing to start is tried on fewer of the checker's
# passes: the wait doubles from one pass up to this long. A call, or the
# examiner's start, starts it at once.
_LATE_START_MAX_SECONDS = 600

# How long a stop waits for another stop of a retired copy already in flight
_OTHER_STOP_WAIT = 10.0

# Backends the join API can add while the gateway runs. Their per-backend
# endpoint exists from boot, so a first join is served there, never by the
# aggregate endpoint.
JOINABLE: tuple[str, ...] = ("wintools-mcp",)


def _why(exc: BaseException) -> str:
    """A failed start, as the late-start back-off compares them."""
    return f"{type(exc).__name__}: {exc}"


def _held_path() -> Path:
    """The backends the examiner stopped, by name: none of them starts again
    (at boot, on a late-start pass or on a call) until the examiner starts it.
    Written by the gateway only; gateway.yaml is the examiner's."""
    return Path.home() / ".vhir" / "gateway-held.json"


def _read_held() -> set[str]:
    """The names in the hold file: none when there is no file, and none, said
    in the log, when it can't be read or isn't a list of names."""
    path = _held_path()
    try:
        found = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return set()
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        why = f"{type(exc).__name__}: {exc}"
    else:
        if isinstance(found, list) and all(isinstance(n, str) for n in found):
            return set(found)
        why = "not a list of backend names"
    logger.error("%s can't be used (%s): no backend is held stopped", path, why)
    return set()


async def _close_in_this_task(backend: MCPBackend) -> None:
    """Close a backend's connection from the task that opened it.

    Its transport's cancel scopes belong to that task; ``stop()`` of an HTTP
    backend closes them from a ``wait_for`` task before Python 3.12, which
    anyio refuses, and the error tears down the gateway's lifespan.
    An HTTP backend's runner task opens and closes its connection, so a
    stop only asks it to.
    """
    if isinstance(backend, HttpMCPBackend):
        with anyio.CancelScope(shield=True):  # bounded by its stop timeout
            await backend.stop()
        return
    # SB's own marking close, never through its stop(), which closes from a
    # wait_for task before Python 3.12. No scope of its own around this: the
    # stack's scopes must be the task's innermost when they exit
    await backend.close()


async def _stopped_now(backend: MCPBackend) -> bool:
    """Stop a backend another task started, as a service stop does; False,
    logged, when that fails or takes over 10 s."""
    try:
        await asyncio.wait_for(in_own_task(backend.stop()), timeout=10.0)
    except (Exception, BaseExceptionGroup) as exc:
        logger.warning("Backend %s not stopped: %s", backend.name, exc)
        return False
    return True


class Gateway:
    """Aggregates multiple MCP backends behind a single HTTP service.

    Manages backend lifecycles, builds a unified tool map, and routes
    tool calls to the appropriate backend.
    """

    def __init__(self, config: dict):
        self.config = config
        self.backends: dict[str, MCPBackend] = {}
        self._tool_map: dict[str, str] = {}  # tool_name -> backend_name
        self._tool_cache: dict[str, Tool] = {}  # tool_name -> Tool object
        # The MCP-route Servers built over this gateway: each validates calls
        # against its own copy of the tool schemas
        self._mcp_servers: list = []
        self._start_locks: dict[str, asyncio.Lock] = {}
        self._reload_event = asyncio.Event()
        self._pending_backends: dict[str, dict] = {}
        # Backends a re-join replaced that were started in another task: kept
        # referenced so they're never finalised from the wrong task.
        self._retired: list[MCPBackend] = []
        # A retired copy's stop in flight, off ``_retired``: whether it
        # stopped, for a stop that comes meanwhile to wait on
        self._retired_stops: dict[MCPBackend, asyncio.Future] = {}
        # Backends the loader started, by config: only its task may stop them
        self._hot: dict[str, dict] = {}
        self._reloaded: dict[str, asyncio.Event] = {}
        # A joined backend the loader couldn't load (yet), by its config, and
        # why: /health shows it, the late-start checker retries it, and a
        # service restart loads it
        self._unloaded: dict[str, dict] = {}
        self._load_errors: dict[str, str] = {}
        # Loads the checker or a restart queued, by the config queued: one
        # attempt each (a join gets 6), and a checker's retry loads the new
        # backend before closing the one still serving
        self._single_attempt: dict[str, dict] = {}
        self._retrying: dict[str, dict] = {}
        # Set by stop_late_start_checker: the checker and the boot start end
        # at their next step
        self._checker_stopping = False
        # Backends the boot start hasn't finished with: they read "starting"
        self._booting: set[str] = set()
        # A backend that failed to start: the checker's passes to skip before
        # it tries again, the wait in passes, and the error last logged
        # (logged again only when it changes). A start by anyone ends it.
        self._late_waits: dict[str, tuple[int, int, str]] = {}
        # Clear while the boot start runs: until it ends, a tool not in the
        # map may be one it is still listing
        self._boot_done = asyncio.Event()
        self._boot_done.set()
        # Backends the examiner stopped: kept stopped until the examiner
        # starts or restarts them, across gateway restarts too
        self._held: set[str] = _read_held()
        # A held backend's tools as last listed (tool -> backend), in memory
        # only: a call to one says the examiner stopped it
        self._held_tools: dict[str, str] = {}
        # Backends whose tools a rebuild has listed: a held one never listed
        # may serve any tool not in the map
        self._listed: set[str] = set()
        self._audit = AuditWriter(mcp_name="sift-gateway")

        # Create backend instances from config
        backends_config = config.get("backends", {})
        for name, backend_conf in backends_config.items():
            if not backend_conf.get("enabled", True):
                logger.info("Backend %s is disabled, skipping", name)
                continue
            try:
                backend = create_backend(name, backend_conf)
                self.backends[name] = backend
            except (Exception, asyncio.CancelledError, BaseExceptionGroup) as exc:
                logger.error("Failed to create backend %s: %s", name, exc)
        for name, alias in BACKEND_ALIASES.items():
            if name in self.backends and alias in self.backends:
                logger.error(
                    "Both %s and %s are configured: they are one threat-intel "
                    "backend under two names, so every tool they share gets a "
                    "backend prefix and the plain tool names (lookup_ioc) stop "
                    "working. Keep one entry in gateway.yaml.",
                    name,
                    alias,
                )

    @property
    def lazy_start(self) -> bool:
        """Whether backends start on first request instead of on boot."""
        gw_config = self.config.get("gateway", {})
        return gw_config.get("lazy_start", False)

    @property
    def idle_timeout(self) -> int:
        """Seconds of idle time before a backend is stopped. 0 = never."""
        gw_config = self.config.get("gateway", {})
        return gw_config.get("idle_timeout_seconds", 0)

    async def start(self) -> None:
        """Start all enabled backends through ensure_backend_started.

        The lifespan runs this behind an open port, so a request for a
        backend still starting waits for this start instead of making its
        own. When ``lazy_start`` is enabled in gateway config, backends are
        not started here. They start on first request instead.
        """
        self._boot_done.clear()
        try:
            if self.lazy_start:
                logger.info("Lazy start enabled. Backends start on first request.")
                return
            await self._start_all()
        finally:
            self._boot_done.set()

    async def _start_all(self) -> None:
        """The boot start: every backend at once, then one tool map."""

        async def _start_one(name: str) -> None:
            try:
                if (await self.ensure_backend_started(name, "checker"))[1]:
                    logger.info("Started backend: %s", name)
            except (Exception, asyncio.CancelledError, BaseExceptionGroup) as exc:
                if self._checker_stopping:
                    return
                logger.error("Failed to start backend %s: %s", name, exc)
                self._late_waits[name] = (
                    0,
                    0,
                    _why(exc),
                )  # logged; the next pass tries
            finally:
                self._booting.discard(name)

        self._booting = set(self.backends)
        await asyncio.gather(*(_start_one(name) for name in list(self.backends)))
        # The starts' own rebuilds can end out of order: this one sees them all
        await self._build_tool_map()

    def health_shown(self, name: str, health: dict) -> dict:
        """A backend's health as /health and the REST lists show it: one the
        boot start hasn't finished with reads "starting", not "stopped"."""
        if health.get("status") == "stopped" and name in self._booting:
            return {**health, "status": "starting"}
        return health

    async def stop(self) -> None:
        """Stop all backends: the current ones, then the copies a reload
        retired. Each retired copy another stop has in hand, one it takes
        during this wait too, is waited for, all within _OTHER_STOP_WAIT, and
        stopped here if that stop leaves it running; one still in hand at the
        bound is logged by name, and the stop goes on."""

        async def stop_one(name: str, backend: MCPBackend) -> None:
            try:
                await asyncio.wait_for(backend.stop(), timeout=10.0)
                logger.info("Stopped backend: %s", name)
            except asyncio.TimeoutError:
                logger.error("Backend %s stop timed out after 10s", name)
            except (ConnectionError, OSError) as exc:
                logger.error("Error stopping backend %s (connection): %s", name, exc)
            except BaseException as exc:
                logger.error(
                    "Error stopping backend %s: %s: %s", name, type(exc).__name__, exc
                )

        for name, backend in list(self.backends.items()):
            await stop_one(name, backend)
        # a stop of several copies takes the next as one ends: wait until no
        # stop has a copy in hand (wait never cancels the stops it waits on)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + _OTHER_STOP_WAIT
        while self._retired_stops and (left := deadline - loop.time()) > 0:
            await asyncio.wait(list(self._retired_stops.values()), timeout=left)
        for old in list(self._retired_stops):  # still in hand at the bound
            logger.error(
                "Backend %s: another stop of an older copy still runs after "
                "%ss; it may still be running",
                old.name,
                _OTHER_STOP_WAIT,
            )
        for old in list(self._retired):  # read after those stops end
            await stop_one(old.name, old)
        self._tool_map.clear()
        self._tool_cache.clear()

    async def _build_tool_map(self) -> None:
        """Build a map from tool names to backend names.

        If two backends expose the same tool name, both get prefixed
        with their backend name: {backend}__toolname.
        """
        raw_map: dict[str, list[str]] = {}  # tool_name -> [backend_names]
        tool_objects: dict[str, Tool] = {}  # tool_name -> Tool

        for name, backend in self.backends.items():
            if not backend.started:
                continue
            try:
                tools = await asyncio.wait_for(backend.list_tools(), timeout=15.0)
                for tool in tools:
                    raw_map.setdefault(tool.name, []).append(name)
                    tool_objects[tool.name] = tool
                self._listed.add(name)
            except asyncio.TimeoutError:
                logger.error("Timeout listing tools for backend %s", name)
            except (Exception, asyncio.CancelledError, BaseExceptionGroup) as exc:
                logger.error("Failed to list tools for %s: %s", name, exc)

        new_map: dict[str, str] = {}
        for tool_name, backend_names in raw_map.items():
            if len(backend_names) == 1:
                new_map[tool_name] = backend_names[0]
            else:
                # Collision: prefix with backend name
                logger.warning(
                    "Tool name collision for %r across backends: %s — prefixing",
                    tool_name,
                    backend_names,
                )
                for bname in backend_names:
                    prefixed = f"{bname}__{tool_name}"
                    new_map[prefixed] = bname

        kept = {**self._held_tools, **self._tool_map}
        self._held_tools = {
            tool: bname
            for tool, bname in kept.items()
            if bname in self._held and tool not in new_map
        }
        self._tool_map = new_map  # atomic reference swap
        # Cache Tool objects for get_tools_list fallback
        new_cache: dict[str, Tool] = {}
        for mapped_name in new_map:
            original = (
                mapped_name.split("__", 1)[1] if "__" in mapped_name else mapped_name
            )
            if original in tool_objects:
                new_cache[mapped_name] = Tool(
                    name=mapped_name,
                    description=tool_objects[original].description or "",
                    inputSchema=tool_objects[original].inputSchema,
                )
        self._tool_cache = new_cache
        # The Servers' copies go too, so the next call refreshes from this map
        # instead of deciding from a schema a restarted backend has changed
        for mcp_server in self._mcp_servers:
            mcp_server._tool_cache.clear()

        logger.info(
            "Tool map built: %d tools across %d backends",
            len(self._tool_map),
            len(self.backends),
        )

    async def ensure_backend_started(
        self, backend_name: str, starter: Literal["call", "checker"] = "call"
    ) -> tuple[MCPBackend | None, bool]:
        """Start a backend if it's not running: the one start path.

        Uses a per-backend asyncio.Lock with double-check to prevent
        concurrent starters from spawning duplicate subprocesses.
        Also rebuilds the tool map and syncs the case after starting, under
        the lock: a call waits for the lock, so none reaches the backend
        before its case sync. The checker takes the lock only when no one
        holds or awaits it. Returns the backend (for a call: as read with the
        lock held or free; None: not loaded), and whether this starter
        started it. A held backend, running or not, is never served.
        """
        backend = self.backends.get(backend_name)
        if backend is None:
            return None, False
        if backend_name in self._held:  # never served, whatever a stop left
            return self._refuse_held(backend_name, backend, starter)
        lock = self._start_locks.setdefault(backend_name, asyncio.Lock())
        if backend.started and not lock.locked():
            if starter == "call":
                backend.last_tool_call = time.monotonic()
            return backend, False
        # No await between this test and the take below
        if starter == "checker" and (lock.locked() or len(lock._waiters or ())):
            return backend, False
        async with lock:
            # the backend now: the loader may have replaced it during the wait
            backend = self.backends.get(backend_name)
            if backend is None:
                return None, False
            if backend_name in self._held:  # only the examiner starts it
                return self._refuse_held(backend_name, backend, starter)
            if backend.started:
                if starter == "call":
                    backend.last_tool_call = time.monotonic()
                return backend, False
            if reloading := self._reloading(backend_name, backend):
                raise RuntimeError(reloading)  # a start here would race the loader
            if self._checker_stopping:  # shutdown has begun: nothing new starts
                raise RuntimeError(f"Backend {backend_name} not started: shutting down")
            if starter == "call":
                logger.info("Lazy-starting backend: %s", backend_name)
            try:
                await asyncio.wait_for(in_own_task(backend.start()), timeout=60.0)
            except Exception as exc:  # a cancellation isn't a failed start
                why = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
                text = f"Backend {backend_name} didn't start ({why})."
                raise RuntimeError(text) from exc
            self._late_waits.pop(backend_name, None)
            if starter == "call":
                backend.last_tool_call = time.monotonic()
            await self._build_tool_map()
            await self.sync_case_after_start(backend)
            return backend, True

    def _refuse_held(
        self, name: str, backend: MCPBackend, starter: str
    ) -> tuple[MCPBackend | None, bool]:
        """A held backend, started or not: a call is refused with the held
        text, the checker passes it by."""
        if starter == "call":
            raise BackendHeld(self.held_text(name))
        return backend, False

    def held_text(self, name: str) -> str:
        """The answer to a call for a backend the examiner stopped: no start or
        stop command, only where its state shows."""
        return (
            f"{name} was stopped by the examiner; tell the examiner. "
            "`vhir service status` shows its state."
        )

    def _known(self, name: str) -> bool:
        return name in self.backends or name in self._unloaded

    def _held_answer(self, tool: str) -> str | None:
        """For a tool not in the map: the held text when the gateway's own
        naming says it is a held backend's, else None. That is a held backend's
        tool as last listed, or a name with a held backend's prefix."""
        if (held := self._held_tools.get(tool)) in self._held:
            return self.held_text(held)
        head, sep, _ = tool.partition("__")
        if sep and head in self._held and self._known(head):
            return self.held_text(head)
        return None

    def _held_unlisted_note(self, refused: dict[str, str]) -> str:
        """A line per held backend whose tools were never listed: an unknown
        name may be one of its tools, which only its listing would show. One
        whose token was also ``refused`` says so: a token fix alone lists
        nothing while it is held."""
        lines = []
        for name in sorted(self._held - self._listed):
            if not self._known(name):
                continue
            line = (
                f"{name} is held by the examiner and its tools aren't listed, so "
                "this name may belong to it."
            )
            if name in refused:
                line += " Its token was also refused."
            lines.append(line)
        return " ".join(lines)

    async def stop_retired(self, name: str) -> tuple[bool, bool]:
        """Stop the backends a reload retired under ``name`` that still run,
        as a service stop does: (whether one was stopped, whether all were).
        One that won't stop stays retired, for the gateway's own stop."""
        stopped, failed = False, False
        olds = [b for b in self._retired if b.name == name and b.started]
        olds += [b for b in self._retired_stops if b.name == name]
        for old in olds:
            done = await self._stop_retired_copy(old)
            if done is None:
                continue  # another stop stopped it
            if not done:
                failed = True
                continue
            stopped = True
        return stopped, not failed

    async def _stop_retired_copy(self, old: MCPBackend) -> bool | None:
        """Stop a copy a reload retired, as its one owner: whoever takes it off
        ``_retired`` stops it, so it is never stopped twice. A stop that comes
        meanwhile waits for that one, up to _OTHER_STOP_WAIT: None when it
        stopped the copy, False when it failed, was cancelled or ran past the
        wait. One that won't stop, or whose stop is cancelled, goes back on,
        for the gateway's own stop."""
        stopping = self._retired_stops.get(old)
        if stopping is not None:
            try:
                done = await asyncio.wait_for(
                    asyncio.shield(stopping), timeout=_OTHER_STOP_WAIT
                )
            except asyncio.TimeoutError:
                return False
            return None if done else False
        if old not in self._retired:
            return None
        self._retired.remove(old)
        stopping = self._retired_stops[old] = asyncio.get_running_loop().create_future()
        stopped = False
        try:
            stopped = await _stopped_now(old)
        finally:
            del self._retired_stops[old]
            if not stopped:
                self._retired.append(old)
            stopping.set_result(stopped)
        return stopped

    def hold(self, name: str, held: bool) -> None:
        """Record that the examiner stopped (``held``) or started ``name``:
        written to the hold file first, so a gateway restart keeps it. Raises
        OSError, with nothing changed, when the file can't be written."""
        names = self._held | {name} if held else self._held - {name}
        if names == self._held:
            return
        path = _held_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        part = path.with_name(f"{path.name}.part")
        part.write_text(json.dumps(sorted(names)), encoding="utf-8")
        os.replace(part, path)
        self._held = names

    def _reloading(self, name: str, seen: MCPBackend | None) -> str:
        """Under name's start lock: the answer when the loader is replacing
        the backend, or replaced ``seen`` (the one read before the wait);
        "" when neither. A call or list follows the instance current under the
        lock; a stop or restart refuses one it didn't see before it waited."""
        if name in self._pending_backends or self.backends.get(name) is not seen:
            return f"Backend {name} is reloading; retry shortly"
        return ""

    async def restart_backend(self, name: str) -> str:
        """Stop a backend if it runs and start it again, under its start lock,
        taken once (it isn't re-entrant). Raises what the stop or the start
        raised; the tool map is rebuilt either way. Returns the reloading
        answer, with nothing stopped or started, if the loader has it."""
        backend = self.backends[name]
        async with self._start_locks.setdefault(name, asyncio.Lock()):
            if reloading := self._reloading(name, backend):
                return reloading
            try:
                if backend.started:
                    await asyncio.wait_for(in_own_task(backend.stop()), timeout=10.0)
                await asyncio.wait_for(in_own_task(backend.start()), timeout=30.0)
                self._late_waits.pop(name, None)  # a start ends the back-off
            finally:
                await self._build_tool_map()
            await self.sync_case_after_start(backend)
        return ""

    async def sync_case_after_start(self, backend) -> None:
        """Push the active case to a backend just started, under its start
        lock; not once shutdown has begun."""
        if not self._checker_stopping:
            await self._notify_backend_case(backend)

    async def _idle_reaper(self) -> None:
        """Background task that stops backends idle longer than the timeout."""
        timeout = self.idle_timeout
        if timeout <= 0:
            return
        logger.info("Idle reaper started (timeout=%ds)", timeout)
        while True:
            await asyncio.sleep(60)
            now = time.monotonic()
            reaped = False
            for name, backend in list(self.backends.items()):
                # Skip HTTP backends — they're remote servers, disconnecting
                # just drops our session for no benefit (server keeps running)
                if isinstance(backend, HttpMCPBackend):
                    continue
                if backend.started and backend.last_tool_call > 0:
                    idle = now - backend.last_tool_call
                    if idle > timeout:
                        logger.info(
                            "Stopping idle backend: %s (idle %.0fs)", name, idle
                        )
                        try:
                            await backend.stop()
                            reaped = True
                        except (
                            Exception,
                            asyncio.CancelledError,
                            BaseExceptionGroup,
                        ) as exc:
                            logger.error(
                                "Error stopping idle backend %s: %s", name, exc
                            )
            if reaped:
                await self._build_tool_map()

    async def audit_refusal(
        self,
        backend_name: str,
        tool: str,
        arguments: dict,
        exc: Exception,
        examiner=None,
    ) -> None:
        """An audit entry for a call the gateway refused before sending it."""
        try:
            await asyncio.to_thread(
                self._audit.log,
                tool=tool,
                params=_truncate_params(arguments or {}),
                result_summary=f"refused, not sent: {exc}",
                source="gateway_proxy",
                elapsed_ms=0.0,
                extra={"backend": backend_name, "examiner": examiner},
            )
        except Exception as audit_exc:
            logger.warning("Gateway audit failed for %s: %s", tool, audit_exc)

    async def stop_late_start_checker(self, task: asyncio.Task) -> None:
        """Stop the late-start checker and wait for it to end.

        The cancel interrupts its await in progress; the signal ends it even
        where that cancel is swallowed below it. Neither raises the
        checker's CancelledError here nor swallows a cancel of the caller.
        """
        self._checker_stopping = True
        task.cancel()
        await asyncio.wait({task})

    def _late_start_failed(self, name: str, exc: BaseException) -> None:
        """The checker's try of ``name`` failed: twice the wait before the
        next (from one pass, at most _LATE_START_MAX_SECONDS of passes), and
        the error logged unless it is the one last logged."""
        _, wait, said = self._late_waits.get(name, (0, 0, ""))
        wait = min(max(wait * 2, 1), _LATE_START_MAX_SECONDS // _LATE_START_SECONDS)
        why = _why(exc)
        self._late_waits[name] = (wait - 1, wait, why)
        level = logging.DEBUG if why == said else logging.WARNING
        logger.log(level, "Late-start failed for %s: %s", name, exc)

    async def _late_start_checker(self) -> None:
        """Periodically retry failed backends and re-sync case on started ones.

        Once told to stop, it ends at the first step where it regains
        control, whatever that step's await returned or raised.
        """
        while True:
            try:
                await anyio.sleep(_LATE_START_SECONDS)
                if self._checker_stopping:
                    return
                for name, conf in list(self._unloaded.items()):
                    if name not in self._pending_backends and name not in self._held:
                        self._single_attempt[name] = conf
                        self._retrying[name] = conf
                        self._pending_backends[name] = conf
                        self._reload_event.set()
                for name, backend in list(self.backends.items()):
                    if name in self._pending_backends:
                        continue  # the loader is replacing it
                    if backend.started:  # however it started: a restart, the loader
                        self._late_waits.pop(name, None)
                    started = False  # whether this pass started it (and synced)
                    if not backend.started:
                        skip, wait, said = self._late_waits.get(name, (0, 0, ""))
                        if skip > 0:  # backing off: a later pass tries it
                            self._late_waits[name] = (skip - 1, wait, said)
                            continue
                        try:
                            _, started = await self.ensure_backend_started(
                                name, "checker"
                            )
                        except (
                            Exception,
                            asyncio.CancelledError,
                            BaseExceptionGroup,
                        ) as exc:
                            if self._checker_stopping:
                                return
                            self._late_start_failed(name, exc)
                            continue
                        if self._checker_stopping:
                            return
                        if not started:
                            continue  # busy: a later pass starts it
                        logger.info("Late-started backend: %s", name)
                        logger.info("Tool map rebuilt after late-starting: %s", name)
                    # A session the remote ended (a restart, a guest revert)
                    # is reconnected here, with no tool call needed
                    if isinstance(backend, HttpMCPBackend):
                        try:
                            await backend.heal()
                        except (Exception, BaseExceptionGroup) as exc:
                            if self._checker_stopping:
                                return
                            logger.warning("Reconnect failed for %s: %s", name, exc)
                            continue
                        if self._checker_stopping:
                            return
                    # Rebuild tool map if backend reconnected with new code
                    if getattr(backend, "_tool_map_stale", False):
                        backend._tool_map_stale = False
                        await self._build_tool_map()
                        if self._checker_stopping:
                            return
                        logger.info("Tool map rebuilt after %s reconnected", name)
                    # Re-sync case on wintools only (/cases/activate is wintools-specific)
                    if name == "wintools-mcp" and not started:
                        await self._notify_backend_case(backend)
                        if self._checker_stopping:
                            return
            except (Exception, BaseExceptionGroup) as exc:
                if self._checker_stopping:
                    return
                logger.error("Late-start checker error (will retry): %s", exc)

    def _get_active_case(self) -> str:
        """Read the current active case ID."""
        try:
            p = Path.home() / ".vhir" / "active_case"
            if p.exists():
                return Path(p.read_text().strip()).name
        except Exception:
            pass
        return ""

    async def _notify_backend_case(self, backend) -> None:
        """Send case activation to an HTTP backend after reconnect."""
        from sift_gateway.backends.http_backend import HttpMCPBackend

        if not isinstance(backend, HttpMCPBackend):
            return
        active_case = self._get_active_case()
        if not active_case:
            return
        try:
            import httpx

            client = backend.client_factory()(
                headers={"Authorization": f"Bearer {backend.bearer_token}"},
                timeout=httpx.Timeout(5),
            )
            async with client:
                resp = await client.post(
                    f"{backend.base_url}/cases/activate",
                    json={"case_id": active_case},
                    follow_redirects=False,
                )
            # Only log at INFO on actual state change, DEBUG for heartbeat no-ops
            body = resp.json() if resp.status_code == 200 else {}
            if body.get("status") == "already_active":
                logger.debug("Case %s already active on %s", active_case, backend.name)
            else:
                logger.info(
                    "Case %s activated on backend %s", active_case, backend.name
                )
        except Exception as e:
            logger.debug("Case activation to %s failed: %s", backend.name, e)

    async def _backend_loader(self) -> None:
        """Start backends added after gateway boot (e.g. wintools after join).

        Runs inside an anyio task group so that streamablehttp_client's
        cancel scopes are properly managed.  Backends started here are
        closed in this task, when a re-join replaces them and in the
        finally block, to avoid cancel-scope mismatch between start() and
        stop().  A re-join that never loads leaves the previous backend.
        """
        dynamic: dict[str, MCPBackend] = {}
        try:
            while True:
                await self._reload_event.wait()
                self._reload_event.clear()
                pending = dict(self._pending_backends)
                for name, conf in pending.items():
                    # a start of the one serving now ends first: it is then
                    # closed or retired below, never left running unreferenced
                    async with self._start_locks.setdefault(name, asyncio.Lock()):
                        prev = self.backends.get(name)
                    # a retry leaves the backend serving now until the new one is up
                    retry = conf is not None and self._retrying.pop(name, None) is conf
                    if prev is not None and dynamic.get(name) is prev and not retry:
                        del dynamic[name]
                        await _close_in_this_task(prev)
                    if conf is None:  # a stop: closed above, nothing to load
                        self._done_with(name, conf)
                        continue
                    loaded = False
                    attempts = 1 if self._single_attempt.pop(name, None) is conf else 6
                    for attempt in range(attempts):
                        if self._pending_backends.get(name) is not conf:
                            break  # a newer join for this name came: load that
                        if attempt > 0:
                            await anyio.sleep(_LOAD_RETRY_SECONDS)
                        try:
                            bk = create_backend(name, conf)
                            if not retry:
                                self.backends[name] = bk
                            # a held one is loaded, not started: only the
                            # examiner starts it, a stop during its start too
                            ran = name not in self._held
                            if ran:
                                await bk.start()
                                if name in self._held:
                                    await _close_in_this_task(bk)
                                    ran = False
                            if retry and prev is not None and dynamic.get(name) is prev:
                                del dynamic[name]
                                await _close_in_this_task(prev)
                            self.backends[name] = bk
                            self._listed.discard(name)  # until bk's are listed
                            await self._build_tool_map()
                            if ran and name in self._held:  # stopped since
                                await _close_in_this_task(bk)
                                ran = False
                                await self._build_tool_map()
                            if ran:  # what it started, only its task closes
                                dynamic[name] = bk
                            # only the newest join is written: a newer one
                            # waiting is loaded next, and saved if it loads
                            newest = self._pending_backends.get(name) is conf
                            self._hot[name] = (
                                self._made_live(name, conf) if newest else conf
                            )
                            self._unloaded.pop(name, None)
                            self._load_errors.pop(name, None)
                            loaded = True
                            logger.info("Loaded backend: %s", name)
                            break
                        except (
                            Exception,
                            asyncio.CancelledError,
                            BaseExceptionGroup,
                        ) as exc:
                            if prev is not None:
                                self.backends[name] = prev
                            else:
                                self.backends.pop(name, None)
                            # kept from the first failure: /health shows it now
                            self._unloaded[name] = conf
                            self._load_errors[name] = str(exc) or type(exc).__name__
                            logger.warning(
                                "Backend %s attempt %d/%d: %s",
                                name,
                                attempt + 1,
                                attempts,
                                exc,
                            )
                    if loaded and prev is not None and prev.started:
                        self._retired.append(prev)  # the gateway's stop stops it
                        # one the examiner stopped during the reload stops now
                        if name in self._held:
                            await self._stop_retired_copy(prev)
                    if (
                        not loaded
                        and prev is not None
                        and prev.started
                        and name in self._held
                    ):
                        # put back above, as it was, but the examiner stopped
                        # it during the reload: it stops now and stays held
                        if dynamic.get(name) is prev:
                            del dynamic[name]
                            await _close_in_this_task(prev)
                        else:  # if this fails, the gateway's stop stops it
                            await _stopped_now(prev)
                    if (
                        not loaded
                        and not retry
                        and prev is not None
                        and not prev.started
                        and name not in self._held
                    ):
                        # The previous backend was closed for the re-join:
                        # bring it back from this task, as it was
                        try:
                            await prev.start()
                            dynamic[name] = prev
                            await self._build_tool_map()
                        except (
                            Exception,
                            asyncio.CancelledError,
                            BaseExceptionGroup,
                        ) as exc:
                            logger.warning("Backend %s not restored: %s", name, exc)
                    self._done_with(name, conf)
                    if not loaded:
                        await self._build_tool_map()
                        logger.warning(
                            "Could not load %s yet (%s); retrying every %ds, or "
                            "run 'vhir service restart %s' once it is up",
                            name,
                            self._load_errors.get(name, "no answer"),
                            _LATE_START_SECONDS,
                            name,
                        )
        finally:
            for bk in reversed(list(dynamic.values())):
                await _close_in_this_task(bk)

    def _done_with(self, name: str, conf: dict | None) -> None:
        """A load (or stop) of ``conf`` has finished: clear its slot, unless a
        newer one for this name was queued meanwhile; that one stays, and
        the loader runs again for it."""
        if self._pending_backends.get(name, conf) is conf:
            self._pending_backends.pop(name, None)
            if name in self._reloaded:
                self._reloaded[name].set()
        else:
            self._reload_event.set()

    def _made_live(self, name: str, conf: dict) -> dict:
        """A join that loaded is written to disk now, and only now: until
        then the files still hold the backend that served before it."""
        if not conf.get("joined"):
            return conf
        try:
            return save_joined_backend(name, conf)
        except Exception as exc:  # noqa: BLE001 - it serves; a restart re-joins
            logger.error("Could not save the %s join: %s", name, exc)
            return conf

    async def case_at_start(self, backend_name: str) -> str:
        """The active case when a wintools call starts ("" for none, or for
        another backend): its pending hashes are recorded there."""
        if backend_name not in JOINABLE:
            return ""
        try:
            audit_dir = await asyncio.to_thread(self._audit._get_audit_dir)
            case_dir = audit_dir.parent if audit_dir else None
            ok = bool(case_dir) and (case_dir / "CASE.yaml").is_file()
        except Exception as exc:  # noqa: BLE001 - a case that can't be read never fails the call
            logger.warning("No case for %s's pending hashes: %s", backend_name, exc)
            return ""
        return str(case_dir) if ok else ""

    async def record_pending_hashes(
        self, backend_name: str, result, case_dir: str
    ) -> None:
        """Hash, in the case active when the call started (`case_dir`), the
        files a wintools reply left pending, and record them there. An error
        reply has none. Never fails the call, whatever the reply holds."""
        if backend_name not in JOINABLE or getattr(result, "is_error", False):
            return
        from sift_gateway.pending_hashes import hash_in_case, pending_files

        try:
            files = pending_files(result)
            if not files:
                return
            if not case_dir:
                logger.warning(
                    "%d pending %s hashes not recorded: no active case",
                    len(files),
                    backend_name,
                )
                return
            source = _extract_audit_id(result)
            records = await asyncio.to_thread(
                hash_in_case, Path(case_dir), files, source or backend_name
            )
            await asyncio.to_thread(
                self._audit.log,
                tool="wintools_pending_hashes",
                params={"backend": backend_name, "backend_audit_id": source},
                result_summary={"files": len(records)},
                source="gateway_proxy",
                extra={"files": records},
                case_dir=case_dir,
            )
        except Exception as exc:  # noqa: BLE001 - the call's answer stands
            logger.error("Pending %s hashes not recorded: %s", backend_name, exc)

    def unserved_text(self, tool: str) -> str | None:
        """For a tool that isn't in the map while a backend's token is
        refused, or a held backend's tools were never listed: the facts, as
        the name may be a typo. Else None (the plain "not found")."""
        whys = [
            (name, getattr(b, "last_error", None))
            for name, b in self.backends.items()
            if not b.started
        ]
        whys += [(name, self._load_errors.get(name)) for name in self._unloaded]
        refused: dict[str, str] = {}
        for name, why in whys:
            if why and TOKEN_REFUSED in why:
                refused.setdefault(name, why)
        note = self._held_unlisted_note(refused)
        for name, why in refused.items():
            if name not in self._held:  # a held one's line is in the note
                text = (
                    f"Tool {tool} was not found. {why}. Until that's fixed, "
                    f"{name}'s tools can't be listed."
                )
                return f"{text} {note}" if note else text
        return f"Tool {tool} was not found. {note}" if note else None

    def not_loaded_text(self, name: str) -> str:
        """Why ``name`` isn't served: joined but not loaded, or never joined."""
        if name in self._unloaded:
            why = self._load_errors.get(name) or "no answer yet"
            return (
                f"{name} is joined but not loaded: {why} (it is kept until "
                "the gateway restarts; after a restart, join again with a new "
                "join code)"
            )
        return f"{name} is not joined to this gateway"

    async def reload_backend(self, name: str, conf: dict | None) -> None:
        """Have the loader stop (``conf`` None) or reload a backend it started,
        in its own task, and wait until it has."""
        done = self._reloaded.setdefault(name, asyncio.Event())
        done.clear()
        self._pending_backends[name] = conf
        self._reload_event.set()
        await done.wait()

    async def after_boot(self) -> None:
        """Wait for the boot start to end, as long as one start may take."""
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(self._boot_done.wait(), 60.0)

    async def list_tools(self) -> dict[str, str]:
        """Return the current tool map (tool_name -> backend_name)."""
        return dict(self._tool_map)

    async def get_tools_list(self) -> list[Tool]:
        """Return MCP ``Tool`` objects for all aggregated tools.

        Collision-prefixed names are used where applicable.  Shared by
        both the REST and MCP surfaces.
        """
        await self.after_boot()  # not a list the boot start is still building
        # Collect raw Tool objects from each backend
        by_name: dict[str, Tool] = {}
        for backend in self.backends.values():
            if not backend.started:
                continue
            try:
                for t in await backend.list_tools():
                    by_name[t.name] = t
            except (Exception, asyncio.CancelledError, BaseExceptionGroup) as exc:
                logger.error("get_tools_list: backend error: %s", exc)

        tools: list[Tool] = []
        for mapped_name in self._tool_map:
            # Strip prefix to find the original tool object
            if "__" in mapped_name:
                original = mapped_name.split("__", 1)[1]
            else:
                original = mapped_name

            src = by_name.get(original)
            if src is None:
                # Use cached Tool from _build_tool_map if available
                cached = self._tool_cache.get(mapped_name)
                if cached:
                    tools.append(cached)
                else:
                    tools.append(
                        Tool(
                            name=mapped_name,
                            description="",
                            inputSchema={"type": "object", "properties": {}},
                        )
                    )
            else:
                tools.append(
                    Tool(
                        name=mapped_name,
                        description=src.description or "",
                        inputSchema=src.inputSchema,
                    )
                )
        return tools

    async def call_tool(
        self, name: str, arguments: dict, examiner: str | None = None
    ) -> list:
        """Route a tool call to the correct backend.

        Args:
            name: The (possibly prefixed) tool name.
            arguments: Tool arguments dict.
            examiner: Optional examiner identity for auditing.

        Returns:
            List of content items from the backend.

        Raises:
            KeyError: If the tool name is not in the tool map.
            BackendHeld: If the examiner stopped its backend.
            RuntimeError: If the backend is not started.
        """
        head, sep, _ = name.partition("__")
        if not self._boot_done.is_set() and not (sep and head in self.backends):
            # A bare name waits for the whole boot start: a backend still
            # starting may serve it too, and then only <backend>__name is routed
            await self.after_boot()
            if not self._boot_done.is_set():
                raise RuntimeError(
                    f"The gateway is still starting its backends; {name} isn't "
                    "routed until they are up. Retry shortly."
                )
        if name not in self._tool_map:
            await self.after_boot()  # the boot start may be listing it still
        if name not in self._tool_map:
            if held := self._held_answer(name):
                raise BackendHeld(held)
            raise KeyError(f"Unknown tool: {name}")

        backend_name = self._tool_map[name]
        try:  # before any backend sees it, whatever its transport
            check_sendable(backend_name, name, arguments)
        except UnsendableArguments as exc:
            await self.audit_refusal(backend_name, name, arguments, exc, examiner)
            raise

        # Lazy recovery (restart a crashed backend), or wait for a start
        # still syncing the case
        backend, _ = await self.ensure_backend_started(backend_name)
        if backend is None:  # dropped by the loader during the wait
            raise KeyError(backend_name)

        # If the tool was prefixed due to collision, strip the prefix for the actual call
        actual_name = name
        prefix = f"{backend_name}__"
        if name.startswith(prefix):
            actual_name = name[len(prefix) :]

        # Inject examiner identity into tools that accept analyst_override.
        # Always overwrite to prevent identity spoofing.
        # Role-based filtering (e.g., restricting certain tools by role) is
        # deferred — currently all authenticated users can call any tool.
        if examiner:
            if actual_name in ANALYST_TOOLS:
                arguments = {**arguments, "analyst_override": examiner}

        backend.last_tool_call = time.monotonic()

        logger.info(
            "Routing tool %s -> backend %s (examiner=%s)",
            actual_name,
            backend_name,
            examiner,
        )
        case_at_start = await self.case_at_start(backend_name)
        from sift_gateway import reference

        ref_case = reference.case_for(backend_name, actual_name)  # as it starts
        _start = time.monotonic()
        try:  # the backend's deadline is the call's only one
            result = await backend.call_tool(actual_name, arguments)
        except CallTimeout as exc:
            if isinstance(backend, HttpMCPBackend):
                elapsed_ms = (time.monotonic() - _start) * 1000
                try:
                    await asyncio.to_thread(
                        self._audit.log,
                        tool=actual_name,
                        params=_truncate_params(arguments),
                        result_summary=str(exc),
                        source="gateway_proxy",
                        elapsed_ms=round(elapsed_ms, 1),
                        extra={"backend": backend_name, "examiner": examiner},
                    )
                except Exception:
                    pass
            raise

        # Centralized audit for HTTP backends (stdio backends audit themselves)
        if isinstance(backend, HttpMCPBackend) and actual_name not in POLL_TOOLS:
            elapsed_ms = (time.monotonic() - _start) * 1000
            try:
                await asyncio.to_thread(
                    self._audit.log,
                    tool=actual_name,
                    params=_truncate_params(arguments),
                    result_summary=_summarize_result(result),
                    source="gateway_proxy",
                    elapsed_ms=round(elapsed_ms, 1),
                    extra={
                        "backend": backend_name,
                        "examiner": examiner,
                        "backend_audit_id": _extract_audit_id(result),
                    },
                )
            except Exception as exc:
                logger.warning("Gateway audit failed for %s: %s", actual_name, exc)
        if isinstance(backend, HttpMCPBackend):  # a poll's final reply has them too
            await self.record_pending_hashes(backend_name, result, case_at_start)

        if not getattr(result, "is_error", False):
            await asyncio.to_thread(
                reference.record, self._audit, backend_name, backend, actual_name,
                arguments, result, examiner, ref_case,
            )  # fmt: skip
        return result

    def create_app(self) -> Starlette:
        """Build a Starlette application with all routes and middleware.

        The app manages the gateway lifecycle via lifespan events.
        Includes both REST and Streamable HTTP MCP surfaces.

        Each backend gets a dedicated MCP endpoint at ``/mcp/{name}``
        alongside the aggregate endpoint at ``/mcp``.
        """
        gateway = self
        api_keys = self.config.get("api_keys", {})
        self._api_keys = api_keys

        # Build aggregate MCP endpoint components
        mcp_server = create_mcp_server(gateway)
        session_manager = create_session_manager(mcp_server)
        mcp_asgi_app = MCPAuthASGIApp(session_manager, api_keys=api_keys)

        # Build per-backend MCP endpoints
        backend_session_managers = []
        per_backend_routes = []
        for name in [*self.backends, *(n for n in JOINABLE if n not in self.backends)]:
            b_server = create_backend_mcp_server(gateway, name)
            b_sm = create_session_manager(b_server)
            b_asgi = MCPAuthASGIApp(b_sm, api_keys=api_keys)
            backend_session_managers.append(b_sm)
            per_backend_routes.append(Mount(f"/mcp/{name}", app=b_asgi))
            # The threat-intel backend's earlier name keeps working: a route to
            # the same backend, not a second backend.
            alias = BACKEND_ALIASES.get(name)
            if alias and alias not in self.backends:
                per_backend_routes.append(Mount(f"/mcp/{alias}", app=b_asgi))

        @contextlib.asynccontextmanager
        async def lifespan(app):
            """All MCP session managers, backends starting → yield → stop."""
            boot_task = asyncio.create_task(gateway.start())
            reaper_task = None
            if gateway.idle_timeout > 0:
                reaper_task = asyncio.create_task(gateway._idle_reaper())
            late_start_task = asyncio.create_task(gateway._late_start_checker())
            async with contextlib.AsyncExitStack() as stack:
                await stack.enter_async_context(session_manager.run())
                for b_sm in backend_session_managers:
                    try:
                        await stack.enter_async_context(b_sm.run())
                    except (
                        Exception,
                        asyncio.CancelledError,
                        BaseExceptionGroup,
                    ) as exc:
                        logger.error(
                            "Per-backend session manager failed to start: %s", exc
                        )
                # Backend loader runs in anyio task group so that
                # streamablehttp_client cancel scopes are properly managed.
                async with anyio.create_task_group() as loader_tg:
                    loader_tg.start_soon(gateway._backend_loader)
                    yield
                    await gateway.stop_late_start_checker(late_start_task)
                    boot_task.cancel()
                    await asyncio.wait({boot_task})
                    loader_tg.cancel_scope.cancel()
            if reaper_task is not None:
                reaper_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await reaper_task
            await gateway.stop()

        routes = []
        routes.extend(health_routes())
        routes.extend(rest_routes())

        # Examiner Portal (optional — installed separately); the retired legacy
        # dashboard's paths redirect to it
        try:
            from case_dashboard.routes import (
                create_dashboard_v2_app,
                retired_dashboard_routes,
            )

            routes.append(Mount("/portal", app=create_dashboard_v2_app()))
            routes.extend(retired_dashboard_routes())
        except ImportError as exc:  # not installed, or a vhir older than it needs
            logger.warning("Portal not loaded: %s", exc)

        # Per-backend routes BEFORE aggregate (Starlette matches first)
        routes.extend(per_backend_routes)
        routes.append(Mount("/mcp", app=mcp_asgi_app))

        app = Starlette(
            routes=routes,
            lifespan=lifespan,
        )

        # Attach gateway to app state so endpoints can access it
        app.state.gateway = gateway

        # Add auth middleware (skips /mcp — handled by MCPAuthASGIApp)
        app.add_middleware(AuthMiddleware, api_keys=api_keys)

        # Normalize per-backend MCP paths (must be outermost = added last)
        backend_paths = frozenset(
            route.path for route in per_backend_routes
        )  # the aliases too
        app.add_middleware(_NormalizeMCPPath, backend_paths=backend_paths)

        return app
