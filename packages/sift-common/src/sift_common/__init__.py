"""Shared utilities for SIFT-platform MCP servers."""

from __future__ import annotations

import asyncio
import functools
import inspect
import os
import stat
import sys
from collections import deque
from pathlib import Path

# The system's folders and Valhuntir's own keys: never read as evidence, even
# through a registered link (sift-mcp blocks them for every tool's input too)
SYSTEM_DIRS = ("/etc", "/proc", "/sys", "/dev", "/boot", "/var/lib/vhir")

# How long (s) the gateway waits for a backend's answer to a tool call. Both
# backends read it when a call is made, so a patch moves every bound. A backend
# answers MARGIN before it: a run still going by then gets a run_id to collect.
DEADLINE = 300
MARGIN = 30

# The most a tool's reply may be, in UTF-8 bytes sent to the AI: under the smallest
# client limit (Codex cuts the middle past 40,000 bytes; Claude Code 50,000 chars).
REPLY_BYTES = 32_000

_transport_isolated = False


def isolate_stdio_transport() -> None:
    """Keep a stdio server's MCP channel away from its child processes.

    The channel arrives on fd 0 and fd 1, which every child inherits unless
    its spawn site says otherwise; a child that reads stdin would read the
    client's requests. This moves the channel onto new descriptors that are
    closed on exec, rebinds sys.stdin and sys.stdout to them (the MCP stdio
    transport reads and writes those), and leaves /dev/null on fd 0 and
    stderr on fd 1. A spawner can also leave inheritable copies of the channel
    at higher descriptors (uvloop's does); those are marked closed on exec and
    left open. Call it first in the server's entry point. A second call
    changes nothing.
    """
    global _transport_isolated
    if _transport_isolated:
        return
    # The channel is the pipe or socket on fd 0 and fd 1, known only now:
    # afterwards they hold /dev/null and stderr.
    channel = set()
    for fd in (0, 1):
        st = os.fstat(fd)
        if stat.S_ISSOCK(st.st_mode) or stat.S_ISFIFO(st.st_mode):
            channel.add((st.st_dev, st.st_ino))
    sys.stdout.flush()
    # os.dup makes descriptors that are not inherited (closed on exec).
    transport_in = os.dup(0)
    transport_out = os.dup(1)
    devnull = os.open(os.devnull, os.O_RDONLY)
    os.dup2(devnull, 0)
    os.close(devnull)
    os.dup2(2, 1)
    old_in, old_out = sys.stdin, sys.stdout
    sys.stdin = open(transport_in, encoding=old_in.encoding, errors=old_in.errors)
    sys.stdout = open(
        transport_out, "w", encoding=old_out.encoding, errors=old_out.errors
    )
    # The copies share the channel's open file: closing one, or changing
    # anything but its close-on-exec flag, would change the channel itself.
    for fd in _open_descriptors() if channel else ():
        if fd < 3 or fd in (transport_in, transport_out):
            continue
        try:
            st = os.fstat(fd)
        except OSError:
            continue
        if (st.st_dev, st.st_ino) in channel:
            os.set_inheritable(fd, False)
    _transport_isolated = True


def _open_descriptors():
    """The descriptors this process has open, from Linux's listing; elsewhere,
    or failing it, every number below the soft limit on open files. Other
    systems' /dev/fd can list only 0-2 (FreeBSD's, without fdescfs)."""
    if sys.platform.startswith("linux"):
        try:
            return [int(name) for name in os.listdir("/proc/self/fd")]
        except OSError:
            pass
    import resource

    soft = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    if soft == resource.RLIM_INFINITY:
        soft = os.sysconf("SC_OPEN_MAX")
    return range(soft)


def fit_reply(page, most: int, size) -> tuple[dict, int | None]:
    """The reply with the most entries, up to `most`, that is REPLY_BYTES or
    less by size(reply): page(n) is the reply with n entries. Returns it and
    n (None: page(most) fits; 0: only page(0) fits, or not even page(0) does)."""
    whole = page(most)
    if size(whole) <= REPLY_BYTES:
        return whole, None
    lo, hi = 0, max(most - 1, 0)  # page(lo) fits, or lo is 0
    while lo < hi:
        mid = (lo + hi + 1) // 2
        lo, hi = (mid, hi) if size(page(mid)) <= REPLY_BYTES else (lo, mid - 1)
    return page(lo), lo


def resolve_case_dir() -> str:
    """Resolve the active case directory.

    Resolution order: VHIR_CASE_DIR env var → ~/.vhir/active_case file → "".
    VHIR_CASE_DIR must be a directory containing CASE.yaml to be valid.
    If set but invalid, falls through to active_case.
    """
    from sift_common.audit import resolve_active_case

    # Any CASE.yaml makes a case here, as before: its own reader says when it
    # isn't a regular file (the audit, which reads it unasked, wants one)
    res = resolve_active_case(lambda d: (Path(d) / "CASE.yaml").exists())
    return res.path if res.outcome == "case" else ""


def resolve_share_path(relative_path: str) -> Path | None:
    """Resolve a share-relative extraction path to a local mount point.

    When wintools-mcp writes an extraction file, it strips the VHIR_SHARE_ROOT
    prefix to produce a share-relative path (e.g., "extractions/output.csv").
    On the SIFT side, VHIR_SHARE_ROOT points to where the same SMB share is
    mounted locally (e.g., /mnt/wintools). This function joins the two to
    produce the full local path.

    Returns None if VHIR_SHARE_ROOT is not set.
    """
    share_root = os.environ.get("VHIR_SHARE_ROOT", "")
    if not share_root:
        return None
    return Path(share_root) / relative_path


def offload(fn, limiter: asyncio.Lock | None = None):
    """A sync tool runs in a worker thread, so the server's event loop keeps
    answering pings and other calls while it runs. Under ``limiter`` its calls
    run one at a time, and the limiter is held until the thread ends: a
    cancelled caller returns at once, but a later call never overlaps the
    thread it left running. An async tool is returned as it is."""
    if inspect.iscoroutinefunction(fn):
        return fn

    def release(worker):
        if not worker.cancelled():
            worker.exception()  # retrieved here: its caller may be gone
        limiter.release()

    @functools.wraps(fn)
    async def run(*args, **kwargs):
        call = functools.partial(fn, *args, **kwargs)
        if limiter is None:
            return await asyncio.to_thread(call)
        await limiter.acquire()
        worker = asyncio.ensure_future(asyncio.to_thread(call))
        worker.add_done_callback(release)  # when the thread ends, not the caller
        return await asyncio.shield(worker)

    return run


def close_tool_arguments(server) -> None:
    """Make every tool registered on a FastMCP *server* refuse argument names
    it doesn't declare, instead of dropping them.

    Each tool's argument model is replaced by a subclass that forbids extra
    names, and its published schema is regenerated from that model, so it
    gains ``additionalProperties: false`` and nothing else. Call it once,
    after the last tool registers. This reads FastMCP internals (mcp<2): a
    tool it can't close raises, naming the tool, so the server doesn't start
    with a tool left open.
    """
    for tool in server._tool_manager.list_tools():
        try:
            model = tool.fn_metadata.arg_model
            closed = type(
                model.__name__, (model,), {"model_config": {"extra": "forbid"}}
            )
            tool.fn_metadata.arg_model = closed
            tool.parameters = closed.model_json_schema(by_alias=True)
        except Exception as e:
            raise RuntimeError(
                f"can't close the arguments of tool {tool.name!r}: {e}"
            ) from e


# Said once in a reply whose text visible_surrogates changed
NOTE = (
    "A name shown with \\udcxx holds bytes that aren't UTF-8. Tools can't take it"
    " back as a name: work on its folder, or ask the examiner for a working copy"
    " under a readable name."
)


# What a reply sends as a JSON list (pydantic-core's to_json; an iterator too,
# but showing one would read it); a byte in a set is named by its place there
_SENT_AS_LISTS = (list, tuple, set, frozenset, deque)


def visible_surrogates(value):
    """value with each lone surrogate written as visible text (\\udcff), which
    UTF-8 can carry: a raw one stops a write or a reply. A name read from disk
    holds one for each byte that isn't UTF-8."""
    return _shown(value, [])


def _unique(item, seen, whole, taken, marked):
    """seen, the shown form of item, a key of dict whole or a member of set
    whole. If showing changed it into a name whole already has or taken took,
    it gets the marker [not UTF-8] (then [not UTF-8 2], ...) that neither has,
    and is added to marked, so no entry is lost."""
    if seen == item or (seen not in whole and seen not in taken):
        return seen
    mark, n = f"{seen} [not UTF-8]", 1
    while mark in whole or mark in taken:
        n += 1
        mark = f"{seen} [not UTF-8 {n}]"
    marked.append(mark)
    return mark


def _shown(value, marked):
    """visible_surrogates(value), adding to marked each name it marked."""
    if isinstance(value, str):
        return value.encode("utf-8", "backslashreplace").decode("utf-8")
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            out[_unique(k, _shown(k, marked), value, out, marked)] = _shown(v, marked)
        return out
    if isinstance(value, list):
        return [_shown(v, marked) for v in value]
    if isinstance(value, (set, frozenset)):
        out = set()
        for v in value:
            out.add(_unique(v, _shown(v, marked), value, out, marked))
        return frozenset(out) if isinstance(value, frozenset) else out
    for kind in _SENT_AS_LISTS[1:]:  # each kept its kind, so == still says unchanged
        if isinstance(value, kind):
            return kind(_shown(v, marked) for v in value)
    return value


def _byte_fields(value, path=""):
    """The fields of value (title, artifacts[0].content) holding a byte not UTF-8."""
    if isinstance(value, str):
        return [path] if visible_surrogates(value) != value else []
    if isinstance(value, dict):
        dot = f"{path}." if path else ""
        names = {}  # each key by the name a reply shows it under, marked or not
        for k in value:
            names[_unique(k, visible_surrogates(k), value, names, [])] = k
        items = ((f"{dot}{name}", k, value[k]) for name, k in names.items())
    elif isinstance(value, _SENT_AS_LISTS):
        items = ((f"{path}[{i}]", i, v) for i, v in enumerate(value))
    else:
        return []
    return [f for p, k, v in items for f in (_byte_fields(k, p) or _byte_fields(v, p))]


def byte_note(value) -> str:
    """NOTE after the fields of value that hold a byte that isn't UTF-8, else
    "": the line an examiner sees under a finding or event that holds one."""
    fields = _byte_fields(value)
    return f"In {', '.join(fields)}: {NOTE}" if fields else ""


def show_tool_replies(server, exact=()) -> None:
    """Make every tool on a FastMCP *server* reply in the shown form
    (visible_surrogates), with NOTE once when that changed the reply, naming
    any name marked so it doesn't take another's place. A tool
    named in *exact* replies with JSON whose non-ASCII characters are all
    escaped, never shown, as its text can be hashed or signed. Call it once,
    after the last tool registers; a tool it can't wrap raises, naming it."""
    import json

    from mcp.types import TextContent

    class Shown:
        def convert_result(self, result):
            marked = []
            seen = _shown(result, marked)
            out = super().convert_result(seen)
            if seen == result:
                return out
            text = NOTE
            if marked:
                text += (
                    " Marked [not UTF-8] as each read the same as another name"
                    f" once shown: {', '.join(dict.fromkeys(marked))}"
                )
            note = [TextContent(type="text", text=text)]
            if isinstance(out, tuple):
                return (list(out[0]) + note, *out[1:])
            return list(out) + note

    class Exact:
        def convert_result(self, result):
            text = json.dumps(result, ensure_ascii=True, indent=2, default=str)
            return [TextContent(type="text", text=text)]

    for tool in server._tool_manager.list_tools():
        try:
            meta = tool.fn_metadata
            if tool.name in exact and meta.output_schema is not None:
                raise ValueError("an exact reply can't carry an output schema")
            mixin = Exact if tool.name in exact else Shown
            cls = type(type(meta).__name__, (mixin, type(meta)), {})
            tool.fn_metadata = cls.model_construct(**dict(meta))
        except Exception as e:
            raise RuntimeError(
                f"can't show the replies of tool {tool.name!r}: {e}"
            ) from e
