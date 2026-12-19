"""Audit trail writer for Valhuntir MCP servers.

Each MCP writes to its own JSONL file in the case audit directory.
Canonical implementation shared by all SIFT-platform MCPs via sift-common.
"""

from __future__ import annotations

import functools
import getpass
import json
import logging
import os
import re
import stat
import time
from collections.abc import Callable
from contextvars import ContextVar
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sift_common.case_files import open_case_file

logger = logging.getLogger(__name__)

_EXAMINER_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,19}$")


def _sanitize_slug(raw: str) -> str:
    """Sanitize a raw string into a valid examiner slug.

    Lowercases, replaces invalid characters with hyphens, strips leading/trailing
    hyphens, and truncates to 20 characters.
    """
    slug = re.sub(r"[^a-z0-9-]", "-", raw.lower()).strip("-")
    if len(slug) > 20:
        logger.warning(
            "Examiner slug truncated from %d to 20 chars: %s", len(slug), slug[:20]
        )
        slug = slug[:20]
    if not slug:
        return "unknown"
    slug = slug.lstrip("-")
    return slug if slug else "unknown"


def resolve_examiner() -> str:
    """Resolve examiner identity: VHIR_EXAMINER > VHIR_ANALYST > OS username.

    The result is validated against the slug pattern ^[a-z0-9][a-z0-9-]{0,19}$.
    """
    examiner = os.environ.get("VHIR_EXAMINER") or os.environ.get("VHIR_ANALYST")
    if not examiner:
        try:
            examiner = getpass.getuser()
        except Exception:
            examiner = "unknown"
    return _sanitize_slug(examiner)


# Why a call's entry was not recorded, as its reply says it (one copy)
_UNRECORDED = {
    "no_case": "not recorded: no case was active, not a failure, but this reply "
    "can never be cited; ask the examiner to activate a case, then run the call "
    "again if it changed nothing.",
    "case_gone": "not recorded: {} is no longer a case (no CASE.yaml). The call "
    "itself ran, but this reply is the only record that it did, and it has no "
    'audit_id. Stop and tell the examiner, as "When a tool or the harness fails" '
    "in your instructions says; calling it again repeats the call and isn't "
    "recorded either.",
    "write_failed": "Audit write failed — not recorded: {}. The call itself ran, "
    "but its audit entry may not have been saved, and this reply has no audit_id. "
    'Stop and tell the examiner, as "When a tool or the harness fails" in your '
    "instructions says; calling it again repeats the call and fails the same way.",
}
# The same, for a call whose command never started: it ran nothing
_RAN_NOTHING = {
    "case_gone": "not recorded: {} is no longer a case (no CASE.yaml). The call "
    "itself ran nothing, and this reply has no audit_id. Stop and tell the "
    'examiner, as "When a tool or the harness fails" in your instructions says; '
    "calling it again isn't recorded either.",
    "write_failed": "Audit write failed — not recorded: {}. The call itself ran "
    "nothing, and this reply has no audit_id. Stop and tell the examiner, as "
    '"When a tool or the harness fails" in your instructions says; calling it '
    "again fails the same way.",
}


@dataclass(frozen=True)
class CaseResolution:
    """A call's case, taken once: "case" (its path), "no_case", "case_gone"
    (the path) or "write_failed" (the reason). `audit_dir`, when set, is the
    folder its entries go to instead of the case's own; the case still names
    the call's other folders and its id."""

    outcome: str
    path: str = ""
    reason: str = ""
    audit_dir: str = ""


@dataclass(frozen=True)
class AuditOutcome:
    """What became of one entry: "recorded" (its id), "no_case", "case_gone"
    or "write_failed" (detail: the path or the reason)."""

    kind: str = "recorded"
    audit_id: str | None = None
    detail: str = ""

    def note(self, reply: dict, ran: bool = True) -> dict:
        """Say in `reply` why its call was not recorded: no case under
        `audit`, otherwise after any `warning` it has, joined by " | ".
        `ran` False: the call's command never started, and the note says so."""
        if self.kind == "recorded":
            return reply
        said = _UNRECORDED if ran or self.kind not in _RAN_NOTHING else _RAN_NOTHING
        text = said[self.kind].format(self.detail)
        warning = reply.get("warning") or ""
        if self.kind == "no_case":
            reply["audit"] = text
        elif text not in warning:
            reply["warning"] = f"{warning} | {text}" if warning else text
        return reply


def is_case(path: str | Path) -> bool:
    return (Path(path) / "CASE.yaml").is_file()  # a FIFO there would block a read


def _as_case(path: str) -> CaseResolution:
    return CaseResolution("case" if is_case(path) else "case_gone", path)


def resolve_active_case(test: Callable[[str], bool] = is_case) -> CaseResolution:
    """The active case: VHIR_CASE_DIR when `test` finds it a case, else the
    pointer. An unreadable or undecodable pointer is a failed write, never an
    error."""
    case_dir = os.environ.get("VHIR_CASE_DIR", "").strip()
    if case_dir and test(case_dir):
        return CaseResolution("case", case_dir)
    return pointer_case(test)


def failed_resolution(pointer: Path | None = None) -> CaseResolution | None:
    """For a server whose own case resolver found no case: the pointer's own
    failure (case gone or write failed), final, never VHIR_CASE_DIR.
    `pointer`: the file the server read (its own path for it), so both read
    the same one. A pointer that names a case here is still one the server
    refused (case_gone): the call never acts on it. None when there is no
    pointer (or it is empty): nothing failed, and the writer falls through
    as it does for any resolver's None."""
    res = pointer_case(pointer=pointer)
    if res.outcome == "no_case":
        return None
    return replace(res, outcome="case_gone") if res.outcome == "case" else res


def pointer_case(
    test: Callable[[str], bool] = is_case, pointer: Path | None = None
) -> CaseResolution:
    """The active case pointer alone (`pointer`, else ~/.vhir/active_case):
    its case, no case (missing or empty), case gone (not a case) or write
    failed (unreadable or undecodable)."""
    pointer = pointer or Path.home() / ".vhir" / "active_case"
    try:
        if pointer.is_fifo() or pointer.is_char_device():  # its read could block
            raise OSError(f"{pointer} is not a regular file")
        case_dir = pointer.read_text().strip()
    except FileNotFoundError:
        return CaseResolution("no_case")
    except (OSError, UnicodeDecodeError) as e:
        return CaseResolution("write_failed", reason=str(e))
    if not case_dir:
        return CaseResolution("no_case")
    if not test(case_dir):
        logger.warning("%s is not a case directory, skipping audit", case_dir)
        return CaseResolution("case_gone", case_dir)
    return CaseResolution("case", case_dir)


def mkdir_in_case(root: str | Path, *parts: str) -> Path:
    """Create `parts` below a case root one level at a time, never the root:
    a case moved away is not recreated (FileNotFoundError)."""
    path = Path(root)
    for part in parts:
        path = path / part
        path.mkdir(exist_ok=True)
    return path


class AuditWriter:
    """Writes audit entries to a per-MCP JSONL file.

    Ids need no counter or lock: each ends in a ULID. File writes are wrapped
    in try/except with fsync for durability.
    """

    def __init__(
        self,
        mcp_name: str,
        audit_dir: str | None = None,
        case_dir_resolver: Callable[[], Path | str | None] | None = None,
    ) -> None:
        self.mcp_name = mcp_name
        self._explicit_audit_dir = audit_dir
        # A server that resolves its own case passes that resolver, so its
        # audit goes to the case its tools act on. It must have no side effects.
        self._case_dir_resolver = case_dir_resolver

    @property
    def examiner(self) -> str:
        return resolve_examiner()

    def resolve(
        self, case_dir: str | Path | CaseResolution | None = None
    ) -> CaseResolution:
        """This call's case, taken once (a caller may take it at the start and
        pass it back): `case_dir` ("" for none) > the server's own case
        resolver > VHIR_CASE_DIR > the active case pointer. The resolver's
        answer is final when it is a path, "" (no case) or a CaseResolution
        (its own failure: failed_resolution()); its None falls through. An
        explicit audit_dir, else VHIR_AUDIT_DIR, is where its entries go
        instead."""
        if isinstance(case_dir, CaseResolution):
            return case_dir
        if case_dir is None and self._case_dir_resolver:
            found = self._case_dir_resolver()
            if isinstance(found, CaseResolution):
                folder = self._explicit_audit_dir or os.environ.get("VHIR_AUDIT_DIR")
                return replace(found, audit_dir=folder) if folder else found
            case_dir = None if found is None else found
        if case_dir is None:
            res = resolve_active_case()
        else:
            res = _as_case(str(case_dir)) if case_dir else CaseResolution("no_case")
        folder = self._explicit_audit_dir or os.environ.get("VHIR_AUDIT_DIR")
        return replace(res, audit_dir=folder) if folder else res

    def _make_audit_dir(self, res: CaseResolution) -> Path | AuditOutcome:
        """The resolution's audit folder, created now only inside a case that
        is one at this moment (or under an explicit audit folder's parent)."""
        if res.audit_dir:
            path = Path(res.audit_dir)
            root, name = path.parent, path.name
        elif res.outcome == "case":
            root, name = Path(res.path), "audit"
            path = root / name
        else:
            return AuditOutcome(res.outcome, detail=res.path or res.reason)
        env = res.audit_dir and not self._explicit_audit_dir  # VHIR_AUDIT_DIR
        try:
            if env:  # not a case: made as needed
                path.mkdir(parents=True, exist_ok=True)
                return path
            if not res.audit_dir and not is_case(root):
                return AuditOutcome("case_gone", detail=res.path)
            return mkdir_in_case(root, name)
        except OSError as e:
            if isinstance(e, FileNotFoundError) and not env:
                return AuditOutcome("case_gone", detail=str(root))
            logger.warning("Cannot create audit directory %s: %s", path, e)
            return AuditOutcome("write_failed", detail=str(e))

    def _get_audit_dir(self, case_dir: str | Path | None = None) -> Path | None:
        """The audit directory (see `resolve`), or None when nothing is recorded."""
        audit_dir = self._make_audit_dir(self.resolve(case_dir))
        return None if isinstance(audit_dir, AuditOutcome) else audit_dir

    def _next_audit_id(self, audit_dir: Path | None = None) -> str:
        """Generate the next audit ID: {prefix}-{examiner}-{date}-{ulid}.

        The ULID (48-bit milliseconds, 80 random bits) makes the id unique
        without a counter, across processes, cases and installations.
        `audit_dir` is accepted for callers that pass it.
        """
        today = datetime.now(timezone.utc).strftime("%Y%m%d")
        prefix = self.mcp_name.replace("-mcp", "").replace("-", "")
        return f"{prefix}-{self.examiner}-{today}-{new_ulid()}"

    def record(
        self,
        tool: str,
        params: dict[str, Any],
        result_summary: Any,
        source: str = "mcp_server",
        audit_id: str | None = None,
        case_id: str | None = None,
        elapsed_ms: float | None = None,
        input_files: list[str] | None = None,
        input_sha256s: list[str] | None = None,
        input_detection_method: str = "",
        source_evidence: str = "",
        extra: dict[str, Any] | None = None,
        case_dir: str | Path | CaseResolution | None = None,
    ) -> AuditOutcome:
        """Write an audit entry and say what became of it: recorded (its id),
        no case, case gone or write failed. The folder is resolved once: the id
        is minted for it (when not given) and the entry is written to it.
        `case_dir` is the case the caller resolved when its operation started
        ("" for none): the entry goes there, with that case's id.
        """
        res = self.resolve(case_dir)
        audit_dir = self._make_audit_dir(res)
        if isinstance(audit_dir, AuditOutcome):
            return self._not_recorded(audit_dir, tool, params)
        into = _written_into(res, audit_dir)
        into_id = _case_id_of(into) if into else ""
        if audit_id is None:
            audit_id = self._next_audit_id(audit_dir)

        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "mcp": self.mcp_name,
            "tool": tool,
            "audit_id": audit_id,
            "examiner": self.examiner,
            # the case it is written into ("" for none), never the active one
            "case_id": into_id,
            "source": source,
            "params": params,
            "result_summary": _summarize(result_summary),
        }
        if case_id and case_id != into_id:  # kept, so the mismatch shows
            entry["caller_case_id"] = case_id
        if elapsed_ms is not None:
            entry["elapsed_ms"] = round(elapsed_ms, 1)
        if input_files:
            entry["input_files"] = input_files
            entry["input_sha256s"] = input_sha256s or []
        if input_detection_method:
            entry["input_detection_method"] = input_detection_method
        if source_evidence:
            entry["source_evidence"] = source_evidence
        if extra:
            entry.update(extra)

        if (error := self._append(entry, audit_dir)) is None:
            return AuditOutcome(audit_id=audit_id)
        if not res.audit_dir and res.outcome == "case" and not is_case(res.path):
            failed = AuditOutcome("case_gone", detail=res.path)
        else:
            failed = AuditOutcome("write_failed", detail=str(error))
        return self._not_recorded(failed, tool, params)

    def _not_recorded(
        self, outcome: AuditOutcome, tool: str, params: dict[str, Any]
    ) -> AuditOutcome:
        """An entry not written (no case, case gone, write failed, in a case
        too): for a server that resolves its own case, the call's line goes
        to the no-case log with that kind, never to another case."""
        if self._case_dir_resolver:
            from sift_common.oplog import log_lookup

            gone = outcome.detail if outcome.kind == "case_gone" else ""  # its folder
            kind = CaseResolution(outcome.kind, gone, reason=outcome.detail)
            active = self.active_case_name()
            log_lookup(self.mcp_name, tool, params, lambda: kind, active_case=active)
        return outcome

    def active_case_name(self) -> str:
        """The name of the case this server's calls go to now ("" for none)."""
        res = self.resolve()
        return Path(res.path).name if res.outcome == "case" else ""

    def log(
        self,
        tool: str,
        params: dict[str, Any],
        result_summary: Any,
        source: str = "mcp_server",
        audit_id: str | None = None,
        case_id: str | None = None,
        elapsed_ms: float | None = None,
        input_files: list[str] | None = None,
        input_sha256s: list[str] | None = None,
        input_detection_method: str = "",
        source_evidence: str = "",
        extra: dict[str, Any] | None = None,
        case_dir: str | Path | CaseResolution | None = None,
    ) -> str | None:
        """Write an audit entry (as `record`). Returns the audit_id, or None
        when it was not recorded."""
        args = {k: v for k, v in locals().items() if k != "self"}
        return self.record(**args).audit_id

    def _write_entry(self, entry: dict, audit_dir: Path | None = None) -> bool:
        """Write a single audit entry to the JSONL file with fsync.

        Returns True if the entry was written or no case is active (normal skip).
        Returns False only on actual write errors.
        """
        if audit_dir is None:
            audit_dir = self._get_audit_dir()
        if not audit_dir:
            logger.debug(
                "No active case, audit entry not written: %s/%s",
                self.mcp_name,
                entry.get("tool"),
            )
            return True
        return self._append(entry, audit_dir) is None

    def _append(self, entry: dict, audit_dir: Path) -> OSError | None:
        """Append one entry, fsynced; the error when it was not written."""
        try:
            log_file = audit_dir / f"{self.mcp_name}.jsonl"
            # Non-blocking, and only into a regular file: a FIFO there would
            # wait for a reader, or hand the entry to one
            fd = open_case_file(
                log_file, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NONBLOCK
            )
            try:  # the descriptor is closed on any failure before fdopen owns it
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise OSError(f"{log_file} is not a regular file")
                f = os.fdopen(fd, "a", encoding="utf-8")
            except BaseException:
                os.close(fd)
                raise
            with f:
                f.write(json.dumps(entry, default=str) + "\n")
                f.flush()
                os.fsync(f.fileno())
            line_written()
            return None
        except OSError as e:
            logger.warning(
                "Failed to write audit entry for audit_id=%s tool=%s: %s "
                "(this audit_id was NOT recorded to the audit trail)",
                entry.get("audit_id"),
                entry.get("tool"),
                e,
            )
            return e

    def get_entries(
        self, since: str | None = None, case_id: str | None = None
    ) -> list[dict]:
        """Read back audit entries, optionally filtered."""
        audit_dir = self._get_audit_dir()
        if not audit_dir:
            return []
        log_file = audit_dir / f"{self.mcp_name}.jsonl"
        if not log_file.exists():
            return []
        entries = []
        try:
            with open(log_file, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        entry = json.loads(line)
                    except json.JSONDecodeError:
                        logger.warning("Corrupt JSONL line in %s", log_file)
                        continue
                    if since and entry.get("ts", "") < since:
                        continue
                    if case_id and entry.get("case_id", "") != case_id:
                        continue
                    entries.append(entry)
        except OSError as e:
            logger.warning("Failed to read audit entries from %s: %s", log_file, e)
        return entries

    def reset_counter(self) -> None:
        """Kept for callers' tests: ids no longer use a counter."""


# The lines the tool call under way has written (every_call_leaves_a_line):
# a list, so a write in a thread started with the call's context counts too
_CALL_LINES: ContextVar[list | None] = ContextVar("_CALL_LINES", default=None)


def line_written() -> None:
    """Count a line (a case entry or a lookups line) for the call under way."""
    lines = _CALL_LINES.get()
    if lines is not None:
        lines.append(1)


def named_case(args: dict[str, Any], root: str | Path) -> CaseResolution | None:
    """The case a call names by its case_id argument, under its cases_dir
    argument, else `root` (the server's cases folder): "case", or
    "case_gone", the kind a resolver gives a path that is no case (a case id
    that can't be one, too). None when the call names no case."""
    case_id = args.get("case_id")
    if not isinstance(case_id, str) or not case_id:
        return None
    if {"/", "\\"} & set(case_id) or ".." in case_id:
        return CaseResolution("case_gone", case_id, reason="not a case id")
    folder = args.get("cases_dir")
    path = Path(folder if isinstance(folder, str) and folder else root) / case_id
    return _as_case(str(path))


def every_call_leaves_a_line(
    server,
    audit: AuditWriter,
    cases_root: Callable[[], str | Path] | None = None,
    makes_case: tuple[str, ...] = (),
) -> None:
    """Make each call to a tool of the FastMCP *server* leave a line. A call
    that wrote none gets one in the no-case log (case null, the kind in
    "not_recorded", the reason it was refused, and the case active then)
    when it names a case (case_id, under the server's `cases_root()`) that
    is no case, whether or not one is active; or else when its server
    resolves no case (refused before it reached its case, or with no case to
    write to). A tool in `makes_case` names the case it makes: a call of it
    that wrote none (no case made) says no_case. Call it once, after the
    last tool registers; this reads FastMCP internals (mcp<2), as
    close_tool_arguments."""
    for tool in server._tool_manager.list_tools():
        tool.fn = _leaves_a_line(
            tool.fn, tool.name, tool.is_async, audit,
            cases_root if tool.name not in makes_case else None,
            tool.name in makes_case,
        )  # fmt: skip


def _refusal(reply: Any) -> str:
    """The error a tool's reply gives, if any."""
    if isinstance(reply, list):
        reply = next((x for x in reply if isinstance(x, dict) and "error" in x), {})
    return str(reply["error"]) if isinstance(reply, dict) and "error" in reply else ""


def _leaves_a_line(
    fn: Callable,
    name: str,
    is_async: bool,
    audit: AuditWriter,
    cases_root: Callable[[], str | Path] | None,
    makes_case: bool = False,
):
    def after(lines: list, kwargs: dict, reply: Any = None, error: Any = None):
        if lines:
            return
        try:
            res = audit.resolve()
            named = named_case(kwargs, cases_root()) if cases_root else None
            if makes_case:
                kind = CaseResolution("no_case", "")  # it made no case
            elif named is not None and named.outcome != "case":
                kind = named  # the case it names is no case: never the active one
            elif res.outcome == "case":
                return
            else:
                kind = res
            from sift_common.oplog import log_lookup

            why = f"{type(error).__name__}: {error}" if error else _refusal(reply)
            active = Path(res.path).name if res.outcome == "case" else ""
            log_lookup(
                audit.mcp_name, name, kwargs, lambda: kind,
                refused=why, active_case=active,
            )  # fmt: skip
        except Exception as e:  # the call's reply is never lost to its line
            logger.warning("no-case line not written for %s: %s", name, e)

    if is_async:

        @functools.wraps(fn)
        async def run_async(*args, **kwargs):
            lines: list = []
            token = _CALL_LINES.set(lines)
            try:
                reply = await fn(*args, **kwargs)
            except Exception as e:
                after(lines, kwargs, error=e)
                raise
            finally:
                _CALL_LINES.reset(token)
            after(lines, kwargs, reply)
            return reply

        return run_async

    @functools.wraps(fn)
    def run(*args, **kwargs):
        lines: list = []
        token = _CALL_LINES.set(lines)
        try:
            reply = fn(*args, **kwargs)
        except Exception as e:
            after(lines, kwargs, error=e)
            raise
        finally:
            _CALL_LINES.reset(token)
        after(lines, kwargs, reply)
        return reply

    return run


_ULID_ALPHABET = "0123456789abcdefghjkmnpqrstvwxyz"  # Crockford base32, lowercase


def new_ulid() -> str:
    """A 26-character lowercase ULID: 48-bit milliseconds, 80 random bits."""
    n = (time.time_ns() // 1_000_000) << 80 | int.from_bytes(os.urandom(10), "big")
    return "".join(_ULID_ALPHABET[(n >> s) & 31] for s in range(125, -1, -5))


def _written_into(res: CaseResolution, audit_dir: Path) -> str:
    """The case an entry is written into: the one whose audit folder it is,
    else the resolved case (an audit_dir elsewhere keeps its id), else none."""
    if res.audit_dir and is_case(audit_dir.parent):
        return str(audit_dir.parent)
    return res.path if res.outcome == "case" else ""


def _case_id_of(case_dir: str | Path) -> str:
    """A case's id: its CASE.yaml case_id, else its folder's name."""
    import yaml

    try:
        meta = yaml.safe_load((Path(case_dir) / "CASE.yaml").read_text())
        if isinstance(meta, dict) and isinstance(meta.get("case_id"), str):
            if meta["case_id"].strip():
                return meta["case_id"].strip()
    except Exception as e:  # unreadable or unparsable, RecursionError too
        logger.debug("No case_id in %s/CASE.yaml: %s", case_dir, e)
    return Path(case_dir).name


def _summarize(result: Any) -> Any:
    """Truncate large results for audit log."""
    if isinstance(result, dict):
        return result
    if isinstance(result, list):
        return {"count": len(result), "type": "list"}
    return {"value": str(result)[:500]}
