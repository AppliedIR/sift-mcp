"""File identity: the SHA-256 of a regular file, with no size cap.

Every place that records what a file is hashes it here, so a hash in one
entry can be compared with a hash in another.
"""

from __future__ import annotations

import errno
import hashlib
import json
import logging
import os
import platform
import socket
import stat
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

logger = logging.getLogger(__name__)

INLINE_LIMIT = 1_000_000_000  # bytes a tool call may hash before it answers
# a folder input's members, hashed in the call before the tool runs
FOLDER_BYTES = 2_000_000_000
FOLDER_FILES = 10_000
PROGRAM_BYTES = 1 << 20  # the largest script a run keeps a copy of
_CHUNK = 1 << 20


def folder_digest(pairs) -> str:
    """One SHA-256 over a folder's (path relative to it, member SHA-256) pairs:
    compact JSON of the sorted pairs, so no two lists give the same bytes. The
    default ensure_ascii keeps a surrogate-escaped (non-UTF-8) name encodable."""
    data = json.dumps(sorted(map(list, pairs)), separators=(",", ":"))
    return hashlib.sha256(data.encode()).hexdigest()


# A list job's rows per closing entry, so one audit line stays a few MB however
# many files the job hashed (a folder of 300,000 files made one 254 MB line)
ROWS_PER_ENTRY = 5_000
# (the case, a file's key: real path, st_dev, st_ino, size, mtime_ns, ctime_ns;
# or a list's: the tuple of its files' keys) -> the id of the job hashing it,
# while that job runs. Per case: a job's closing entry goes to the case that asked.
_jobs: dict[tuple, str] = {}
_jobs_lock = threading.Lock()
# job id -> (its thread, the event that stops it, its files' real paths), while
# it runs: an unmount stops the jobs reading under it first (stop_jobs_under)
_running: dict[str, tuple[threading.Thread, threading.Event, list[str]]] = {}


class NotRegularFile(ValueError):
    """Only a regular file has an identity hash: a FIFO, device, socket or
    directory is refused without being read."""


_STAT_KEY = ("st_dev", "st_ino", "size", "mtime_ns", "ctime_ns")


def _stat_key(st) -> tuple:
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


class FileChanged(OSError):
    """The file changed while it was hashed (its `fields`), so no hash names
    its bytes. An OSError: callers that handle a read error handle this."""

    def __init__(self, path, fields):
        self.fields = fields
        super().__init__(f"{path} changed while it was hashed: {', '.join(fields)}")


class HashStopped(OSError):
    """A background hash was stopped before it finished (its mount was being
    removed), so no hash names the file's bytes. An OSError, like
    FileChanged."""

    def __init__(self, path):
        super().__init__(f"{path}: hashing stopped, its mount was being removed")


def _changed(before: tuple, after: tuple) -> list[str]:
    return [k for k, a, b in zip(_STAT_KEY, before, after, strict=True) if a != b]


@dataclass(frozen=True)
class HashResult:
    path: str
    sha256: str
    size: int
    st_dev: int
    st_ino: int
    mtime_ns: int
    ctime_ns: int = 0


@dataclass(frozen=True)
class Pending:
    """A hash still running: `job_id` names the `hash_complete` (or
    `hash_failed`) entry that will close it in the case's file-identity log."""

    path: str
    job_id: str


@dataclass(frozen=True)
class Batch:
    """A list of files: `done` hashed in the call, `pending` in job `job_id`
    ("" with no case: unhashed), `not_regular` refused unread."""

    done: dict[str, HashResult]
    job_id: str
    pending: list[str]
    not_regular: list[str]


def open_regular(path):
    """`path` open for reading as bytes, only if it is a regular file. It is
    opened non-blocking and its descriptor checked before any read, so a
    FIFO or device is refused (NotRegularFile) without waiting or reading.
    A link is followed, and its target checked."""
    fd = os.open(os.fspath(path), os.O_RDONLY | os.O_NONBLOCK)
    try:  # the descriptor is closed on any failure before fdopen owns it
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise NotRegularFile(f"{path} is not a regular file")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def read_regular(path) -> bytes:
    """The bytes of `path`, a regular file (see `open_regular`)."""
    with open_regular(path) as f:
        return f.read()


def _case_fd(path, follow: bool = True) -> int:
    """`path` opened non-blocking and checked on the descriptor: a FIFO,
    device, socket or directory raises NotRegularFile, unread."""
    flags = os.O_RDONLY | os.O_NONBLOCK | (0 if follow else os.O_NOFOLLOW)
    fd = os.open(os.fspath(path), flags)
    try:
        mode = os.fstat(fd).st_mode
        if stat.S_ISDIR(mode):
            raise NotRegularFile(f"{path} is a folder, not a file. Put the case's "
                                 "own file back, then try again.")  # fmt: skip
        if not stat.S_ISREG(mode):
            raise NotRegularFile(
                f"{path} isn't a regular file (a named pipe, socket or device). "
                "Put the case's own file back, then try again."
            )
    except BaseException:
        os.close(fd)
        raise
    return fd


def case_lines(path, follow: bool = True):
    """Each line of a regular case log, as bytes with its newline; the file is
    opened and checked now. A line of any length is read whole, never split."""
    return _lines(os.fdopen(_case_fd(path, follow), "rb"))


def _lines(f):
    with f:
        yield from f


def read_document(path, follow: bool = True) -> bytes:
    """A regular case document's bytes, read whole whatever its size (the file
    is checked on the descriptor before any read)."""
    with os.fdopen(_case_fd(path, follow), "rb") as f:
        return f.read()


# The stop event of the background job running in this thread (see
# stop_jobs_under); hash_file checks it between chunks
_job_stop = threading.local()


def hash_file(path) -> HashResult:
    """The SHA-256 of the whole file, however large. The file is opened
    non-blocking and checked before any read, so a FIFO never blocks. In a
    background job that is being stopped, the read ends between chunks
    (HashStopped) and the file is closed."""
    stop = getattr(_job_stop, "event", None)
    fd = os.open(str(path), os.O_RDONLY | os.O_NONBLOCK)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise NotRegularFile(f"{path} is not a regular file")
    with os.fdopen(fd, "rb") as f:
        h, read = hashlib.sha256(), 0
        while chunk := f.read(_CHUNK):
            if stop is not None and stop.is_set():
                raise HashStopped(path)
            h.update(chunk)
            read += len(chunk)
        # the bytes hashed are the file's only if nothing changed while they were read
        fields = _changed(_stat_key(st), _stat_key(os.fstat(f.fileno())))
    if fields or read != st.st_size:
        raise FileChanged(path, fields or ["size"])
    return HashResult(str(path), h.hexdigest(), st.st_size, st.st_dev, st.st_ino,
                      st.st_mtime_ns, st.st_ctime_ns)  # fmt: skip


def registered_hash(case_dir, path) -> str | None:
    """The registry's hash when `path` is a registered file (compared by its
    real path), else None. The file itself is never read: a registered input
    links to the registry by its path."""
    try:
        # a registry that isn't a regular file reads as none, and never blocks
        registry = json.loads(read_regular(Path(case_dir) / "evidence.json").decode())
    except (OSError, ValueError):
        return None
    files = registry.get("files") if isinstance(registry, dict) else registry
    real = os.path.realpath(path)
    for entry in files if isinstance(files, list) else []:
        if (
            isinstance(entry, dict)
            and entry.get("path") == real
            and entry.get("sha256")
        ):
            return entry["sha256"]
    return None


def hash_for_call(
    path, *, case_dir, requested_by: str = "", inline_limit: int = INLINE_LIMIT
) -> HashResult | Pending | None:
    """A hash for a tool call that must answer in time: a file of up to
    `inline_limit` bytes is hashed in the call; a larger one by a thread of
    this process, whose result goes to the case's `audit/file-identity.jsonl`.
    Callers asking for the same file while its thread runs share its job.
    Without a case there's nowhere to record that result: None, and nothing
    starts."""
    st = os.stat(path)
    if not stat.S_ISREG(st.st_mode):
        raise NotRegularFile(f"{path} is not a regular file")
    if st.st_size <= inline_limit:
        return hash_file(path)
    if not case_dir:
        return None
    # the job hashes the file only while it is still as it is now
    key = (os.path.realpath(path), *_stat_key(st))
    return Pending(str(path), _start(key, str(path), str(case_dir), requested_by))


def hash_files_for_call(
    paths, *, case_dir, requested_by: str = "", inline_limit: int = INLINE_LIMIT
) -> Batch:
    """The hashes of a list of files (a folder's manifest) for a tool call that
    must answer in time: regular files are hashed in the call while their
    summed sizes stay within `inline_limit`, and every other one in a single
    background job, as `hash_for_call` does for one file. A FIFO, device or
    directory is listed in `not_regular`, unread. Without a case the rest
    stay unhashed."""
    done: dict[str, HashResult] = {}
    rest: list[str] = []
    not_regular: list[str] = []
    budget = inline_limit
    for p in map(str, paths):
        try:
            st = os.stat(p)
        except OSError:
            rest.append(p)  # its job records why it can't be read
            continue
        if not stat.S_ISREG(st.st_mode):
            not_regular.append(p)
        elif st.st_size <= budget:
            try:
                done[p] = hash_file(p)
                budget -= st.st_size
            except (OSError, NotRegularFile):
                rest.append(p)
        else:
            rest.append(p)
    if not rest or not case_dir:
        return Batch(done, "", rest, not_regular)
    key = tuple(_file_key(p) for p in rest)
    return Batch(
        done, _start(key, rest, str(case_dir), requested_by), rest, not_regular
    )


def _file_key(path: str) -> tuple:
    try:
        return (os.path.realpath(path), *_stat_key(os.stat(path)))
    except OSError:
        return (os.path.realpath(path), -1, -1, -1, -1, -1)


def _start(key: tuple, paths, case_dir: str, requested_by: str) -> str:
    """The id of the job hashing `paths` (one path, or a list) for this case in
    this process: the running one for the same key, else a new daemon thread,
    whose `hash_started` entry, written first, records the process that runs
    it (see `hash_job_states`)."""
    from sift_common.audit import AuditWriter

    key = (os.path.realpath(case_dir), key)
    stop = threading.Event()
    with _jobs_lock:
        if key in _jobs:
            return _jobs[key]
        job_id = _jobs[key] = f"hash-{uuid.uuid4().hex[:16]}"
        thread = threading.Thread(
            target=_job,
            args=(key, job_id, paths, case_dir, requested_by, stop),
            name=f"file-identity-{job_id}",
            daemon=True,
        )
        listed = [paths] if isinstance(paths, str) else paths
        reals = [os.path.realpath(p) for p in listed]
        _running[job_id] = (thread, stop, reals)
    writer = AuditWriter("file-identity", audit_dir=str(Path(case_dir) / "audit"))
    n = 1 if isinstance(paths, str) else len(paths)
    try:
        logged = writer.log(
            tool="hash_started",
            params={"path": paths} if isinstance(paths, str) else {"files": n},
            result_summary={"files": n},
            extra={"job_id": job_id, "requested_by": requested_by, **_runner()},
        )
    except BaseException:
        with _jobs_lock:  # the thread never starts: forget the job
            _jobs.pop(key, None)
            _running.pop(job_id, None)
        raise
    if logged is None:
        logger.warning("hash_started (%s) was not recorded", job_id)
    thread.start()
    return job_id


_BOOT_ID = "/proc/sys/kernel/random/boot_id"


def _boot_id() -> str:
    """This boot's id: a new one at every boot. "" where there's none."""
    try:
        with open(_BOOT_ID, encoding="ascii") as f:
            return f.read().strip()
    except (OSError, ValueError):
        return ""


_GONE = (errno.ENOENT, errno.ESRCH)  # no such process


def _proc_start(pid: int) -> str | None:
    """When the process `pid` started, in clock ticks after boot (field 22 of
    /proc/<pid>/stat): "" when no process has that pid, or only a zombie
    does; None when that can't be told (its stat file can't be read, or its
    line is short). With the pid it names one process of this boot: a pid
    used again has another start time."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            raw = f.read()
    except OSError as e:
        return "" if e.errno in _GONE else None
    # the fields after the ")" that ends the command name start at field 3
    fields = raw.rsplit(b")", 1)[-1].split()
    if len(fields) < 20:
        return None
    if fields[0] in (b"Z", b"X"):
        return ""
    return fields[19].decode("ascii", "replace")


def _runner() -> dict:
    """The process a job starts in: its pid and start time, the host and boot."""
    pid = os.getpid()
    return {
        "pid": pid,
        "proc_start": _proc_start(pid) or "",
        "host": socket.gethostname(),
        "boot_id": _boot_id(),
    }


def hash_job_states(case_dir, job_ids) -> dict[str, str]:
    """Whether each job, by its `hash_started` entry in this case, can still
    close, for a job whose result isn't recorded: "running" while the process
    that runs it does (the same host, boot, pid and start time); "ended" when
    that process is gone (the same host, and another boot, or no process with
    that pid and start time); "undecided" for a job started on another host (a
    case copied or opened elsewhere: its processes can't be seen from here),
    or with no start entry, or one missing what it's judged by, or whose
    process can't be read from here. Only the process is judged: a job whose
    closing entry wasn't written while its process still runs reads
    "running"."""
    job_ids = list(job_ids)  # read twice below: an iterator would be spent
    wanted = set(job_ids)
    started: dict[str, dict] = {}
    try:
        lines = case_lines(Path(case_dir) / "audit" / "file-identity.jsonl")
        for line in lines:
            if b'"hash_started"' not in line:
                continue  # a result: parsed only when a job's start may be in it
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if not isinstance(entry, dict) or entry.get("tool") != "hash_started":
                continue
            job_id = entry.get("job_id")
            if isinstance(job_id, str) and job_id in wanted:
                started[job_id] = entry
    except (OSError, ValueError):  # NotRegularFile is a ValueError
        pass
    here = {"host": socket.gethostname(), "boot_id": _boot_id()}
    return {j: _job_state(started.get(j), here) for j in job_ids}


def _job_state(row: dict | None, here: dict) -> str:
    if row is None or not here["host"] or row.get("host") != here["host"]:
        return "undecided"
    pid, start, boot = row.get("pid"), row.get("proc_start"), row.get("boot_id")
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return "undecided"
    if not (isinstance(start, str) and start and isinstance(boot, str) and boot):
        return "undecided"
    if not here["boot_id"]:
        return "undecided"
    if boot != here["boot_id"]:
        return "ended"
    now = _proc_start(pid)
    if now is None:
        return "undecided"
    return "running" if now == start else "ended"


def stop_jobs_under(path, wait: float = 10.0) -> list[str]:
    """Stop the background jobs reading any file at or under `path` (a mount
    point about to be removed) and wait up to `wait` seconds for them to close
    their files. Each stopped job closes with a `hash_failed` row for the
    files it hadn't finished. The ids of the jobs stopped."""
    real = os.path.realpath(path)
    prefix = real.rstrip("/") + "/"
    with _jobs_lock:
        hit = [(jid, t, ev) for jid, (t, ev, reals) in _running.items()
               if any(r == real or r.startswith(prefix) for r in reals)]  # fmt: skip
    for _, _, ev in hit:
        ev.set()
    deadline = time.monotonic() + wait
    for _, t, _ in hit:
        # a job registered but not started yet (its hash_started entry is
        # being written) sees the event before its first read: nothing to wait for
        if t.ident is not None:
            t.join(max(0.0, deadline - time.monotonic()))
    return [jid for jid, _, _ in hit]


# ioprio_set(2), per architecture: Python has no wrapper for it
_IOPRIO_SET = {"x86_64": 251, "aarch64": 30}
_IOPRIO_IDLE = 3 << 13  # IOPRIO_CLASS_IDLE, data 0


def _lower_priority() -> None:
    """Run this thread (a background hash) at the lowest CPU and I/O priority,
    so the examiner's own commands on the same disk come first. Linux only;
    best effort."""
    if not sys.platform.startswith("linux"):
        return
    tid = threading.get_native_id()
    try:
        os.setpriority(os.PRIO_PROCESS, tid, 19)  # per thread on Linux
    except OSError:
        pass
    nr = _IOPRIO_SET.get(platform.machine())
    if nr is None:
        return
    try:
        import ctypes

        ctypes.CDLL(None, use_errno=True).syscall(nr, 1, tid, _IOPRIO_IDLE)
    except (OSError, AttributeError):
        pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _one(path: str, called: tuple = ()) -> dict:
    """`called`: the file's stat key when the call asked (its job key's entry)."""
    try:
        stop = getattr(_job_stop, "event", None)
        if stop is not None and stop.is_set():
            raise HashStopped(path)
        r = hash_file(path)
        now = (r.st_dev, r.st_ino, r.size, r.mtime_ns, r.ctime_ns)
        if called and (fields := _changed(called, now)):
            raise FileChanged(path, fields)
        return {"path": path, "sha256": r.sha256, "size": r.size, "st_dev": r.st_dev,
                "st_ino": r.st_ino, "mtime_ns": r.mtime_ns, "ctime_ns": r.ctime_ns}  # fmt: skip
    except Exception as e:  # noqa: BLE001 -- a pending hash must always close
        row = {"path": path, "error": f"changed since the call: {', '.join(e.fields)}"
               if isinstance(e, FileChanged) else f"{type(e).__name__}: {e}"}  # fmt: skip
        try:  # the file as it was, so the failure is taken only while it's unchanged
            st = os.stat(path)
            row.update(size=st.st_size, st_dev=st.st_dev, st_ino=st.st_ino,
                       mtime_ns=st.st_mtime_ns, ctime_ns=st.st_ctime_ns,
                       st_mode=st.st_mode)  # fmt: skip
        except OSError:
            pass
        return row


def _called(key: tuple, paths) -> list[tuple]:
    """Each file's stat key when the call asked, from its job key (`_start`'s
    `(case, a file's key or a list's)`); () where none is known: no check."""
    fk = key[1] if len(key) > 1 else ()
    keys = [fk] if isinstance(paths, str) else list(fk)
    got = [k[1:] if isinstance(k, tuple) and len(k) == 6 and k[1] != -1 else ()
           for k in keys]  # fmt: skip
    n = 1 if isinstance(paths, str) else len(paths)
    return got if len(got) == n else [()] * n


def _job(
    key,
    job_id: str,
    paths,
    case_dir: str,
    requested_by: str,
    stop: threading.Event | None = None,
) -> None:
    """Hash the job's files and close its pending hashes, either way:
    `hash_complete`, or `hash_failed` when nothing could be read. A one-file
    job's fields are at the top level of one entry; a list job's rows are in
    `files[]`, at most `ROWS_PER_ENTRY` an entry, each entry with the job's id.
    `result_summary` is the job's file count, never its rows. The job runs at
    the lowest priority, and `stop` ends it between chunks (stop_jobs_under)."""
    from sift_common.audit import AuditWriter

    _lower_priority()
    _job_stop.event = stop
    started = _now()
    try:
        called = _called(key, paths)
        if isinstance(paths, str):
            files = [_one(paths, called[0])]
            parts = files
        else:
            files = [_one(p, c) for p, c in zip(paths, called, strict=True)]
            parts = [{"files": files[i : i + ROWS_PER_ENTRY]}
                     for i in range(0, max(len(files), 1), ROWS_PER_ENTRY)]  # fmt: skip
    finally:
        with _jobs_lock:
            _jobs.pop(key, None)
            _running.pop(job_id, None)
    # decided for the job: an entry holding only failures still says the job hashed some
    tool = "hash_complete" if any("sha256" in f for f in files) else "hash_failed"
    writer = AuditWriter("file-identity", audit_dir=str(Path(case_dir) / "audit"))
    job = {"job_id": job_id, "requested_by": requested_by, "started": started,
           "finished": _now()}  # fmt: skip
    for part in parts:
        logged = writer.log(
            tool=tool,
            params={"path": paths} if isinstance(paths, str) else {"files": len(paths)},
            result_summary={"files": len(files)},
            extra={**job, **part},
        )
        if logged is None:
            logger.warning("%s (%s) was not recorded", tool, job_id)


def _completed_rows(case_dir) -> dict[str, dict]:
    """Each file's last recorded background result in this case (a hash or an
    error), by real path, read from the log once."""
    try:
        raw = read_regular(Path(case_dir) / "audit" / "file-identity.jsonl")
    except (OSError, NotRegularFile):
        return {}
    lines = raw.decode("utf-8").splitlines()
    rows: dict[str, dict] = {}
    for line in lines:
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if not isinstance(entry, dict) or entry.get("tool") not in (
            "hash_complete", "hash_failed",
        ):  # fmt: skip
            continue
        for row in entry.get("files") or [entry]:
            if isinstance(row, dict) and isinstance(row.get("path"), str):
                rows[os.path.realpath(row["path"])] = {
                    **row, "job_id": entry.get("job_id", "")}  # fmt: skip
    return rows


# Recorded failures already taken in this process, by (job id, real path)
_taken: set[tuple[str, str]] = set()


def completed_hashes(case_dir, paths) -> dict[str, dict]:
    """What completed background jobs recorded for these files in this case,
    `{path: {"sha256": …} or {"error": …}}`, taken only while a file is
    unchanged: the same device, inode, size, mtime and ctime as then (ctime
    can't be set back, so a rewrite with its mtime set back isn't taken; a
    file fixed after a failure has a new ctime, so it's hashed again; a
    failure also needs the same permissions, as a coarse ctime may not tick
    when they're fixed). A failure is taken once, by the call that follows its job, which stops the
    automatic retry (see `take_failures`); after that it's left out, so the
    next request hashes the file again. Files with nothing recorded are left
    out."""
    rows = _completed_rows(case_dir)
    found: dict[str, dict] = {}
    for path in map(str, paths):
        row = rows.get(os.path.realpath(path))
        try:
            st = os.stat(path)
        except OSError:
            continue
        now = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        if row is None or tuple(row.get(k) for k in _STAT_KEY) != now:
            continue
        if row.get("sha256"):
            found[path] = {"sha256": row["sha256"]}
        elif row.get("error") and row.get("st_mode") == st.st_mode:
            with _jobs_lock:
                if (str(row.get("job_id", "")), os.path.realpath(path)) in _taken:
                    continue
            found[path] = {"error": row["error"], "job_id": str(row.get("job_id", ""))}
    return found


def take_failures(found: dict) -> None:
    """Mark the failures in `completed_hashes`' result as taken, so the next
    request hashes those files again. Call it only once they're used: on a
    call that starts no job of its own."""
    with _jobs_lock:
        for path, r in found.items():
            if "error" in r:
                _taken.add((r.get("job_id", ""), os.path.realpath(path)))


def completed_hash(case_dir, path) -> str | None:
    """The hash a completed background job recorded for `path` while it's
    unchanged (see `completed_hashes`), else None."""
    return completed_hashes(case_dir, [path]).get(str(path), {}).get("sha256")
