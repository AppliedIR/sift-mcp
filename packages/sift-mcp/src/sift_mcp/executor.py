"""Subprocess executor — shell=False, timeout, output capture.

All forensic tool execution goes through this module.
"""

from __future__ import annotations

import codecs
import errno
import hashlib
import logging
import os
import re
import signal
import subprocess
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sift_common import NOTE, visible_surrogates
from sift_common.case_files import open_case_file

from sift_mcp.config import get_config, resolve_case_dir
from sift_mcp.exceptions import (
    ExecutionError,
    ExecutionTimeoutError,
    NotStartedError,
)

logger = logging.getLogger(__name__)

_CGROUP, _CGROUP_FS = "/proc/self/cgroup", "/sys/fs/cgroup"  # read for kills


def _read_pipe(pipe, chunks: list[bytes], limit: int, total: list[int]) -> None:
    """Read from a pipe incrementally, respecting byte limit."""
    while True:
        remaining = limit - total[0]
        if remaining <= 0:
            break
        data = pipe.read(min(65536, remaining))
        if not data:
            break
        chunks.append(data)
        total[0] += len(data)


def _begins_a_character(held: bytes) -> bool:
    """Whether held is the start of a UTF-8 character, not yet whole. An encoded
    surrogate (ED A0..BF) is not: its bytes are invalid in themselves."""
    lead = held[0]
    size = (2 if 0xC2 <= lead <= 0xDF else 3 if 0xE0 <= lead <= 0xEF
            else 4 if 0xF0 <= lead <= 0xF4 else 0)  # fmt: skip
    if len(held) >= size:
        return False
    # the rest of the shortest character it could start: E0 and F0 need a
    # higher second byte than the 80 any other lead takes
    second = {0xE0: b"\xa0", 0xF0: b"\x90"}.get(lead, b"\x80")
    rest = (second if len(held) == 1 else b"\x80") + b"\x80" * (size - len(held) - 1)
    try:
        (held + rest).decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def _decode(raw: bytes, cut: bool) -> str:
    """raw as text, each byte that isn't UTF-8 as a lone surrogate. Of a head
    cut at a byte count, only its whole characters: a last character the cut
    split is left out, not taken for bytes that aren't UTF-8. Bytes held back
    that can't start a character are kept, as bytes that aren't UTF-8."""
    if not cut:
        return raw.decode("utf-8", errors="surrogateescape")
    decoder = codecs.getincrementaldecoder("utf-8")("surrogateescape")
    text = decoder.decode(raw, final=False)  # holds back a split last character
    held = decoder.getstate()[0]
    if held and not _begins_a_character(held):
        text += held.decode("utf-8", errors="surrogateescape")
    return text


_FLOOR_STEP = 64 << 20  # free space is checked again each time this much is written


class _Sink:
    """A kept stdout, written to its file as it is read.

    The file is made exclusively on the first byte (no stdout, no file). Every
    byte written is hashed and counted, and the first `head` bytes are held in
    memory for the reply and the parsers. Before the first write, and each time
    another _FLOOR_STEP bytes have been written, the free space on the file's
    filesystem is read: below `floor` nothing more is written and `stopped` is
    "disk floor" (also on ENOSPC/EDQUOT); another write error stops it as
    "write error". Past `cap` bytes nothing more is written and `stopped` is
    "saved limit": the file holds exactly the cap's bytes. A failed fsync or
    close sets `unsynced`: the file may not hold the bytes hashed.
    """

    def __init__(
        self, path: Path, head: int, floor: int, cap: int, parents: bool = True
    ):
        self.path, self.head_max, self.floor, self.cap = path, head, floor, cap
        self.parents = parents  # False: a case's extractions/, never its case
        self.head = bytearray()
        self.sha = hashlib.sha256()
        self.written = 0
        self.stopped = ""
        self.error = ""
        self._f = None
        self._check_at = 0
        self._lock = threading.Lock()
        self._closed = False
        self.unsynced = False

    @property
    def made(self) -> bool:
        return self._f is not None

    def _stop(self, why: str, err: OSError | None = None) -> bool:
        self.stopped = why
        if err is not None:
            self.error = str(err)
        return False

    def write(self, data: bytes) -> bool:
        """Write data; False once the sink has stopped (read no more)."""
        with self._lock:
            if self.stopped or self._closed:
                return False
            try:
                if self._f is None:
                    self.path.parent.mkdir(parents=self.parents, exist_ok=True)
                if self.written >= self._check_at:
                    st = os.statvfs(self.path.parent)
                    if st.f_bavail * st.f_frsize < self.floor:
                        return self._stop("disk floor")
                    self._check_at = (self.written // _FLOOR_STEP + 1) * _FLOOR_STEP
                if self._f is None:
                    self._f = open(  # noqa: SIM115
                        self.path, "xb", buffering=0, opener=open_case_file
                    )
                room = max(self.cap - self.written, 0)
                over = len(data) > room  # past the cap: written up to it, then stopped
                view = memoryview(data)[:room]
                while view:
                    n = self._f.write(view)
                    if not n:  # a regular file writes something or raises
                        raise OSError(errno.EIO, "nothing written")
                    self._took(view[:n])
                    view = view[n:]
            except OSError as e:
                full = e.errno in (errno.ENOSPC, errno.EDQUOT)
                return self._stop("disk floor" if full else "write error", e)
            return self._stop("saved limit") if over else True

    def _took(self, b: memoryview) -> None:
        self.sha.update(b)
        self.written += len(b)
        room = self.head_max - len(self.head)
        if room > 0:
            self.head += b[:room]

    def close(self) -> None:
        """Sync and close the file. A failure is kept in `error` and
        `unsynced`, never raised: the file may not hold what was hashed."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            if self._f is None:
                return
            errs = []
            try:
                os.fsync(self._f.fileno())
            except OSError as e:
                errs.append(f"fsync: {e}")
            try:
                self._f.close()
            except OSError as e:
                errs.append(f"close: {e}")
            if errs:
                logger.warning("Failed to keep %s: %s", self.path, "; ".join(errs))
                self.unsynced = True
                self.error = "; ".join(x for x in (self.error, *errs) if x)


def live_recovery_keys() -> list[bytes]:
    """The BitLocker recovery keys on the command line of every running
    bdemount (`-r KEY`). bdemount keeps the key there while it is mounted, so
    any process listing (ps, pgrep, /proc/N/cmdline) would show it."""
    keys: list[bytes] = []
    try:
        pids = [p for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        return keys
    for pid in pids:
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                argv = f.read().split(b"\0")
        except OSError:
            continue
        if not argv or os.path.basename(argv[0]) != b"bdemount":
            continue
        for i, a in enumerate(argv):
            key = argv[i + 1] if a == b"-r" and i + 1 < len(argv) else (
                a[2:] if a.startswith(b"-r") and len(a) > 2 else b"")  # fmt: skip
            if key and key not in keys:
                keys.append(key)
    return keys


class _HideKeys:
    """A pipe whose reads have each of `keys` replaced by X's (digits only,
    so the length and the dashes stay). The last len-1 bytes are held back
    until more come, so a key split across two reads is still found."""

    def __init__(self, pipe, keys: list[bytes]):
        self.pipe, self.keys = pipe, keys
        self.keep = max(len(k) for k in keys) - 1
        self.hold = b""
        self.hidden = 0

    def _mask(self, buf: bytes) -> bytes:
        for k in self.keys:
            n = buf.count(k)
            if n:
                self.hidden += n
                buf = buf.replace(k, bytes(b if b == 0x2D else 0x58 for b in k))
        return buf

    def read(self, n: int = -1) -> bytes:
        while True:
            data = self.pipe.read(n)
            if not data:
                out, self.hold = self.hold, b""
                return out
            buf = self._mask(self.hold + data)
            if len(buf) <= self.keep:
                self.hold = buf
                continue
            out, self.hold = buf[: -self.keep or None], buf[len(buf) - self.keep :]
            return out


def _stream_pipe(pipe, sink: _Sink) -> None:
    """Read a pipe into a sink until EOF, or until the sink stops."""
    while True:
        data = pipe.read(65536)
        if not data or not sink.write(data):
            break


def _memory() -> tuple[tuple[int, int] | None, str]:
    """This process's cgroup v2 (oom_kill, oom) counts and memory.max;
    (None, "") without one (cgroup v1, the root cgroup)."""
    try:
        with open(_CGROUP) as f:
            cg = _CGROUP_FS + next(ln[3:].strip() for ln in f if ln.startswith("0::"))
        with open(f"{cg}/memory.events") as f:
            events = dict(ln.split() for ln in f)
        counts = int(events["oom_kill"]), int(events["oom"])
        with open(f"{cg}/memory.max") as f:
            return counts, f.read().strip()
    except (OSError, StopIteration, KeyError, ValueError):
        return None, ""


def _killed(binary: str, code: int, before: tuple[int, int] | None) -> str:
    """Why a run that ended on its own failed, when a kill explains it."""
    after, limit = _memory()
    if code and None not in (before, after) and after[0] > before[0]:
        at = (  # oom_kill counts any OOM killer's kills; oom, the group's own
            f"at the gateway's memory limit ({limit} bytes)"
            if after[1] > before[1] and limit.isdigit()
            else "when the system ran out of memory"
        )
        return (
            f"a process in the gateway's memory group was killed {at} while "
            f"{binary} ran; the gateway kept running. "
            "journalctl --user -u vhir-gateway names the process"
        )
    if code == -signal.SIGKILL:
        counted = None not in (before, after)  # else no claim about memory
        return (
            f"{binary} was killed by SIGKILL from outside sift-mcp"
            f"{', not at a memory limit' if counted else ''}; "
            "journalctl --user -u vhir-gateway may name the sender"
        )
    return ""


def execute(
    cmd_list: list[str],
    *,
    timeout: int | None = None,
    cwd: str | None = None,
    save_output: bool = False,
    save_dir: str | None = None,
    op_id=None,
    case_dir: str | None = None,
    name: str = "",
) -> dict[str, Any]:
    """Execute a command as a subprocess (shell=False).

    Uses Popen with incremental pipe reading. When the output is kept (in a
    case, or with save_output and a folder), stdout is written to its file as
    it is read, whole, with at most max_output_bytes of it held in memory; free
    space on that filesystem below disk_floor_bytes, or more than
    max_saved_bytes of it, stops the run. Otherwise
    max_output_bytes stops the run at capture time, preventing OOM from runaway
    processes. stderr keeps that cap either way.

    Args:
        cmd_list: Command and arguments as a list.
        timeout: Seconds before timeout. Defaults to config value.
        cwd: Working directory.
        save_output: If True, write stdout/stderr to files with SHA-256 hashes.
        save_dir: Directory for saved output (defaults to cwd/extracted/).
        op_id: Called when the output is kept in a case, after the command ends:
            the operation's id, which names its folder (`extractions/<id>/`) and
            comes back as `op_id`. stdout is written in `extractions/` and its
            file renamed into that folder.
        case_dir: The case the operation belongs to, resolved by the caller
            when it started ("" for none); resolved now when not given.
        name: The tool's name for a kill's text (default: the command's first word).

    Returns:
        Dict with exit_code, stdout, stderr, elapsed_seconds, and optional saved file info.
    """
    config = get_config()
    if timeout is None:
        timeout = config.default_timeout
    if timeout <= 0:  # no time to run: never started
        raise NotStartedError(
            f"sift-mcp did not start {cmd_list[0]}: its time limit, {timeout} s, "
            "leaves no time to run. Nothing ran."
        )
    max_bytes = config.max_output_bytes

    # In a case every output is kept, whatever its size or save_output:
    # those are the bytes a finding cites. Without a case, when asked.
    if case_dir is None:
        case_dir = resolve_case_dir()
    elif case_dir and not os.path.isfile(os.path.join(case_dir, "CASE.yaml")):
        case_dir = ""  # moved away since the call started: never recreated
    case_file = os.path.join(case_dir, "CASE.yaml") if case_dir else ""
    had_case = bool(case_file) and os.path.isfile(case_file)
    if case_dir:
        keep_dir = save_dir or os.path.join(case_dir, "extractions")
    elif save_output:
        keep_dir = save_dir or (str(Path(cwd) / "extracted") if cwd else None)
    else:
        keep_dir = None
    # checked before the run: a folder refused is refused before it runs
    out_dir = _output_dir(keep_dir, case_dir) if keep_dir else None
    prefix = _prefix(cmd_list) if out_dir else ""  # stdout's and stderr's files
    sink = (
        _Sink(
            out_dir / f"{prefix}_stdout.txt",
            max_bytes,
            config.disk_floor_bytes,
            config.max_saved_bytes,
            parents=bool(save_dir) or not case_dir,
        )
        if out_dir
        else None
    )

    start = time.monotonic()
    truncated = False
    killed = False  # stopped here at the output limit, not ended on its own
    oom_kills = _memory()[0]
    try:
        proc = subprocess.Popen(
            cmd_list,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=cwd,
        )

        # a BitLocker key on a running bdemount's command line is hidden in
        # everything this run outputs (a process listing would show it)
        keys = live_recovery_keys()
        out_pipe = _HideKeys(proc.stdout, keys) if keys else proc.stdout
        err_pipe = _HideKeys(proc.stderr, keys) if keys else proc.stderr

        stdout_chunks: list[bytes] = []
        stderr_chunks: list[bytes] = []
        # the memory cap's count: both pipes', or stderr's alone when stdout
        # goes to its file
        total = [0]

        # Read both pipes in threads to avoid deadlock and allow
        # proc.wait() in the main thread to enforce the timeout.
        if sink:
            stdout_thread = threading.Thread(target=_stream_pipe, args=(out_pipe, sink))
        else:
            stdout_thread = threading.Thread(
                target=_read_pipe,
                args=(out_pipe, stdout_chunks, max_bytes, total),
            )
        stderr_thread = threading.Thread(
            target=_read_pipe,
            args=(err_pipe, stderr_chunks, max_bytes, total),
        )
        stdout_thread.start()
        stderr_thread.start()

        # Poll for completion, checking the byte limit and the sink periodically
        deadline = start + timeout
        timed_out = False  # stopped here at its timeout: what it wrote is kept
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                proc.kill()
                proc.wait(timeout=5)
                break
            if total[0] >= max_bytes or (sink and sink.stopped):
                truncated = True
                proc.kill()
                proc.wait(timeout=5)
                # Stopped here only if the kill ended it: a child that had
                # already exited keeps its own exit code.
                killed = proc.returncode == -signal.SIGKILL
                break
            try:
                proc.wait(timeout=min(0.1, remaining))
                break
            except subprocess.TimeoutExpired:
                continue

        # no kill sent here, at the output limit, the disk floor or the timeout
        ended_alone = not truncated and not timed_out
        stdout_thread.join(timeout=5)
        stderr_thread.join(timeout=5)
        if sink:
            sink.close()

        # Why it was cut, after the threads end (it may have exited before the
        # poll saw it): a stop while written, else the limit. A failed sync
        # alone is no cut: every byte was written, the file is unverified
        cut = (sink.stopped if sink else "") or (
            "output limit" if total[0] >= max_bytes else ""
        )
        truncated = truncated or bool(cut)

        elapsed = time.monotonic() - start

        if sink:  # the file holds it all; memory, its head
            stdout_raw = bytes(sink.head)
            out_bytes, out_sha = sink.written, sink.sha.hexdigest()
        else:
            stdout_raw = b"".join(stdout_chunks)
            out_bytes = len(stdout_raw)
            out_sha = hashlib.sha256(stdout_raw).hexdigest()
        stderr_raw = b"".join(stderr_chunks)
        # a byte that is not UTF-8 is shown as the text \udcxx, never lost
        stdout = _decode(stdout_raw, truncated or len(stdout_raw) < out_bytes)
        stderr = stderr_raw.decode("utf-8", errors="surrogateescape")
        err_chars = config.max_output_bytes // 10  # the reply's stderr is cut here
        # the note speaks of the reply: not of a byte only past the stderr cut
        out_at = replaced_at(stdout)
        err_shown = shows_replaced(replaced_at(stderr), err_chars)
        bytes_shown = out_at is not None or err_shown
        stdout, stderr = visible_surrogates([stdout, stderr])

        response: dict[str, Any] = {
            "exit_code": proc.returncode,
            "stdout": stdout,
            "stderr": _truncate(stderr, err_chars),
            "elapsed_seconds": round(elapsed, 2),
            "command": cmd_list,
            "stdout_total_bytes": out_bytes,
            # the bytes the tool wrote, whether or not they're saved
            "output_sha256": out_sha,
            # cut by a stop (the output limit, or a kept output's disk floor or
            # saved-output cap): the hash covers only what was kept
            "output_sha256_scope": "prefix" if truncated else "full",
        }
        hidden = sum(p.hidden for p in (out_pipe, err_pipe) if isinstance(p, _HideKeys))
        if hidden:
            response["recovery_keys_hidden"] = hidden
        if len(stdout_raw) < out_bytes:  # the head held, of a longer file
            response["held_bytes"] = len(stdout_raw)
            # the raw bytes after its last line end (a line cut at its end)
            response["held_tail_bytes"] = len(stdout_raw) - stdout_raw.rfind(b"\n") - 1
        if truncated:  # the capture was cut; cut_reason says why
            response["truncated"] = True
            response["cut_reason"] = cut or "output limit"
        if bytes_shown:
            response["note"] = NOTE
            # for a reply that shows less of stdout (a parsed head's whole lines)
            response["_replaced"] = {"stdout_at": out_at, "stderr": err_shown}
        if sink and sink.stopped:  # its file stopped growing
            if killed:  # and this server ended the run: else its exit code stands
                response["stopped"] = sink.stopped
            if sink.stopped == "saved limit":
                response["saved_limit"] = config.max_saved_bytes
            elif sink.stopped == "disk floor":
                response["disk_floor"] = config.disk_floor_bytes
        elif killed:  # the process didn't end on its own: this server stopped it
            response["stopped"] = "output limit"
            response["output_limit"] = max_bytes
        if sink and sink.error:
            response["write_error"] = sink.error
        if sink and sink.unsynced:  # no sha256 of it can be claimed
            response["file_unverified"] = True
        if timed_out:
            response["timed_out"] = True
            response["stopped"] = "timeout"
        if ended_alone and (
            why := _killed(name or cmd_list[0], proc.returncode, oom_kills)
        ):
            response["kill_cause"] = why

        if had_case and not os.path.isfile(case_file):
            logger.warning("Case %s moved away during the run: not kept", case_dir)
        elif out_dir and ((sink and sink.made) or stderr_raw):
            folder = out_dir
            if case_dir and op_id and not save_dir:  # each operation's own folder
                response["op_id"] = op_id()
                folder = out_dir / response["op_id"]
                if sink and sink.made:
                    try:  # renamed on the same filesystem, not copied
                        folder.mkdir(exist_ok=True)
                        os.rename(sink.path, folder / sink.path.name)
                        sink.path = folder / sink.path.name
                    except OSError as e:
                        logger.warning("Failed to move %s: %s", sink.path, e)
            if sink and sink.made:
                response["output_file"] = str(sink.path)
            _save_output(
                cmd_list, b"", stderr_raw, str(folder), response, case_dir, prefix
            )

        if timed_out:  # raised after the save: the partial output is kept
            raise ExecutionTimeoutError(
                f"Command timed out after {timeout}s: {' '.join(cmd_list)}",
                result=response,
            )
        return response

    except subprocess.TimeoutExpired as exc:
        raise ExecutionTimeoutError(
            f"Command timed out after {timeout}s: {' '.join(cmd_list)}"
        ) from exc
    except FileNotFoundError as exc:
        raise ExecutionError(f"Binary not found: {cmd_list[0]}") from exc
    except PermissionError as exc:
        raise ExecutionError(f"Permission denied: {cmd_list[0]}") from exc
    except OSError as e:
        raise ExecutionError(f"OS error executing {cmd_list[0]}: {e}") from e
    finally:
        if sink:
            sink.close()


_REPLACED = re.compile("[\udc80-\udcff]")  # a byte that isn't UTF-8, as decoded here


def replaced_at(text: str) -> int | None:
    """Where the first byte of text that isn't UTF-8 begins in its shown form
    (\\udcxx), or None. Each character before it is one wide there too, so it
    is its index here."""
    found = _REPLACED.search(text)
    return found.start() if found else None


def shows_replaced(at: int | None, width: int) -> bool:
    """The one rule for the note: the first `width` characters of a shown text
    show a byte that isn't UTF-8 when its \\udcxx text begins inside them, the
    cut splitting it or not."""
    return at is not None and at < width


def _truncate(text: str, max_chars: int) -> str:
    """Truncate text to max_chars."""
    if len(text) <= max_chars:
        return text
    return text[:max_chars] + f"\n... [truncated at {max_chars} chars]"


def _prefix(cmd_list: list[str]) -> str:
    """A saved output's file-name prefix: unique, and created exclusively, so a
    saved output is never replaced and its recorded hash always describes it."""
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    safe_cmd = "".join(c if c.isalnum() or c in "-_" else "_" for c in cmd_list[0])[:40]
    return f"{ts}_{safe_cmd}_{uuid.uuid4().hex[:8]}"


def _output_dir(save_dir: str, case_dir: str | None) -> Path | None:
    """The folder an output is saved to, resolved (None when it can't be).

    Raises ExecutionError for a system directory, or for a folder outside the
    case. `case_dir`: the operation's case ("" for none; None: resolved now).
    """
    try:
        out_dir = Path(save_dir).resolve()
    except OSError as e:
        logger.warning("Cannot resolve save_dir path %s: %s", save_dir, e)
        return None

    # Block writes to system directories
    _blocked_prefixes = (
        "/etc",
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/boot",
        "/proc",
        "/sys",
        "/dev",
    )
    if any(
        str(out_dir) == p or str(out_dir).startswith(p + "/") for p in _blocked_prefixes
    ):
        raise ExecutionError(f"Refusing to write output to system directory: {out_dir}")

    # When case dir is known, restrict save_dir to within the case directory
    if case_dir is None:
        case_dir = resolve_case_dir()
    if case_dir:
        try:
            case_resolved = Path(case_dir).resolve()
            out_dir.relative_to(case_resolved)
        except ValueError as exc:
            raise ExecutionError(
                f"save_dir '{out_dir}' is outside the case directory '{case_resolved}'"
            ) from exc
    return out_dir


def _save_output(
    cmd_list: list[str],
    stdout: bytes,
    stderr: bytes,
    save_dir: str | None,
    response: dict,
    case_dir: str | None = None,
    prefix: str = "",
) -> None:
    """Save stdout/stderr, as the bytes the tool wrote, with their SHA-256.
    `case_dir`: the operation's case, as resolved for it ("" for none).
    `prefix`: the files' name prefix (a new one when not given)."""
    if not save_dir:
        return

    out_dir = _output_dir(save_dir, case_dir)
    if out_dir is None:
        return

    try:
        out_dir.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        logger.warning("Cannot create output directory %s: %s", out_dir, e)
        return

    prefix = prefix or _prefix(cmd_list)

    if stdout:
        try:
            stdout_path = out_dir / f"{prefix}_stdout.txt"
            with open(stdout_path, "xb", opener=open_case_file) as f:
                f.write(stdout)
                f.flush()
                os.fsync(f.fileno())
            response["output_file"] = str(stdout_path)
            response["output_sha256"] = hashlib.sha256(stdout).hexdigest()
        except OSError as e:
            logger.warning("Failed to save stdout to %s: %s", stdout_path, e)

    if stderr:
        try:
            stderr_path = out_dir / f"{prefix}_stderr.txt"
            with open(stderr_path, "xb", opener=open_case_file) as f:
                f.write(stderr)
                f.flush()
                os.fsync(f.fileno())
            response["stderr_file"] = str(stderr_path)
            response["stderr_sha256"] = hashlib.sha256(stderr).hexdigest()
        except OSError as e:
            logger.warning("Failed to save stderr to %s: %s", stderr_path, e)
