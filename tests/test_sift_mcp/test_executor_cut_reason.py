"""A kept output cut short says why, in the reply and in the audit entry.

A cut is any reason the kept file holds less than the tool wrote: a write
error, the saved-output cap, the disk floor. `cut_reason` names it whenever
the hash's scope is "prefix"; `stopped` is only for a run this server ended,
so a tool that exits on its own after its kept output was cut keeps its own
exit code. An fsync or close failure alone is not a cut and never an
execution error: every byte was written, the write to disk wasn't confirmed,
and output_sha256 is the full stream's hash, not the file's. A parsed reply
built from the head of a longer file says its totals cover the head, holds no
row cut at the head's end, and says how many bytes of that row it left out.
"""

from __future__ import annotations

import errno
import hashlib
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest
from sift_mcp import executor
from sift_mcp.catalog import ToolDefinition
from sift_mcp.tools import generic

from .test_run_command_record import case, run  # noqa: F401  (fixture)


def _blob(case: Path, size: int) -> tuple[Path, bytes]:
    src = case / "evidence" / f"blob{size}.bin"
    data = (hashlib.sha256(b"seed").digest() * (size // 32 + 1))[:size]
    src.write_bytes(data)
    return src, data


def _is_kept_stdout(fd: int) -> bool:
    return os.readlink(f"/proc/self/fd/{fd}").endswith("_stdout.txt")


class _CloseFails:
    """The kept stdout's file, whose close raises after closing it."""

    def __init__(self, f):
        self._f = f

    def __getattr__(self, name):
        return getattr(self._f, name)

    def close(self):
        self._f.close()
        raise OSError(errno.EIO, os.strerror(errno.EIO))


def _close_fails(monkeypatch) -> None:
    """The kept stdout's close fails. It wraps the open the executor has now,
    so it stacks on a kept file whose writes fail."""
    prior = getattr(executor, "open", open)

    def fake_open(path, mode="r", *a, **kw):
        f = prior(path, mode, *a, **kw)
        if mode == "xb" and str(path).endswith("_stdout.txt"):
            return _CloseFails(f)
        return f

    monkeypatch.setattr(executor, "open", fake_open, raising=False)


@pytest.mark.parametrize("step", ["fsync", "close"])
def test_a_failed_fsync_or_close_is_not_a_cut_and_names_its_error(
    case, monkeypatch, step
):
    _sync_fails(monkeypatch, step)
    src, _ = _blob(case, 4096)
    resp, entry = run(case, ["cat", str(src)])
    summary = entry["result_summary"]
    we = resp.get("write_error") or ""
    text = resp.get("error") or ""
    got = {
        "completed": resp.get("success") is True,
        "exit code is the tool's": resp.get("metadata", {}).get("exit_code") == 0,
        "not stopped": "stopped" not in resp,
        "scope full": resp.get("output_sha256_scope") == "full",
        "no cut_reason": "cut_reason" not in resp and "truncated" not in resp,
        "write_error names the step": we.startswith(f"{step}: "),
        "write_error has the text": "Input/output error" in we,
        "the text names the error": f"wasn't confirmed ({we})" in text,
        "audit no cut_reason": "cut_reason" not in summary,
        "audit write_error": summary.get("write_error") == we,
        "audit scope full": summary.get("output_sha256_scope") == "full",
    }
    bad = [k for k, ok in got.items() if not ok]
    assert bad == [], (bad, resp, summary)


def _exits_before_read(monkeypatch, src: Path) -> list[str]:
    """The order is forced, not raced: the kept output's reader starts only
    once the tool reading src has written it all (it fits the pipe) and
    exited, so any cut comes after the tool's own end. Returns the order."""
    order, exited = [], threading.Event()

    class Tool(subprocess.Popen):
        def wait(self, timeout=None):
            if str(src) not in self.args:
                return super().wait(timeout)
            rc = super().wait(30)  # its own end, never the poll's
            if not exited.is_set():
                order.append("exited")
                exited.set()
            return rc

    real_stream = executor._stream_pipe

    def stream_after_exit(pipe, sink):
        exited.wait(30)
        order.append("read")
        real_stream(pipe, sink)

    monkeypatch.setattr(executor.subprocess, "Popen", Tool)
    monkeypatch.setattr(executor, "_stream_pipe", stream_after_exit)
    return order


def test_a_tool_that_exits_on_its_own_after_a_cut_keeps_its_exit_code(
    case, monkeypatch
):
    monkeypatch.setenv("SIFT_MAX_SAVED", "1000")
    src, data = _blob(case, 3000)
    order = _exits_before_read(monkeypatch, src)
    resp, entry = run(case, ["cat", str(src)])
    summary = entry["result_summary"]
    kept = Path(resp["full_output_path"]).read_bytes()
    err = resp.get("error") or ""
    got = {
        "the tool ended before its output was read": order == ["exited", "read"],
        "completed": resp.get("success") is True,
        "exit code is the tool's": resp.get("metadata", {}).get("exit_code") == 0,
        "not stopped": "stopped" not in resp,
        "kept the cap's bytes": kept == data[:1000],
        "scope prefix": resp.get("output_sha256_scope") == "prefix",
        "cut_reason": resp.get("cut_reason") == "saved limit",
        "error says whose exit code": "the exit code is the tool's" in err,
        "audit cut_reason": summary.get("cut_reason") == "saved limit",
        "audit not stopped": "stopped" not in summary,
    }
    bad = [k for k, ok in got.items() if not ok]
    assert bad == [], (bad, resp, summary)


def test_totals_parsed_from_the_head_say_so_and_hold_no_cut_row(case, monkeypatch):
    held = 4096
    monkeypatch.setenv("SIFT_MAX_OUTPUT", str(held))
    monkeypatch.setenv("SIFT_RESPONSE_BUDGET", "8192")
    text = "Name,Value\n" + "".join(f"item{i},{i}\n" for i in range(3000))
    assert text[held - 1] != "\n"  # a row crosses the head's end
    whole = text[:held].count("\n") - 1  # rows wholly in the head
    left_out = held - text[:held].rindex("\n") - 1  # the cut row's bytes
    src = case / "evidence" / "rows.csv"
    src.write_text(text)
    td = ToolDefinition(name="cat", binary="cat", category="test", output_format="csv")
    monkeypatch.setattr(generic, "get_tool_def", lambda b: td)
    out = generic.run_command(["cat", str(src)], cwd=str(case), case_dir=str(case))
    assert out.get("held_bytes") == held, out.get("held_bytes")
    p = out["_parsed"]
    note = p.get("head_cut_note") or ""
    got = {
        "totals_scope": p.get("totals_scope") == "head",
        "no cut row": all(r["Value"] == r["Name"][4:] for r in p["rows"]),
        "total_rows": p.get("total_rows") == whole,
        "the cut row's bytes": p.get("head_cut_bytes") == left_out,
        "the note says so": f"its {left_out} bytes were left out" in note,
    }
    bad = [k for k, ok in got.items() if not ok]
    assert bad == [], (bad, p.get("totals_scope"), p.get("total_rows"), whole)


def _fsync_fails(monkeypatch, keep: int | None = None) -> None:
    """The kept stdout's fsync fails; with keep, the file is first cut to
    that many bytes, so it no longer holds what was hashed."""
    real = os.fsync

    def fsync(fd):
        if _is_kept_stdout(fd):
            if keep is not None:
                os.ftruncate(fd, keep)
            raise OSError(errno.EIO, os.strerror(errno.EIO))
        real(fd)

    monkeypatch.setattr(os, "fsync", fsync)


def _sync_fails(monkeypatch, step: str) -> None:
    """The kept stdout's fsync, or its close, fails."""
    if step == "fsync":
        _fsync_fails(monkeypatch)
    else:
        _close_fails(monkeypatch)


@pytest.mark.parametrize("step", ["fsync", "close"])
def test_a_failed_sync_after_the_output_limit_keeps_the_limit_and_the_error(
    tmp_path, monkeypatch, step
):
    monkeypatch.setenv("SIFT_MAX_OUTPUT", "2000")
    _sync_fails(monkeypatch, step)
    r = executor.execute(
        ["sh", "-c", "echo kept; exec yes >&2"],
        save_output=True,
        save_dir=str(tmp_path / "out"),
        case_dir="",
    )
    got = {
        "stopped at the limit": r.get("stopped") == "output limit",
        "output_limit": r.get("output_limit") == 2000,
        "cut_reason": r.get("cut_reason") == "output limit",
        "write_error": (r.get("write_error") or "").startswith(f"{step}: "),
        "file unverified": r.get("file_unverified") is True,
    }
    bad = [k for k, ok in got.items() if not ok]
    assert bad == [], (bad, r)


def test_a_file_that_failed_to_sync_has_no_sha256_claimed_for_it(case, monkeypatch):
    _fsync_fails(monkeypatch, keep=100)
    src, _ = _blob(case, 4096)
    resp, entry = run(case, ["cat", str(src)])
    summary = entry["result_summary"]
    kept = Path(resp["full_output_path"]).read_bytes()
    err = resp.get("error") or ""
    got = {
        "the file differs from the hash": (
            hashlib.sha256(kept).hexdigest() != resp.get("output_sha256")
        ),
        "no full_output_sha256": "full_output_sha256" not in resp,
        "reply marks it unverified": resp.get("file_unverified") is True,
        "audit marks it unverified": summary.get("file_unverified") is True,
        "no claim the sha256 covers it": "sha256 covers" not in err,
        "the text says unverified": "unverified" in err,
        # every byte was written: only the sync failed, so not a cut
        "not a cut": "cut_reason" not in resp and "truncated" not in resp,
        "scope full": resp.get("output_sha256_scope") == "full",
        "no prefix": "prefix" not in err,
        "never couldn't be written": "couldn't be written" not in err,
        "every byte written": "every byte cat wrote was written to its file" in err,
        "unconfirmed, with the error": (
            f"the write to disk wasn't confirmed ({resp.get('write_error')})" in err
            and "fsync: " in err
        ),
        "the sha256 is the stream's": (
            "output_sha256 is the hash of the full stream" in err
            and "not of the file on disk" in err
        ),
        "the exit code is the tool's": "the exit code is the tool's" in err,
    }
    bad = [k for k, ok in got.items() if not ok]
    assert bad == [], (bad, resp, summary)


@pytest.mark.parametrize("step", ["fsync", "close"])
def test_a_timeout_with_a_failed_sync_names_the_write_error(case, monkeypatch, step):
    _sync_fails(monkeypatch, step)
    # a script file: run_command refuses ";" in an argument
    script = case / "evidence" / "slow.py"
    script.write_text(
        "import sys, time\nsys.stdout.write('kept\\n')\nsys.stdout.flush()\n"
        "time.sleep(60)\n"
    )
    resp, entry = run(case, [sys.executable, str(script)], timeout=3)
    err = resp.get("error") or ""
    we = resp.get("write_error") or ""
    got = {
        "timed out": resp.get("timed_out") is True,
        "stopped by the timeout": resp.get("stopped") == "timeout",
        # a failed sync alone is no cut, after a timeout too
        "scope full": resp.get("output_sha256_scope") == "full",
        "file unverified": resp.get("file_unverified") is True,
        "no full_output_sha256": "full_output_sha256" not in resp,
        "write_error is the failed step's": we.startswith(f"{step}: "),
        "the text names the write error": bool(we) and we in err,
        "no prefix": "prefix" not in err,
        "audit write_error": entry["result_summary"].get("write_error") == we,
    }
    bad = [k for k, ok in got.items() if not ok]
    assert bad == [], (bad, resp)


class _WriteFails:
    """The kept stdout's file: its first write takes 100 bytes (with first,
    it raises too), the next raises the given errno."""

    def __init__(self, f, err: int, first: bool = False):
        self._f, self._err, self._first, self._writes = f, err, first, 0

    def __getattr__(self, name):
        return getattr(self._f, name)

    def write(self, b):
        self._writes += 1
        if self._first or self._writes > 1:
            raise OSError(self._err, os.strerror(self._err))
        return self._f.write(b[:100])


def _kept_writes_fail(monkeypatch, err: int, first: bool = False) -> None:
    real_open = open

    def fake_open(path, mode="r", *a, **kw):
        f = real_open(path, mode, *a, **kw)
        if mode == "xb" and str(path).endswith("_stdout.txt"):
            return _WriteFails(f, err, first)
        return f

    monkeypatch.setattr(executor, "open", fake_open, raising=False)


@pytest.mark.parametrize("step", ["fsync", "close"])
@pytest.mark.parametrize(
    "cut, says",
    [
        ("saved limit", "cut at the saved-output cap"),
        ("disk floor", "fell below the floor"),  # ENOSPC on a write
        ("write error", "because it couldn't be written"),
    ],
)
def test_a_cut_then_a_failed_sync_names_both_when_the_tool_ends_on_its_own(
    case, monkeypatch, cut, says, step
):
    src, _ = _blob(case, 3000)
    if cut == "saved limit":
        monkeypatch.setenv("SIFT_MAX_SAVED", "1000")
    else:
        _kept_writes_fail(
            monkeypatch, errno.ENOSPC if cut == "disk floor" else errno.EIO
        )
    _sync_fails(monkeypatch, step)  # after the failing writes: close stacks on them
    order = _exits_before_read(monkeypatch, src)
    resp, entry = run(case, ["cat", str(src)])
    text = resp.get("error") or ""
    we = resp.get("write_error") or ""
    got = {
        "the tool ended before its output was read": order == ["exited", "read"],
        "not stopped": "stopped" not in resp,
        "cut_reason": resp.get("cut_reason") == cut,
        "file unverified": resp.get("file_unverified") is True,
        "write_error has the failed step's": f"{step}: " in we,
        "the text names the cut": says in text,
        "the text names the write error": bool(we) and we in text,
        "the exit code is the tool's": "the exit code is the tool's" in text,
        "audit write_error": entry["result_summary"].get("write_error") == we,
    }
    bad = [k for k, ok in got.items() if not ok]
    assert bad == [], (bad, resp)


def test_a_timeout_then_a_write_error_names_the_write_error(case, monkeypatch):
    """The order is forced, not raced: the kept output's reader starts only
    once the timeout's kill has ended the tool, so the poll sees the timeout,
    never the sink's stop. The file's first write then fails: the run is
    stopped by the timeout, cut by the write error, and the text names both."""
    _kept_writes_fail(monkeypatch, errno.EIO, first=True)
    # a script file: run_command refuses ";" in an argument
    script = case / "evidence" / "slow.py"
    script.write_text(
        "import sys, time\nsys.stdout.write('kept\\n')\nsys.stdout.flush()\n"
        "time.sleep(60)\n"
    )
    order, ended = [], threading.Event()

    class Tool(subprocess.Popen):
        def kill(self):
            if str(script) in self.args:
                order.append("killed")
            super().kill()

        def wait(self, timeout=None):
            rc = super().wait(timeout)  # raises TimeoutExpired until it ends
            if str(script) in self.args and order == ["killed"]:
                order.append("ended")
                ended.set()
            return rc

    real_stream = executor._stream_pipe

    def stream_after_kill(pipe, sink):
        ended.wait(30)
        order.append("read")
        real_stream(pipe, sink)

    monkeypatch.setattr(executor.subprocess, "Popen", Tool)
    monkeypatch.setattr(executor, "_stream_pipe", stream_after_kill)
    resp, entry = run(case, [sys.executable, str(script)], timeout=3)
    summary = entry["result_summary"]
    text = resp.get("error") or ""
    we = resp.get("write_error") or ""
    got = {
        "killed and ended before its output was read": (
            order == ["killed", "ended", "read"]
        ),
        "timed out": resp.get("timed_out") is True,
        "stopped by the timeout": resp.get("stopped") == "timeout",
        "cut_reason": resp.get("cut_reason") == "write error",
        "scope prefix": resp.get("output_sha256_scope") == "prefix",
        "write_error is the write's": "Input/output error" in we,
        "the text names the timeout": "timed out after" in text,
        "the text names the write error": bool(we) and we in text,
        "audit cut_reason": summary.get("cut_reason") == "write error",
        "audit write_error": summary.get("write_error") == we,
    }
    bad = [k for k, ok in got.items() if not ok]
    assert bad == [], (bad, resp, summary)


def _parse_head(case, monkeypatch, data: bytes, fmt: str) -> dict:
    monkeypatch.setenv("SIFT_MAX_OUTPUT", "4096")
    monkeypatch.setenv("SIFT_RESPONSE_BUDGET", "8192")
    src = case / "evidence" / "rows.out"
    src.write_bytes(data)
    td = ToolDefinition(name="cat", binary="cat", category="test", output_format=fmt)
    monkeypatch.setattr(generic, "get_tool_def", lambda b: td)
    out = generic.run_command(["cat", str(src)], cwd=str(case), case_dir=str(case))
    assert out.get("held_bytes") == 4096, out.get("held_bytes")
    return out["_parsed"]


def _rows(a: int, b: int) -> bytes:
    return b"".join(b"item%d,%d\n" % (i, i) for i in range(a, b))


def test_the_left_out_bytes_are_the_raw_bytes(case, monkeypatch):
    head = b"Name,Value\n" + _rows(0, 300)
    # the head ends on the first byte of a two-byte character
    line = b"tail," + b"a" * (4096 - 1 - len(head) - 5) + "é".encode() * 10 + b"\n"
    data = head + line + _rows(300, 3000)
    assert data[4095:4096] == b"\xc3"
    left_out = 4096 - len(head)
    p = _parse_head(case, monkeypatch, data, "csv")
    note = p.get("head_cut_note") or ""
    assert (p.get("head_cut_bytes"), f"its {left_out} bytes" in note) == (
        left_out,
        True,
    ), note


@pytest.mark.parametrize("where", ["no line end", "inside a quoted field"])
def test_a_head_whose_last_record_may_be_cut_says_so(case, monkeypatch, where):
    if where == "no line end":
        data, fmt = b"x" * 20000, "text"
    else:  # the head's last line end falls inside a quoted field
        data = (
            b"Name,Value\n"
            + _rows(0, 200)
            + b'itemq,"first line\n'
            + b"more\n" * 400
            + b'end"\n'
            + _rows(200, 1000)
        )
        fmt = "csv"
        assert data[:4096].count(b'"') == 1
    p = _parse_head(case, monkeypatch, data, fmt)
    note = p.get("head_cut_note") or ""
    assert "the last record may be incomplete" in note, (note, p.get("totals_scope"))
