"""Whether a background hash job that has not closed can still close.

A job runs as a thread of the process that started it. When it starts, its
`hash_started` entry records that process: its pid, its start time
(/proc/<pid>/stat field 22), the host name and the boot id. A job with no
closing entry is then:

- "running": the same host and boot, and that pid still runs with that start
  time;
- "ended": the same host, and another boot, or that pid is gone or started at
  another time (the process that would close it is gone);
- "undecided": another host (a case copied or opened elsewhere), or anything
  missing to judge by: never "ended" on a guess.
"""

from __future__ import annotations

import errno
import io
import json
import os
import socket
import subprocess
import threading
import time
from pathlib import Path

import pytest
from sift_common import file_identity as fi

BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
OTHER_BOOT = "00000000-0000-0000-0000-000000000000"

pytestmark = pytest.mark.skipif(
    not BOOT_ID.exists(), reason="needs Linux /proc (boot id, process start time)"
)


@pytest.fixture
def case(tmp_path, monkeypatch):
    for var in ("VHIR_CASE_DIR", "VHIR_AUDIT_DIR", "VHIR_ACTIVE_CASE"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("VHIR_EXAMINER", "tester")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    d = tmp_path / "case"
    (d / "audit").mkdir(parents=True)
    return d


def _start_time(pid) -> str:
    """Field 22 of /proc/<pid>/stat: fields after the ")" that ends the
    command name start at field 3."""
    raw = Path(f"/proc/{pid}/stat").read_bytes()
    return raw.rsplit(b")", 1)[-1].split()[19].decode()


def _boot() -> str:
    return BOOT_ID.read_text().strip()


def _entries(case):
    log = case / "audit" / "file-identity.jsonl"
    if not log.exists():
        return []
    return [json.loads(x) for x in log.read_text().splitlines()]


def _started(case, job_id, **row):
    """A `hash_started` entry for `job_id`, by default for this process."""
    pid = os.getpid()
    entry = {
        "tool": "hash_started",
        "job_id": job_id,
        "pid": pid,
        "proc_start": _start_time(pid),
        "host": socket.gethostname(),
        "boot_id": _boot(),
        **row,
    }
    with open(case / "audit" / "file-identity.jsonl", "a") as f:
        f.write(json.dumps(entry) + "\n")


def _closing(case, job_id, timeout=30.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for e in _entries(case):
            if e.get("job_id") == job_id and e.get("tool") != "hash_started":
                return e
        time.sleep(0.05)
    raise AssertionError(f"{job_id} never closed")


def _held(monkeypatch):
    """The job waits for the returned Event before it hashes."""
    go, real = threading.Event(), fi.hash_file
    monkeypatch.setattr(fi, "hash_file", lambda p: go.wait(10) and real(p))
    return go


def _dead_pid():
    """A pid and its start time, of a process that has exited and been reaped."""
    p = subprocess.Popen(["sleep", "30"])
    start = _start_time(p.pid)
    p.kill()
    p.wait()
    return p.pid, start


def _state(case, job):
    return fi.hash_job_states(case, [job])[job]


def test_a_started_job_records_the_process_that_runs_it(case, monkeypatch):
    go = _held(monkeypatch)
    f = case / "big.raw"
    f.write_bytes(b"b" * 400)
    p = fi.hash_for_call(f, case_dir=case, requested_by="t", inline_limit=10)
    try:
        (row,) = [e for e in _entries(case) if e.get("tool") == "hash_started"]
        assert (row["job_id"], row["requested_by"]) == (p.job_id, "t")
        assert row["pid"] == os.getpid()
        assert row["proc_start"] == _start_time(os.getpid())
        assert row["host"] == socket.gethostname()
        assert row["boot_id"] == _boot()
        assert _state(case, p.job_id) == "running"
    finally:
        go.set()
    assert _closing(case, p.job_id)["tool"] == "hash_complete"


def test_a_list_job_records_its_start_too(case, monkeypatch):
    go = _held(monkeypatch)
    files = [case / f"{n}.bin" for n in range(3)]
    for f in files:
        f.write_bytes(b"c" * 400)
    b = fi.hash_files_for_call(files, case_dir=case, requested_by="t", inline_limit=10)
    try:
        (row,) = [e for e in _entries(case) if e.get("tool") == "hash_started"]
        assert (row["job_id"], row["pid"]) == (b.job_id, os.getpid())
    finally:
        go.set()
    _closing(case, b.job_id)


def test_a_start_entry_is_no_result(case, monkeypatch):
    """Readers of results take only closing entries: a started job has its
    start entry in the log, and its file still has no hash."""
    go = _held(monkeypatch)
    f = case / "big.raw"
    f.write_bytes(b"d" * 400)
    p = fi.hash_for_call(f, case_dir=case, requested_by="t", inline_limit=10)
    try:
        (row,) = [e for e in _entries(case) if e.get("job_id") == p.job_id]
        assert row["tool"] == "hash_started", row
        assert fi.completed_hashes(case, [f]) == {}
    finally:
        go.set()
    _closing(case, p.job_id)


def test_a_job_whose_process_is_gone_on_this_boot_has_ended(case):
    pid, start = _dead_pid()
    _started(case, "hash-00000000000000a1", pid=pid, proc_start=start)
    assert _state(case, "hash-00000000000000a1") == "ended"


def test_a_pid_now_held_by_another_process_has_ended(case):
    """The pid runs, but started at another time: the job's process is gone
    and its pid was used again."""
    _started(case, "hash-00000000000000a2", proc_start="1")
    assert _state(case, "hash-00000000000000a2") == "ended"


def test_a_job_from_another_boot_has_ended(case):
    _started(case, "hash-00000000000000a3", boot_id=OTHER_BOOT)
    assert _state(case, "hash-00000000000000a3") == "ended"


def test_a_job_whose_process_still_runs_is_running(case):
    _started(case, "hash-00000000000000a4")
    assert _state(case, "hash-00000000000000a4") == "running"


def test_a_job_on_another_host_is_undecided_whatever_its_boot(case):
    pid, start = _dead_pid()
    _started(
        case,
        "hash-00000000000000a5",
        host="another-host",
        boot_id=OTHER_BOOT,
        pid=pid,
        proc_start=start,
    )
    assert _state(case, "hash-00000000000000a5") == "undecided"


def test_a_job_with_no_start_entry_is_undecided(case):
    """A job started before its start was recorded, or a log that lost it."""
    assert _state(case, "hash-00000000000000a6") == "undecided"
    (case / "audit" / "file-identity.jsonl").write_text("not json\n")
    assert _state(case, "hash-00000000000000a6") == "undecided"


@pytest.mark.parametrize(
    "row",
    [
        {"host": ""},
        {"boot_id": ""},
        {"proc_start": ""},
        {"pid": 0},
        {"pid": -1},
        {"pid": True},
        {"pid": "1"},
    ],
)
def test_a_start_entry_missing_what_it_is_judged_by_is_undecided(case, row):
    _started(case, "hash-00000000000000a7", **row)
    assert _state(case, "hash-00000000000000a7") == "undecided"


def test_each_job_asked_for_gets_its_own_state(case):
    ended, running, unknown = (f"hash-00000000000000b{n}" for n in (1, 2, 3))
    pid, start = _dead_pid()
    _started(case, ended, pid=pid, proc_start=start)
    _started(case, running)
    got = fi.hash_job_states(case, [ended, running, unknown])
    assert got == {ended: "ended", running: "running", unknown: "undecided"}


def test_no_case_log_leaves_every_job_undecided(tmp_path):
    assert _state(tmp_path / "nowhere", "hash-00000000000000c1") == "undecided"


def _stat_reads(monkeypatch, pid, *, fails=None, line=b""):
    """Reading /proc/<pid>/stat fails with errno `fails`, or gives `line`."""
    real, stat_path = open, f"/proc/{pid}/stat"

    def reading(path, *args, **kwargs):
        if str(path) != stat_path:
            return real(path, *args, **kwargs)
        if fails is not None:
            raise OSError(fails, os.strerror(fails), stat_path)
        return io.BytesIO(line)

    monkeypatch.setattr(fi, "open", reading, raising=False)


@pytest.mark.parametrize("fails", [errno.EACCES, errno.EPERM, errno.EIO])
def test_a_process_that_cannot_be_read_is_undecided_never_ended(
    case, monkeypatch, fails
):
    """Only "no such process" means gone: a stat file this reader may not
    read says nothing about whether the job's process runs."""
    _started(case, "hash-00000000000000d1")
    _stat_reads(monkeypatch, os.getpid(), fails=fails)
    assert _state(case, "hash-00000000000000d1") == "undecided"


@pytest.mark.parametrize("fails", [errno.ENOENT, errno.ESRCH])
def test_control_no_such_process_has_ended(case, monkeypatch, fails):
    _started(case, "hash-00000000000000d2")
    _stat_reads(monkeypatch, os.getpid(), fails=fails)
    assert _state(case, "hash-00000000000000d2") == "ended"


@pytest.mark.parametrize("line", [b"", b"4242 (sh) S 1 2 3", b"4242 (sh"])
def test_a_short_stat_line_is_undecided(case, monkeypatch, line):
    _started(case, "hash-00000000000000d3")
    _stat_reads(monkeypatch, os.getpid(), line=line)
    assert _state(case, "hash-00000000000000d3") == "undecided"


@pytest.mark.parametrize("state", [b"Z", b"X"])
def test_control_a_zombie_runner_has_ended(case, monkeypatch, state):
    _started(case, "hash-00000000000000d4")
    rest = b" ".join(b"0" for _ in range(40))
    _stat_reads(monkeypatch, os.getpid(), line=b"4242 (sh) " + state + b" " + rest)
    assert _state(case, "hash-00000000000000d4") == "ended"


def test_jobs_given_as_an_iterator_each_get_a_state(case):
    _started(case, "hash-00000000000000d5")
    got = fi.hash_job_states(case, iter(["hash-00000000000000d5"]))
    assert got == {"hash-00000000000000d5": "running"}
