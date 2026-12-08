"""Both writers record the saved file's size (size_bytes) with its sha256.
list_reports compares sizes first: a file whose size is no recorded size is
"changed since it was saved" with nothing read. A record from before sizes
were recorded (a sha256, no size) is hashed only up to a named cap; a larger
file is not read, and its note says so. A file that changes while it is
hashed is never "unchanged". Read bytes are counted at the hash. All values
are synthetic."""

from __future__ import annotations

import hashlib
import json
import os
from types import SimpleNamespace

import pytest

from .test_report_grounded import _finding, _ioc, _saved, make  # noqa: F401
from .test_report_saved_states import BODY, CHANGED, UNCHANGED, _append, _labels

GIB = 1 << 30
CAP = 256 << 20  # 256 MiB, report_mcp.server._UNSIZED_READ_CAP
OVER_CAP = (
    "larger than 256 MiB; its size wasn't recorded when saved, so it wasn't read."
    " Save it again to record it."
)


def _entry(filename: str, sha: str, size: int | None = None) -> dict:
    summary = {"status": "saved", "filename": filename, "sha256": sha}
    if size is not None:
        summary["size_bytes"] = size
    return {"ts": "2026-12-02T00:00:00+00:00", "tool": "save_report",
            "params": {"filename": filename}, "result_summary": summary}  # fmt: skip


def _sparse(case, name: str, size: int) -> None:
    (case / "reports").mkdir(exist_ok=True)
    with (case / "reports" / name).open("wb") as f:
        f.truncate(size)


@pytest.fixture
def counted(monkeypatch):
    """report_mcp.server's hashlib, with each sha256 counting the bytes it is
    given; returns the count, a one-item list."""
    import report_mcp.server as rs

    read = [0]

    class Counting:
        def __init__(self, data=b""):
            self._h = hashlib.sha256()
            self.update(data)

        def update(self, data):
            read[0] += len(data)
            self._h.update(data)

        def hexdigest(self):
            return self._h.hexdigest()

    monkeypatch.setattr(rs, "hashlib", SimpleNamespace(sha256=Counting))
    return read


# both writers record the size of the file written
def test_z1_save_report_records_the_size_of_the_file_written(make):  # noqa: F811
    rs, case, tool = make(findings=[_finding("F-tester-001")])
    _saved(tool["save_report"](filename="r.md", content=BODY, profile="full"), case)
    (entry,) = [
        json.loads(x)
        for x in (case / "audit" / "report-mcp.jsonl").read_text().splitlines()
    ]
    size = (case / "reports" / "r.md").stat().st_size
    assert entry["result_summary"]["size_bytes"] == size
    assert _labels(tool) == {"r.md": UNCHANGED}


# A 1 GiB sparse file under a saved report's name is changed, read 0
def test_z2_a_file_of_another_size_is_changed_with_nothing_read(make, counted):  # noqa: F811
    rs, case, tool = make()
    _sparse(case, "r.md", GIB)
    _append(case, "report-mcp.jsonl", _entry("r.md", "a" * 64, 1000))
    assert _labels(tool) == {"r.md": CHANGED}
    assert counted[0] == 0


# The recorded size with other bytes is read and changed
def test_z3_the_recorded_size_with_other_bytes_is_changed(make, counted):  # noqa: F811
    rs, case, tool = make()
    (case / "reports").mkdir()
    (case / "reports" / "r.md").write_bytes(b"after\n")
    _append(case, "report-mcp.jsonl", _entry("r.md", "b" * 64, 6))
    assert _labels(tool) == {"r.md": CHANGED}
    assert counted[0] == 6


# An old record (no size) and a file over the cap: not read, and the note
# says why
def test_z4_an_old_record_over_the_cap_is_not_read(make, counted):  # noqa: F811
    rs, case, tool = make()
    assert rs._UNSIZED_READ_CAP == CAP
    _sparse(case, "r.md", CAP + 1)
    _append(case, "report-mcp.jsonl", _entry("r.md", "c" * 64))
    assert _labels(tool) == {"r.md": OVER_CAP}
    assert counted[0] == 0


# An old record (no size) and a file at the cap is hashed as before
def test_z5_an_old_record_at_the_cap_is_hashed(make, counted):  # noqa: F811
    rs, case, tool = make()
    _sparse(case, "r.md", CAP)
    sha = hashlib.sha256(bytes(CAP)).hexdigest()
    _append(case, "report-mcp.jsonl", _entry("r.md", sha))
    assert _labels(tool) == {"r.md": UNCHANGED}
    assert counted[0] == CAP


# An old record and a new one of another size: the old one's sha256
# still decides, read as before
def test_z6_an_old_record_beside_a_sized_one_is_hashed(make, counted):  # noqa: F811
    rs, case, tool = make()
    (case / "reports").mkdir()
    (case / "reports" / "r.md").write_bytes(b"now\n")
    sha = hashlib.sha256(b"now\n").hexdigest()
    _append(case, "report-mcp.jsonl", _entry("r.md", "d" * 64, 99), _entry("r.md", sha))
    assert _labels(tool) == {"r.md": UNCHANGED}
    assert counted[0] == 4


# A file written to while it is hashed is never unchanged: here the
# bytes read are the saved ones (the first chunk is read before the write
# replaces it), and the file no longer is
def test_z7_a_file_changed_while_hashed_is_not_unchanged(make, monkeypatch):  # noqa: F811
    import report_mcp.server as rs
    from sift_common import file_identity

    rs, case, tool = make()
    data = b"0123456789abcdef"
    (case / "reports").mkdir()
    path = case / "reports" / "r.md"
    path.write_bytes(data)
    os.utime(path, ns=(10**18, 10**18))  # saved earlier: any write moves mtime
    _append(
        case,
        "report-mcp.jsonl",
        _entry("r.md", hashlib.sha256(data).hexdigest(), len(data)),
    )
    monkeypatch.setattr(file_identity, "_CHUNK", 4)
    writes = []

    class Tearing:
        def __init__(self, data=b""):
            self._h = hashlib.sha256(data)

        def update(self, chunk):
            self._h.update(chunk)
            if not writes:  # after the first chunk: replace it in the file
                fd = os.open(path, os.O_WRONLY)
                try:
                    writes.append(os.pwrite(fd, b"XXXX", 0))
                finally:
                    os.close(fd)

        def hexdigest(self):
            return self._h.hexdigest()

    monkeypatch.setattr(rs, "hashlib", SimpleNamespace(sha256=Tearing))
    assert _labels(tool) == {"r.md": CHANGED}
    assert writes == [4]
    assert path.read_bytes() == b"XXXX" + data[4:]


# the cap's measure: the largest file save_report writes. Its content is
# capped at 10 MiB; defanging grows it most for dotted quads, 8 bytes to 14
# ("1.1.1.1 " to "1[.]1[.]1[.]1 "), 1.75x; the block adds each approved
# finding's provenance. 10 MiB of quads and 50 approved findings stay under a
# quarter of the cap.
def test_z8_the_largest_save_report_file_is_well_under_the_cap(make, capsys):  # noqa: F811
    findings = [
        _finding(f"F-tester-{i:03}", observation=f"o{i} 1.1.1.1") for i in range(1, 51)
    ]
    rs, case, tool = make(
        findings=findings, iocs=[_ioc("IOC-tester-001", "1.1.1.1", "ipv4-addr")]
    )
    head = "# R\n\nSee F-tester-001.\n\n"
    quads = "1.1.1.1 " * ((10 * 1024 * 1024 - len(head)) // 8)
    body = head + quads
    assert len(body.encode()) <= 10 * 1024 * 1024
    got = tool["save_report"](filename="big.md", content=body, profile="full")
    assert got.get("status") == "saved", str(got)[:2000]
    size = (case / "reports" / "big.md").stat().st_size
    with capsys.disabled():
        print(f"\nlargest save_report file: {size} bytes ({size / 2**20:.2f} MiB)")
    assert size * 4 < CAP
