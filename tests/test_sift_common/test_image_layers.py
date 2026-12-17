"""An image layer (ewf1, bde1: the stream an image tool's FUSE mount exposes)
is never hashed, and a background hash is stopped before its mount goes.

Hashing ewf1 or bde1 reads a whole disk through FUSE, decoded on every read:
on a 500 GB E01 that ran for hours at full disk load and held the mounts busy.
"""

from __future__ import annotations

import hashlib
import json
import time

import pytest
from sift_common import file_identity as fi
from sift_common import file_place

ROOT = "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"


def _mounts(tmp_path, monkeypatch, *lines):
    f = tmp_path / "mountinfo"
    f.write_text(ROOT + "".join(lines))
    monkeypatch.setattr(file_place, "MOUNTINFO", str(f))


def _line(mid, point, fstype, source):
    return f"{mid} 22 0:{mid} / {point} ro - {fstype} {source} ro\n"


@pytest.fixture
def case(tmp_path, monkeypatch):
    for var in ("VHIR_CASE_DIR", "VHIR_AUDIT_DIR", "VHIR_ACTIVE_CASE"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("VHIR_EXAMINER", "tester")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    d = tmp_path / "case"
    (d / "audit").mkdir(parents=True)
    (d / "mnt" / "ewf").mkdir(parents=True)
    (d / "mnt" / "bde").mkdir()
    (d / "mnt" / "c").mkdir()
    monkeypatch.setattr(fi, "INLINE_LIMIT", 100)
    return d


def _big(path, size=4096):
    path.write_bytes(b"x" * size)
    return path


@pytest.mark.parametrize(
    "fstype,source",
    [("fuse", "/dev/fuse"), ("fuse.ewfmount", "ewfmount"), ("fuse", "bdemount")],
)
def test_a_large_stream_at_the_top_of_an_image_mount_is_a_layer(
    case, tmp_path, monkeypatch, fstype, source
):
    ewf = case / "mnt" / "ewf"
    _mounts(tmp_path, monkeypatch, _line(40, ewf, fstype, source))
    assert file_place.image_layer(str(_big(ewf / "ewf1"))) == {
        "mount_point": str(ewf),
        "size": 4096,
    }


def test_a_file_on_a_filesystem_mounted_from_an_image_is_not(
    case, tmp_path, monkeypatch
):
    # ntfs-3g names the image it reads as its source: its files are files
    c = case / "mnt" / "c"
    _mounts(tmp_path, monkeypatch, _line(41, c, "fuse", str(case / "mnt/bde/bde1")))
    assert file_place.image_layer(str(_big(c / "pagefile.sys"))) is None


def test_a_small_or_nested_file_on_an_image_mount_is_not(case, tmp_path, monkeypatch):
    ewf = case / "mnt" / "ewf"
    _mounts(tmp_path, monkeypatch, _line(40, ewf, "fuse", "/dev/fuse"))
    (ewf / "sub").mkdir()
    assert file_place.image_layer(str(_big(ewf / "ewf1", 50))) is None
    assert file_place.image_layer(str(_big(ewf / "sub" / "x"))) is None


def test_a_file_off_any_fuse_mount_is_not(case, tmp_path, monkeypatch):
    _mounts(tmp_path, monkeypatch)
    assert file_place.image_layer(str(_big(case / "acq.img"))) is None


def test_an_image_layer_input_is_recorded_unread(case, tmp_path, monkeypatch):
    ewf = case / "mnt" / "ewf"
    _mounts(tmp_path, monkeypatch, _line(40, ewf, "fuse", "/dev/fuse"))
    raw = _big(ewf / "ewf1")
    read = []
    monkeypatch.setattr(fi, "hash_file", lambda p: read.append(p))
    before = set(fi._running)  # jobs other tests left running
    rec, reg = file_place.input_record(str(case), str(raw), "run_command")
    assert reg is None and "sha256" not in rec, rec
    assert rec["image_layer"] == {"mount_point": str(ewf), "size": 4096}
    assert rec["mnt_id"] == 40
    assert read == [] and set(fi._running) <= before  # no hash, no background job
    assert not (case / "audit" / "file-identity.jsonl").exists()


def test_a_large_file_elsewhere_is_still_hashed_in_the_background(
    case, tmp_path, monkeypatch
):
    _mounts(tmp_path, monkeypatch)
    rec, _ = file_place.input_record(
        str(case), str(_big(case / "acq.img")), "run_command"
    )
    assert rec["sha256"].startswith("pending:hash-"), rec


def _closed(case, job_id, timeout=30.0):
    log = case / "audit" / "file-identity.jsonl"
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if log.exists():
            for line in log.read_text().splitlines():
                e = json.loads(line)
                # 0.6.6.3 writes a hash_started entry first, with the same job id
                if e.get("job_id") == job_id and e.get("tool") != "hash_started":
                    return e
        time.sleep(0.05)
    raise AssertionError(f"{job_id} never closed")


class _Slow:
    """sha256 whose update takes a while: a job reading a large file."""

    _real = hashlib.sha256

    def __init__(self):
        self._h = _Slow._real()

    def update(self, b):
        time.sleep(0.01)
        self._h.update(b)

    def hexdigest(self):
        return self._h.hexdigest()


def test_an_unmount_stops_the_jobs_reading_under_it(case, monkeypatch):
    monkeypatch.setattr(fi, "_CHUNK", 16)
    monkeypatch.setattr(fi.hashlib, "sha256", _Slow)  # 4096/16 chunks: ~2.6 s
    under = _big(case / "mnt" / "c" / "pagefile.sys")
    other = _big(case / "acq.img")
    p = fi.hash_for_call(under, case_dir=case, requested_by="run_command",
                         inline_limit=100)  # fmt: skip
    q = fi.hash_for_call(other, case_dir=case, requested_by="run_command",
                         inline_limit=100)  # fmt: skip
    time.sleep(0.2)
    t0 = time.monotonic()
    assert fi.stop_jobs_under(case / "mnt" / "c") == [p.job_id]
    assert time.monotonic() - t0 < 1.5  # stopped between chunks, not finished
    row = _closed(case, p.job_id)
    assert row["tool"] == "hash_failed" and "sha256" not in row, row
    assert "hashing stopped" in row["error"], row["error"]
    assert p.job_id not in fi._running
    # a job reading elsewhere runs on to its hash
    assert _closed(case, q.job_id)["tool"] == "hash_complete"


def test_stopping_with_nothing_under_the_mount_stops_nothing(case):
    assert fi.stop_jobs_under(case / "mnt" / "c", wait=0.1) == []
