"""bdemount keeps a BitLocker recovery key on its command line while it is
mounted, so a process listing would show it: run_command hides every such key
in what a run outputs, and says how many it hid."""

from __future__ import annotations

import io
import os
import subprocess
import sys
import time

import pytest
from sift_mcp import executor, mounts

KEY = b"111111-222222-333333-444444-555555-666666-777777-888888"
HIDDEN = b"XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX"


class _Chunks(io.RawIOBase):
    def __init__(self, chunks):
        self.chunks = list(chunks)

    def read(self, n=-1):
        return self.chunks.pop(0) if self.chunks else b""


def _drain(pipe) -> bytes:
    out = b""
    while data := pipe.read(65536):
        out += data
    return out


def test_a_key_split_across_reads_is_still_hidden():
    text = b"root 42 bdemount -r " + KEY + b" /x/ewf1 /mnt/p1.bde\nnext line\n"
    for cut in (5, 30, len(text) - 20):
        pipe = executor._HideKeys(_Chunks([text[:cut], text[cut:]]), [KEY])
        out = _drain(pipe)
        assert KEY not in out and HIDDEN in out
        assert len(out) == len(text) and pipe.hidden == 1


def test_short_output_and_output_with_no_key_pass_unchanged():
    for text in (b"", b"ok\n", b"x" * 200_000):
        pipe = executor._HideKeys(
            _Chunks([text[i : i + 4096] for i in range(0, len(text), 4096)]), [KEY]
        )
        assert _drain(pipe) == text and pipe.hidden == 0


@pytest.mark.skipif(not os.path.isdir("/proc/self"), reason="needs /proc")
def test_a_running_bdemounts_key_is_found_and_hidden_in_a_runs_output():
    # a stand-in named bdemount, holding the key on its command line
    proc = subprocess.Popen(["bdemount", "-c", "sleep 30; true", "-r", KEY.decode()],
                            executable="/bin/sh")  # fmt: skip
    try:
        time.sleep(0.3)
        assert KEY in executor.live_recovery_keys()
        r = executor.execute(["cat", f"/proc/{proc.pid}/cmdline"])
        assert KEY.decode() not in r["stdout"] + r["stderr"]
        assert HIDDEN.decode() in r["stdout"]
        assert r["recovery_keys_hidden"] == 1
    finally:
        proc.kill()
        proc.wait()
    assert KEY not in executor.live_recovery_keys()


def test_no_bdemount_means_nothing_hidden():
    r = executor.execute([sys.executable, "-c", f"print('{KEY.decode()}')"])
    if KEY in executor.live_recovery_keys():  # pragma: no cover - a real mount is up
        pytest.skip("a bdemount with this key is running")
    assert KEY.decode() in r["stdout"] and "recovery_keys_hidden" not in r


# --- What an unmount took down is recorded, whatever its exit code ---------------


def test_a_nested_unmount_records_only_the_points_it_took_down(monkeypatch):
    from sift_common import file_place

    monkeypatch.setattr(file_place, "mounts", lambda: [(61, "/c/mnt/ewf", "ewfmount")])
    rec = {"realpath": "/c/mnt", "mnt_id": None,
           "points": [{"realpath": "/c/mnt/p2", "mnt_id": 63},
                      {"realpath": "/c/mnt/ewf", "mnt_id": 61}]}  # fmt: skip
    done = mounts.umount_done(rec, ok=False)
    assert done["points"] == [{"realpath": "/c/mnt/p2", "mnt_id": 63}]
    monkeypatch.setattr(file_place, "mounts",
                        lambda: [(63, "/c/mnt/p2", "x"), (61, "/c/mnt/ewf", "y")])  # fmt: skip
    assert mounts.umount_done(rec, ok=False) is None


def test_a_plain_umount_is_recorded_when_its_mount_is_gone(monkeypatch):
    from sift_common import file_place

    rec = {"realpath": "/c/mnt/p2", "mnt_id": 63}
    monkeypatch.setattr(file_place, "mounts", lambda: [])
    assert mounts.umount_done(rec, ok=False) == rec
    monkeypatch.setattr(file_place, "mounts", lambda: [(63, "/c/mnt/p2", "x")])
    assert mounts.umount_done(rec, ok=False) is None
    assert mounts.umount_done({"realpath": "/c/x", "mnt_id": None}, ok=False) is None
    assert mounts.umount_done({"realpath": "/c/x", "mnt_id": None}, ok=True)
