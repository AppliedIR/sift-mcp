"""A single large evidence file hashes in the background, as a folder's does.

case-mcp passes vhir a hasher that hashes a file over file_identity's
INLINE_LIMIT in a background job, but only a folder went through it, so a
single disk image was hashed inline in the tool call. Register and verify of
a single large file now answer with the job (hashing / PENDING), and once the
job has finished, verify reports it OK with the job's hash and evidence_list
shows the hash. Rows run at the deployed limit (a sparse file 1 MiB over it)
and at a patched one.
"""

from __future__ import annotations

import hashlib
import time

import pytest
from sift_common import file_identity as fi

from .test_server import _clean_env, _parse, case_dir, server  # noqa: F401


def _sparse(path, size):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as f:
        f.truncate(size)
    return path


@pytest.fixture(params=["deployed_limit", "patched_limit"])
def big(request, case_dir, monkeypatch):  # noqa: F811
    """(single big file, folder holding a big file)"""
    ev = case_dir["path"] / "evidence"
    if request.param == "patched_limit":
        monkeypatch.setattr(fi, "INLINE_LIMIT", 100)
        size = 400
    else:
        size = fi.INLINE_LIMIT + (1 << 20)
    single = _sparse(ev / "disk.raw", size)
    folder = _sparse(ev / "kape" / "pagefile.sys", size).parent
    return single, folder


def _results_for(reply, name):
    return [x for x in reply["results"] if x["path"].endswith(name)]


def test_a_single_large_file_hashes_in_the_background(server, big):  # noqa: F811
    single, _ = big
    t0 = time.monotonic()
    r = _parse(server["evidence_register"](path=str(single)))
    took = time.monotonic() - t0
    why = f"answered after hashing inline ({took:.2f} s): keys {sorted(r)}"
    assert r.get("status") == "hashing" and r.get("job_id"), why


def test_control_a_folder_with_a_large_file_hashes_in_the_background(server, big):  # noqa: F811
    _, folder = big
    r = _parse(server["evidence_register"](path=str(folder)))
    assert r.get("status") == "hashing" and r.get("job_id"), r


def test_verify_of_a_single_large_file_is_pending_not_hashed_inline(
    server,  # noqa: F811
    case_dir,  # noqa: F811
    monkeypatch,
):
    ev = case_dir["path"] / "evidence"
    single = _sparse(ev / "disk.raw", 400)
    first = _parse(server["evidence_register"](path=str(single)))  # small: registers
    assert first.get("sha256"), first
    monkeypatch.setattr(fi, "INLINE_LIMIT", 100)  # now it counts as large
    r = _parse(server["evidence_verify"]())
    (row,) = _results_for(r, "disk.raw")
    why = f"verify hashed it inline: {row}"
    assert row["status"] == "PENDING" and row.get("job_id"), why


def test_control_verify_of_a_folder_member_is_pending(
    server,  # noqa: F811
    case_dir,  # noqa: F811
    monkeypatch,
):
    folder = case_dir["path"] / "evidence" / "kape"
    _sparse(folder / "pagefile.sys", 400)
    registered = _parse(server["evidence_register"](path=str(folder)))
    assert registered.get("kind") == "folder"
    monkeypatch.setattr(fi, "INLINE_LIMIT", 100)
    r = _parse(server["evidence_verify"]())
    rows = _results_for(r, "pagefile.sys")
    assert rows and rows[0]["status"] == "PENDING", r


def test_guard_a_small_single_file_registers_in_one_call(server, case_dir):  # noqa: F811
    small = _sparse(case_dir["path"] / "evidence" / "small.bin", 40)
    r = _parse(server["evidence_register"](path=str(small)))
    assert r.get("sha256") and r.get("size") == 40, r


def _job_hash(case, path, seconds=30.0):
    """The hash the background job recorded for `path`, waiting at most `seconds`."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        sha = fi.completed_hash(case, path)
        if sha:
            return sha
        time.sleep(0.05)
    return None


def test_after_the_job_a_single_large_file_verifies_ok_and_lists_its_hash(
    server,  # noqa: F811
    case_dir,  # noqa: F811
    monkeypatch,
):
    monkeypatch.setattr(fi, "INLINE_LIMIT", 100)
    single = _sparse(case_dir["path"] / "evidence" / "disk.raw", 400)
    r = _parse(server["evidence_register"](path=str(single)))
    no_job = f"no job: keys {sorted(r)}"
    assert r.get("status") == "hashing" and r.get("job_id"), no_job
    sha = _job_hash(case_dir["path"], single)
    assert sha == hashlib.sha256(b"\x00" * 400).hexdigest(), f"job recorded {sha!r}"
    v = _parse(server["evidence_verify"]())
    (row,) = _results_for(v, "disk.raw")
    assert row["status"] == "OK", row
    listed = _parse(server["evidence_list"]())
    entries = listed.get("evidence", [])
    disk = [e for e in entries if e.get("path", "").endswith("disk.raw")]
    assert len(disk) == 1 and disk[0].get("sha256") == sha, listed
