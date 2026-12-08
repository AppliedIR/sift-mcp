"""run_command's reply describes the kept file on disk.

Past the in-memory cap the whole stdout is kept: the reply's hashes and byte
counts are the file's, it isn't marked truncated or stopped, and `held_bytes`
gives the size of the head held in memory. The file sits in the run's own
folder, extractions/<audit_id>/, with nothing left beside that folder. The
real run_command runs in-process on a scratch case under a scratch HOME.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

from .test_run_command_record import case, run  # noqa: F401  (fixture)

CAP = 1_048_576


def _blob(case: Path, size: int) -> tuple[Path, bytes]:
    src = case / "evidence" / f"blob{size}.bin"
    data = (hashlib.sha256(b"seed").digest() * (size // 32 + 1))[:size]
    src.write_bytes(data)
    return src, data


def test_the_reply_describes_the_whole_kept_file(case, monkeypatch):
    monkeypatch.setenv("SIFT_MAX_OUTPUT", str(CAP))
    src, data = _blob(case, 3 * CAP)
    resp, _ = run(case, ["cat", str(src)])
    kept = Path(resp["full_output_path"]).read_bytes()
    sha = hashlib.sha256(kept).hexdigest()
    got = {
        "file is the output": kept == data,
        "full_output_sha256": resp.get("full_output_sha256") == sha,
        "output_sha256": resp.get("output_sha256") == sha,
        "scope": resp.get("output_sha256_scope") == "full",
        "full_output_bytes": resp.get("full_output_bytes") == len(kept),
        "held_bytes": resp.get("held_bytes") == CAP,
        "not truncated": "truncated" not in resp,
        "not stopped": "stopped" not in resp,
    }
    bad = [k for k, ok in got.items() if not ok]
    assert bad == [], (
        bad,
        len(kept),
        resp.get("full_output_bytes"),
        resp.get("held_bytes"),
        resp.get("stopped"),
    )


def test_the_kept_file_is_in_the_run_s_folder_alone(case, monkeypatch):
    monkeypatch.setenv("SIFT_MAX_OUTPUT", str(CAP))
    src, data = _blob(case, CAP // 2)
    resp, _ = run(case, ["cat", str(src)])
    kept = Path(resp["full_output_path"])
    assert kept.read_bytes() == data
    assert kept.parent.name == resp["audit_id"]
    assert kept.parent.parent == case / "extractions"
    assert os.listdir(case / "extractions") == [resp["audit_id"]]
