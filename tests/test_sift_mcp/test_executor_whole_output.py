"""A kept output is the whole output: in a case (or with save_output) stdout
goes to its file as it is read, past the in-memory cap, and stops only at a
disk free-space floor or the saved-output cap (SIFT_MAX_SAVED). Without a
kept file the memory cap still stops the run.
files_at sees an in-place rewrite that keeps the size and restores the mtime.

SIFT_MAX_OUTPUT is 1 MiB so the cap is reached with a 3 MiB input; the cap's
code path is the same as at 50 MB.
"""

import hashlib
import os
import signal
import sys
import time
from pathlib import Path

import pytest
from sift_mcp import command_files, executor
from sift_mcp.tools import generic

CAP = 1_048_576
PY = sys.executable


@pytest.fixture
def case(tmp_path, monkeypatch):
    d = tmp_path / "INC-2026-1202000001"
    for sub in ("evidence", "extractions", "audit"):
        (d / sub).mkdir(parents=True)
    (d / "CASE.yaml").write_text("case_id: INC-2026-1202000001\n")
    monkeypatch.setenv("VHIR_CASE_DIR", str(d))
    monkeypatch.setenv("SIFT_MAX_OUTPUT", str(CAP))
    monkeypatch.delenv("SIFT_DISK_FLOOR", raising=False)
    monkeypatch.delenv("SIFT_MAX_SAVED", raising=False)
    return d


def _run(case, size):
    src = case / "evidence" / f"blob{size}.bin"
    data = (hashlib.sha256(b"seed").digest() * (size // 32 + 1))[:size]
    src.write_bytes(data)
    r = generic.run_command(["cat", str(src)], cwd=str(case), case_dir=str(case))
    return r, data


# --- a kept stdout is whole past the memory cap -------------------------------


def test_saved_output_is_whole_past_the_memory_cap(case):
    r, data = _run(case, 3 * CAP)
    saved = Path(r["output_file"]).read_bytes()
    assert len(saved) == len(data), (
        f"saved {len(saved)} of {len(data)}; stopped={r.get('stopped')!r} "
        f"truncated={r.get('truncated')!r} scope={r.get('output_sha256_scope')!r}"
    )
    assert r.get("output_sha256_scope") == "full"
    assert r.get("output_sha256") == hashlib.sha256(data).hexdigest()
    assert "stopped" not in r


def test_a_kept_output_past_the_memory_cap_holds_at_most_the_cap_in_memory(case):
    """A control: the file takes the whole output, and memory only its head, at
    most SIFT_MAX_OUTPUT's bytes, however much the run wrote."""
    src = case / "evidence" / "blob.bin"
    src.write_bytes(b"a" * (3 * CAP))
    r = executor.execute(["cat", str(src)], case_dir=str(case), timeout=60)
    assert r["stdout_total_bytes"] == 3 * CAP, r.get("stopped")
    assert 0 < r["held_bytes"] <= CAP, r["held_bytes"]
    assert len(r["stdout"].encode("utf-8", "surrogatepass")) <= CAP


def test_saved_output_below_the_memory_cap_is_whole(case):
    r, data = _run(case, CAP // 2)
    assert Path(r["output_file"]).read_bytes() == data
    assert r.get("output_sha256_scope") == "full"


def test_without_a_case_the_memory_cap_still_stops_the_run(tmp_path, monkeypatch):
    """No case, no save_output: nothing goes to disk, so the in-memory cap stays."""
    monkeypatch.delenv("VHIR_CASE_DIR", raising=False)
    monkeypatch.setenv("SIFT_MAX_OUTPUT", str(CAP))
    src = tmp_path / "blob.bin"
    src.write_bytes(b"a" * (3 * CAP))
    r = generic.run_command(["cat", str(src)], cwd=str(tmp_path), case_dir="")
    assert r.get("truncated") is True and r.get("stopped") == "output limit"


# --- no stdout, no file -------------------------------------------------------


def test_no_stdout_leaves_no_file(case):
    r = generic.run_command([PY, "-c", "pass"], cwd=str(case), case_dir=str(case))
    assert "output_file" not in r, r.get("output_file")
    assert sorted(os.listdir(case / "extractions")) == []


# --- the disk floor stops a kept output, its prefix kept ----------------------


def test_a_floor_above_the_free_space_stops_with_the_prefix_kept(case, monkeypatch):
    monkeypatch.setenv("SIFT_DISK_FLOOR", str(1 << 62))  # above any free space
    # Only the floor can stop it: in a case the memory cap stops nothing. More
    # than a pipe can hold (a cat that grows its pipe to the 1 MiB limit, as
    # uutils' does, would otherwise end on its own before it is stopped).
    r, data = _run(case, 3 * CAP)
    assert r.get("stopped") == "disk floor", (r.get("stopped"), r.get("truncated"))
    assert r.get("output_sha256_scope") == "prefix"
    assert r.get("stdout_total_bytes", 0) < len(data)
    if r.get("output_file"):  # what was written by the stop is kept, and hashed
        kept = Path(r["output_file"]).read_bytes()
        assert len(kept) == r["stdout_total_bytes"]
        assert hashlib.sha256(kept).hexdigest() == r["output_sha256"]


# --- the saved-output cap stops a kept output at exactly its bytes -------------


def test_the_saved_cap_stops_with_exactly_the_cap_kept_and_hashed(case, monkeypatch):
    monkeypatch.setenv("SIFT_MAX_SAVED", str(2 * CAP + 12345))
    # past the cap by more than a pipe can hold, so cat is still writing
    r, data = _run(case, 5 * CAP)
    assert r.get("stopped") == "saved limit", (r.get("stopped"), r.get("truncated"))
    assert r.get("saved_limit") == 2 * CAP + 12345
    kept = Path(r["output_file"]).read_bytes()
    assert kept == data[: 2 * CAP + 12345]
    assert r["stdout_total_bytes"] == len(kept)
    assert r["output_sha256"] == hashlib.sha256(kept).hexdigest()
    assert r.get("output_sha256_scope") == "prefix" and r.get("truncated") is True


def test_an_endless_writer_in_a_case_is_killed_at_the_saved_cap(case, monkeypatch):
    """A real process that never stops writing: its file holds exactly the cap,
    and this server kills the run there."""
    monkeypatch.setenv("SIFT_MAX_SAVED", "4096")
    code = "import sys\nwhile True: sys.stdout.buffer.write(b'A' * 1024)"
    r = executor.execute([PY, "-c", code], case_dir=str(case), timeout=60)
    assert Path(r["output_file"]).read_bytes() == b"A" * 4096
    assert (r["cut_reason"], r["stopped"]) == ("saved limit", "saved limit"), r
    assert r["truncated"] is True and r["exit_code"] == -signal.SIGKILL


def test_an_output_under_the_saved_cap_is_whole(case, monkeypatch):
    monkeypatch.setenv("SIFT_MAX_SAVED", str(3 * CAP))
    r, data = _run(case, 3 * CAP)  # exactly the cap: nothing past it to stop for
    assert "stopped" not in r and Path(r["output_file"]).read_bytes() == data


def test_the_saved_cap_defaults_to_20_gib_and_is_read_from_the_environment(
    monkeypatch,
):
    from sift_mcp import config

    monkeypatch.delenv("SIFT_MAX_SAVED", raising=False)
    assert config.SiftConfig().max_saved_bytes == 20 * (1 << 30)
    monkeypatch.setenv("SIFT_MAX_SAVED", "12345")
    assert config.SiftConfig.from_env().max_saved_bytes == 12345


# --- stderr keeps the memory cap and its stop ---------------------------------


def test_stderr_past_the_memory_cap_still_stops(case):
    # a script file: run_command refuses ";" in an argument (security.py)
    script = case / "evidence" / "err.py"
    script.write_text(f"import sys\nsys.stderr.write('e' * {3 * CAP})\n")
    r = generic.run_command([PY, str(script)], cwd=str(case), case_dir=str(case))
    assert r.get("stopped") == "output limit" and r.get("truncated") is True


# --- files_at sees a rewrite in place -----------------------------------------


def _rewrite_same_size_restore_mtime(p: Path, new: bytes):
    st = os.stat(p)
    time.sleep(0.05)  # past one clock tick
    with open(p, "r+b") as f:  # same inode, same size
        f.write(new)
    os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))


def test_an_in_place_rewrite_is_seen(tmp_path):
    p = tmp_path / "out.csv"
    p.write_bytes(b"A" * 4096)
    before = command_files.files_at([str(tmp_path)])
    _rewrite_same_size_restore_mtime(p, b"B" * 4096)
    after = command_files.files_at([str(tmp_path)])
    assert p.read_bytes() == b"B" * 4096  # the content did change
    assert before[str(p)] != after[str(p)], "an in-place rewrite reads as unchanged"


def test_an_untouched_file_reads_unchanged(tmp_path):
    p = tmp_path / "out.csv"
    p.write_bytes(b"A" * 4096)
    before = command_files.files_at([str(tmp_path)])
    time.sleep(0.05)
    p.read_bytes()  # read only
    assert command_files.files_at([str(tmp_path)]) == before


def test_a_size_change_is_seen(tmp_path):
    p = tmp_path / "out.csv"
    p.write_bytes(b"A" * 4096)
    before = command_files.files_at([str(tmp_path)])
    p.write_bytes(b"A" * 4097)
    assert command_files.files_at([str(tmp_path)]) != before
