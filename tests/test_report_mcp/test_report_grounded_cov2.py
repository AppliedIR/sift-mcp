"""Coverage rows for the branches of the path reader and the saved-report hash
that no other row reaches: a drive root with nothing after it, a quoted path
whose next drive starts before its unquoted reading's clause, and a saved
file that is a folder, a named pipe, a link or a loop of links, is missing,
or isn't the recorded size. Real files in tmp_path; all values are
synthetic."""

from __future__ import annotations

import hashlib
import os
import types

import pytest
import report_mcp.server as rs

# --- the path reader ----------------------------------------------------------


@pytest.mark.parametrize("after", [" x", ",x", ";x", "\nx"])
def test_a_drive_root_that_ends_at_once_is_no_path(after):
    assert rs._paths("C:\\" + after) == []


def test_a_drive_root_that_ends_at_once_is_passed_over_for_the_next_path():
    text = "C:\\ then D:\\x"
    assert [(start, end) for start, end, *_ in rs._paths(text)] == [(9, 13)]


def test_a_quoted_path_run_on_into_a_new_drive_starts_its_clause_there():
    # "C:\a" closes at 5; a backslash follows at 6, before any space, so the
    # quote may not end it; the next drive starts at 8, before the end of the
    # unquoted reading (no space: the text's end), so its clause starts at 8.
    text = '"C:\\a"\\bD:\\c'
    assert rs._paths(text)[0] == (1, 5, "C:\\a", 8, ([], 0, False))


# --- the hash of a saved report -----------------------------------------------


@pytest.mark.parametrize("kind", ["folder", "pipe"])
def test_a_saved_path_that_isnt_a_regular_file_has_no_hash(tmp_path, kind):
    path = tmp_path / "r.md"
    if kind == "folder":
        path.mkdir()
    else:
        os.mkfifo(path)
    assert rs._file_sha256(path, 0) is None


@pytest.mark.parametrize("kind", ["link", "loop"])
def test_a_saved_path_that_is_a_link_is_not_followed(tmp_path, kind):
    path = tmp_path / "r.md"
    if kind == "link":
        (tmp_path / "real.md").write_bytes(b"abc")
        path.symlink_to(tmp_path / "real.md")
    else:
        path.symlink_to(tmp_path / "other.md")
        (tmp_path / "other.md").symlink_to(path)
    assert rs._file_sha256(path, 3) is None


def test_a_missing_saved_file_raises_its_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        rs._file_sha256(tmp_path / "gone.md", 3)


def test_a_saved_file_of_another_size_is_not_read(tmp_path, monkeypatch):
    path = tmp_path / "r.md"
    path.write_bytes(b"abc")
    assert rs._file_sha256(path, 3) == hashlib.sha256(b"abc").hexdigest()

    def never(*_args):
        raise AssertionError("the file was read")

    monkeypatch.setattr(rs, "hashlib", types.SimpleNamespace(sha256=never))
    for size in (2, 4):
        assert rs._file_sha256(path, size) is None
