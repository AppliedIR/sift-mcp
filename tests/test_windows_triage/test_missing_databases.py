"""A server without its databases says they aren't downloaded, and how to download them.

Before this change a missing known_good.db (the 1.3 GB download, which an image doesn't
ship) was opened anyway and failed as "SQLite error during validation: unable to open
database file". Now the server checks the files first and names the download command:
this package's own downloader, with the folder the server reads, and the
vhir-fetch-triage-db command too where one is on PATH.
"""

from __future__ import annotations

import os
import shlex
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
from windows_triage.config import Config
from windows_triage.exceptions import DatabaseError
from windows_triage.server import WindowsTriageServer

DOWNLOADER = "-m windows_triage.scripts.download_databases --dest"


@pytest.fixture
def path_without_the_command(tmp_path, monkeypatch):
    empty = tmp_path / "bin"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))
    return empty


def _with_context_only(data: Path) -> Path:
    data.mkdir()
    sqlite3.connect(data / "context.db").close()  # what an image keeps
    return data


def _message(data: Path, **paths) -> str:
    config = Config(data_dir=data, **paths)
    with pytest.raises(DatabaseError) as raised:
        WindowsTriageServer(config=config)
    return str(raised.value)


def _refused(data: Path, **paths) -> str:
    """The message as one line, for its words."""
    return " ".join(ln.strip() for ln in _message(data, **paths).splitlines())


def test_a_missing_known_good_db_is_named_as_not_downloaded(
    tmp_path, path_without_the_command
):
    data = _with_context_only(tmp_path / "data")
    text = _refused(data)
    assert "aren't downloaded" in text
    assert "known_good.db" in text and "context.db" not in text
    assert "SQLite" not in text and "unable to open" not in text
    assert f"{DOWNLOADER} {data}" in text
    assert "vhir-fetch-triage-db" not in text  # not on this PATH
    assert not (data / "known_good.db").exists()  # nothing made in its place


def test_where_vhir_fetch_triage_db_is_on_path_it_is_named_too(
    tmp_path, path_without_the_command
):
    fetch = path_without_the_command / "vhir-fetch-triage-db"
    fetch.write_text("#!/bin/sh\n")
    fetch.chmod(0o755)
    text = _refused(_with_context_only(tmp_path / "data"))
    assert "vhir-fetch-triage-db" in text
    assert DOWNLOADER in text


def test_both_missing_are_both_named(tmp_path, path_without_the_command):
    data = tmp_path / "empty"
    data.mkdir()
    text = _refused(data)
    assert "known_good.db" in text and "context.db" in text
    assert f"{DOWNLOADER} {data}" in text


def test_a_known_good_db_set_elsewhere_names_its_own_folder(
    tmp_path, path_without_the_command
):
    data = _with_context_only(tmp_path / "data")
    elsewhere = tmp_path / "big" / "known_good.db"
    text = _refused(data, known_good_db=elsewhere)
    assert str(elsewhere) in text
    assert f"{DOWNLOADER} {elsewhere.parent}" in text


def test_the_server_process_says_so_on_stderr_and_exits_1(
    tmp_path, path_without_the_command
):
    """As the gateway starts it: the one line the journal gets."""
    data = _with_context_only(tmp_path / "data")
    env = {**os.environ, "WT_DATA_DIR": str(data)}
    env.pop("WT_SKIP_DB_VALIDATION", None)
    r = subprocess.run(
        [sys.executable, "-m", "windows_triage"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )
    assert r.returncode == 1, r.stderr
    assert "Database error: The Windows triage databases aren't downloaded" in r.stderr
    assert "SQLite error" not in r.stderr


def test_with_both_files_there_the_check_lets_the_server_open_them(tmp_path):
    from windows_triage.server import _check_downloaded

    data = _with_context_only(tmp_path / "data")
    sqlite3.connect(data / "known_good.db").close()
    assert _check_downloaded(data / "known_good.db", data / "context.db") is None


NOTE = (
    "It writes known_good.db and context.db there: point WT_KNOWN_GOOD_DB and"
    " WT_CONTEXT_DB at them in gateway.yaml, then restart the gateway:"
    " systemctl --user restart vhir-gateway"
)


def test_missing_files_in_two_folders_say_where_to_point_the_server(
    tmp_path, path_without_the_command
):
    a, b = tmp_path / "a", tmp_path / "b"
    text = _refused(
        tmp_path, known_good_db=a / "known_good.db", context_db=b / "context.db"
    )
    assert str(a / "known_good.db") in text and str(b / "context.db") in text
    assert f"{DOWNLOADER} {a}" in text and NOTE in text


def test_a_custom_file_name_says_where_to_point_the_server(
    tmp_path, path_without_the_command
):
    data = _with_context_only(tmp_path / "data")
    big = tmp_path / "big" / "baseline.db"
    text = _refused(data, known_good_db=big)
    assert str(big) in text and f"{DOWNLOADER} {big.parent}" in text and ONE in text


def test_the_files_own_folder_needs_no_pointing(tmp_path, path_without_the_command):
    text = _refused(_with_context_only(tmp_path / "data"))
    assert NOTE not in text


def test_a_folder_with_a_space_is_quoted(tmp_path, path_without_the_command):
    data = _with_context_only(tmp_path / "my data")
    text = _refused(data)
    assert f"{DOWNLOADER} '{data}'" in text


START = "Then start it: vhir service start windows-triage-mcp"


def test_the_downloader_form_says_to_start_it_after(tmp_path, path_without_the_command):
    # the image's command asks the gateway to start it; the downloader doesn't
    text = _refused(_with_context_only(tmp_path / "data"))
    assert text.endswith(START), text
    pointed = _refused(
        _with_context_only(tmp_path / "d2"), known_good_db=tmp_path / "x" / "kg.db"
    )
    assert pointed.endswith(f"{RESTART} {START}"), (
        pointed
    )  # a stopped one stays stopped


def _commands(text: str) -> list[list[str]]:
    """What the message gives to run: each line after one that ends in ":",
    which is indented and, split as the shell does, the command alone."""
    lines = text.splitlines()
    found = [
        ln for before, ln in zip(lines, lines[1:], strict=False) if before.endswith(":")
    ]
    assert all(ln.startswith("    ") for ln in found), text
    return [shlex.split(ln) for ln in found]


def _command(text: str) -> list[str]:
    return _commands(text)[0]


@pytest.mark.parametrize("folder", ["data", "my data"])
def test_the_command_runs_as_given(tmp_path, path_without_the_command, folder):
    data = _with_context_only(tmp_path / folder)
    words = _command(_message(data))
    assert words[1:] == [
        "-m",
        "windows_triage.scripts.download_databases",
        "--dest",
        str(data),
    ]
    pointed = _commands(_message(data, known_good_db=tmp_path / "x" / "kg.db"))
    assert pointed[0][-1] == str(tmp_path / "x")
    assert pointed[1:] == [
        ["systemctl", "--user", "restart", "vhir-gateway"],
        ["vhir", "service", "start", "windows-triage-mcp"],
    ]


def test_with_the_image_command_the_downloader_is_its_own_sentence(
    tmp_path, monkeypatch
):
    fetch = tmp_path / "bin" / "vhir-fetch-triage-db"
    fetch.parent.mkdir()
    fetch.write_text("#!/bin/sh\n")
    fetch.chmod(0o755)
    monkeypatch.setenv("PATH", str(fetch.parent))
    commands = _commands(_message(_with_context_only(tmp_path / "data")))
    assert commands[0] == ["vhir-fetch-triage-db"] and commands[1][1] == "-m"
    assert commands[2] == ["vhir", "service", "start", "windows-triage-mcp"]


RESTART = "then restart the gateway: systemctl --user restart vhir-gateway"
ONE = (
    "It writes known_good.db and context.db there: point WT_KNOWN_GOOD_DB at the"
    f" known_good.db in gateway.yaml, {RESTART}"
)


def test_only_the_missing_files_variable_is_named(tmp_path, path_without_the_command):
    # context.db is there: its setting needs no change
    data = _with_context_only(tmp_path / "data")
    text = _refused(data, known_good_db=tmp_path / "big" / "baseline.db")
    assert text.endswith(f"{ONE} {START}") and "WT_CONTEXT_DB" not in text


def test_each_command_is_alone_on_its_own_line(tmp_path, path_without_the_command):
    data = _with_context_only(tmp_path / "data")
    lines = _message(data).splitlines()
    assert lines[1:] == [
        f"    {shlex.quote(sys.executable)} {DOWNLOADER} {data}",
        "Then start it:",
        "    vhir service start windows-triage-mcp",
    ]
    assert lines[0].endswith("To download them, run:")
