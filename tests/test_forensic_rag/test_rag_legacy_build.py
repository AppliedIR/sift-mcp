"""A full build of an index whose examiner records are still in the shipped
store (installed before the examiner store) keeps every one of them: a note
the build reads goes to the examiner store, and a note it can't read keeps its
records, as its warning says. A store whose records can't be read is left as
it is. Each build runs in its own process, as the examiner runs it."""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

pytest.importorskip("chromadb")
pytest.importorskip("sentence_transformers")

from . import knowledge_world as kw  # noqa: E402

NOTE = "notes/probe-note.md"
NOTE_HIT = ["user_probe-note", kw.NOTE]
BUNDLED_TEXT = "Bundled reference: certutil urlcache downloads a remote file."
NOT_INDEXED_HEAD, NOT_INDEXED_TAIL = kw.NOT_INDEXED.split("{}")[0::2]


def _world(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, kw.__file__, *args],
        capture_output=True,
        text=True,
        timeout=600,
        env={**os.environ, "WORLD_FAULT": ""},
    )


@pytest.fixture
def knowledge(tmp_path, monkeypatch):
    know = tmp_path / "knowledge"
    (know / "notes").mkdir(parents=True)
    (know / NOTE).write_text(kw.NOTE)
    (know / "pack").mkdir()
    (know / "pack" / ".bundled").write_text("")
    (know / "pack" / "reference.md").write_text(BUNDLED_TEXT)
    (tmp_path / "pkg").mkdir()
    (tmp_path / "home").mkdir()
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("ANONYMIZED_TELEMETRY", "False")
    monkeypatch.setenv("RAG_KNOWLEDGE_DIR", str(know))
    monkeypatch.setenv("WORLD_PACKAGE_DIR", str(tmp_path / "pkg"))
    for var in ("RAG_INDEX_DIR", "RAG_MODEL_NAME", "VHIR_CASE_DIR", "VHIR_AUDIT_DIR"):
        monkeypatch.delenv(var, raising=False)
    yield know
    (know / NOTE).chmod(0o644)


def _state(tmp_path, state: str):
    data = tmp_path / state
    built = _world("build", state, str(data))
    assert built.returncode == 0, built.stdout + built.stderr
    return data


def _hits(data) -> list[list[str]]:
    done = _world("search", str(data), kw.NOTE)
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def _not_indexed(done: subprocess.CompletedProcess) -> list[str]:
    return [
        line
        for line in done.stdout.splitlines()
        if line.startswith(f"{NOTE}{NOT_INDEXED_HEAD}")
    ]


def test_a_note_the_build_can_t_read_keeps_its_records(tmp_path, knowledge):
    data = _state(tmp_path, "legacy")
    (knowledge / NOTE).chmod(0)
    done = _world("rebuild", str(data))
    assert done.returncode == 0, done.stdout + done.stderr
    (line,) = _not_indexed(done)
    assert line.endswith(NOT_INDEXED_TAIL)
    assert NOTE_HIT in _hits(data)


@pytest.mark.parametrize("state", ["legacy", "no-index"])
def test_a_note_the_build_reads_is_found_once(tmp_path, knowledge, state):
    data = _state(tmp_path, state)
    done = _world("rebuild", str(data))
    assert done.returncode == 0, done.stdout + done.stderr
    assert _not_indexed(done) == []
    hits = _hits(data)
    assert hits.count(NOTE_HIT) == 1
    assert ["user_reference", BUNDLED_TEXT] in [
        [s, t[: len(BUNDLED_TEXT)]] for s, t in hits
    ]


def test_a_store_whose_records_can_t_be_read_is_left_as_it_is(tmp_path, knowledge):
    data = _state(tmp_path, "legacy")
    store = data / "chroma" / "chroma.sqlite3"
    store.write_bytes(b"not a database " * 100)
    done = _world("rebuild", str(data))
    assert done.returncode == 1
    refused = (
        "The index was not rebuilt, and nothing in it was changed: the examiner's "
        "records in it can't be read"
    )
    assert any(line.startswith(refused) for line in done.stdout.splitlines())
    assert store.read_bytes() == b"not a database " * 100
