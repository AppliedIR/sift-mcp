"""Each text the knowledge index gives the AI or the examiner, as stated here:
what it means, what to do next, and the one sentence that says where the
steps are. The commands themselves live in the updating guide."""

from __future__ import annotations

import json
import os

import pytest

pytest.importorskip("chromadb")

from rag_mcp import index, ingest, stores  # noqa: E402

from . import knowledge_world as kw  # noqa: E402


def test_a_fault_the_examiner_fixes_ends_with_the_hand_off_and_the_guide():
    assert index._tell("A fact.") == f"A fact. {kw.GUIDE}"


def test_an_index_that_is_missing_or_can_t_be_opened():
    assert index.NOT_INSTALLED == kw.NOT_INSTALLED


@pytest.mark.parametrize(
    "cause, may, text",
    [
        ("the last update of their store didn't finish", True, kw.UNFINISHED),
        (
            "their store was embedded with a different model or distance setting "
            "than the shipped sources",
            False,
            kw.EMBEDDED_UNLIKE,
        ),
        ("their store can't be opened", False, kw.CANT_OPEN),
    ],
)
def test_the_examiner_s_documents_left_out_of_search(cause, may, text):
    assert index._left_out(cause, may=may) == text


def _bundled_file(folder, bundled: bool):
    pack = folder / "pack"
    pack.mkdir(parents=True)
    if bundled:
        (pack / ingest.BUNDLED_MARKER).write_text("")
    return pack / "notes.md"


@pytest.mark.parametrize("bundled", [True, False])
def test_a_bundled_file_that_can_t_be_read_stops_with_advice(tmp_path, bundled):
    path = _bundled_file(tmp_path, bundled)
    path.mkdir()  # passes the size check, then fails to open
    with pytest.raises(OSError) as raised:
        ingest.get_document_records(path)
    reason = os.strerror(raised.value.errno)
    expected = kw.BUNDLED_STOPPED.format(reason) if bundled else reason
    assert (raised.value.strerror, raised.value.filename) == (expected, str(path))


class _FailsOnRead:
    """An opened file whose read fails, with an error that names no file."""

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, *args):
        raise OSError(5, "Input/output error")


@pytest.mark.parametrize("bundled", [True, False])
def test_a_bundled_file_whose_read_fails_stops_naming_the_file(
    tmp_path, monkeypatch, bundled
):
    path = _bundled_file(tmp_path, bundled)
    path.write_text(kw.NOTE)
    monkeypatch.setattr(ingest, "open", lambda *a, **k: _FailsOnRead(), raising=False)
    with pytest.raises(OSError) as raised:
        ingest.get_document_records(path)
    reason = "Input/output error"
    expected = kw.BUNDLED_STOPPED.format(reason) if bundled else reason
    named = str(path) if bundled else None
    assert (raised.value.strerror, raised.value.filename) == (expected, named)


@pytest.mark.parametrize("bundled", [True, False])
def test_a_bundled_file_that_can_t_be_hashed_stops_with_advice(
    tmp_path, monkeypatch, bundled
):
    folder, data = tmp_path / "knowledge", tmp_path / "data"
    path = _bundled_file(folder, bundled)
    path.write_text(kw.NOTE)
    data.mkdir()
    rel = str(path.relative_to(folder))
    ingest.save_user_state({"version": 1, "files": {rel: {"hash": "old"}}}, data)

    def unreadable(_path):
        raise PermissionError(13, "Permission denied", str(_path))

    monkeypatch.setattr(ingest, "compute_file_hash", unreadable)
    with pytest.raises(OSError) as raised:
        ingest.check_for_changes(folder, data_dir=data)
    reason = "Permission denied"
    expected = kw.BUNDLED_STOPPED.format(reason) if bundled else reason
    assert (raised.value.strerror, raised.value.filename) == (expected, str(path))


@pytest.mark.parametrize(
    "meta, new",
    [
        ({"model": kw.MODEL, "hnsw:space": "cosine"}, []),
        ({"model": kw.OTHER_MODEL, "hnsw:space": "cosine"}, ["notes/probe-note.md"]),
        ({"model": kw.MODEL, "hnsw:space": "l2"}, ["notes/probe-note.md"]),
    ],
)
def test_a_check_lists_what_the_update_would_add_again(tmp_path, meta, new):
    """A store embedded unlike the shipped one is rebuilt by the update, so the
    check lists every file as new rather than no changes."""
    know, data = tmp_path / "knowledge", tmp_path / "data"
    (know / "notes").mkdir(parents=True)
    note = know / "notes" / "probe-note.md"
    note.write_text(kw.NOTE)
    (data / "user").mkdir(parents=True)
    (data / "user" / "metadata.json").write_text(json.dumps(meta))
    known = {"notes/probe-note.md": {"hash": ingest.compute_file_hash(note)}}
    (data / "user" / "user_state.json").write_text(json.dumps({"files": known}))
    found = stores.sync_examiner_store(
        data, know, kw.MODEL, None, space="cosine", check_only=True
    )
    assert (found.new, found.modified, found.deleted) == (new, [], [])
