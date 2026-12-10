"""The examiner's knowledge-folder documents live in their own store.

One collection held the shipped knowledge and the examiner's documents. A
re-download replaced it and dropped the examiner's records; lite's state files
sat in the package directory whatever the data directory was, so a document
lost there was never embedded again; a release build bundled the builder's
own documents; and the examiner's best match was missed in the 22k-record
graph. Now user/ holds the examiner store, built from the folder and
committed by its metadata.json; writers commit it before they remove the old
copies from the shipped store; and search merges both, marked by origin.

Real chromadb (skipped where it isn't installed) with a stand-in embedding
model; the package's data directory is redirected to scratch, so no test
writes into the source tree.
"""

from __future__ import annotations

import hashlib
import importlib
import inspect
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "packages/forensic-rag/src"
DIM = 8
MODEL = "BAAI/bge-base-en-v1.5"
OTHER_MODEL = "BAAI/bge-small-en-v1.5"
NOTE = "Lateral movement used PsExec from the jump host at 03:12."
EDITED = "Lateral movement used WMI from the jump host at 03:53."
REF = "Bundled reference: event 4624 logon types."
GUIDE = (
    'Tell the examiner once; the "Knowledge index" section of the Valhuntir '
    "updating guide (docs/updating.md) gives the examiner the steps."
)
UNFINISHED = (
    "The examiner's knowledge-folder documents may be missing from knowledge "
    "search: the last update of their store didn't finish. Use the results it "
    f"returns. {GUIDE}"
)
EMBEDDED_UNLIKE = (
    "The examiner's knowledge-folder documents are missing from knowledge search: "
    "their store was embedded with a different model or distance setting than the "
    f"shipped sources. Use the results it returns. {GUIDE}"
)


def _vector(text: str) -> list[float]:
    digest = hashlib.sha256(text.encode()).digest()
    return [b / 255 + 0.01 for b in digest[:DIM]]


class _Embedded(list):
    def tolist(self):
        return list(self)


class FakeModel:
    def __init__(self, name: str = "") -> None:
        self.name = name

    def encode(self, texts):
        if isinstance(texts, str):
            return _Embedded(_vector(texts))
        return _Embedded(_Embedded(_vector(t)) for t in texts)


@pytest.fixture
def rig(tmp_path, monkeypatch):
    """The rag_mcp modules with the stand-in model, the package data dir in
    scratch, and an install: a shipped store, a bundled knowledge file and
    the examiner's note."""
    pytest.importorskip("chromadb")
    st = pytest.importorskip("sentence_transformers")
    monkeypatch.setenv("ANONYMIZED_TELEMETRY", "False")
    for var in ("RAG_INDEX_DIR", "RAG_MODEL_NAME", "RAG_KNOWLEDGE_DIR"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.syspath_prepend(str(SRC))
    monkeypatch.setattr(st, "SentenceTransformer", FakeModel)
    mods = {
        n: importlib.import_module(f"rag_mcp.{n}")
        for n in ("utils", "ingest", "stores", "refresh", "build", "index", "status")
    }
    mods["download"] = importlib.import_module("rag_mcp.scripts.download_index")
    for n in ("refresh", "build", "index"):
        monkeypatch.setattr(mods[n], "SentenceTransformer", FakeModel)
    pkg = tmp_path / "pkg" / "data"
    pkg.mkdir(parents=True)
    for n in ("utils", "stores"):
        monkeypatch.setattr(mods[n], "PACKAGE_DATA_DIR", pkg)

    know = tmp_path / "knowledge"
    (know / "AppliedIR").mkdir(parents=True)
    (know / "AppliedIR" / ".bundled").touch()
    (know / "AppliedIR" / "ref.md").write_text(REF)
    (know / "notes").mkdir()
    (know / "notes" / "probe-note.md").write_text(NOTE)
    monkeypatch.setenv("RAG_KNOWLEDGE_DIR", str(know))
    data = tmp_path / "data"

    class Rig:
        pass

    rig = Rig()
    rig.__dict__.update(mods)
    rig.pkg, rig.know, rig.data, rig.tmp = pkg, know, data, tmp_path
    return rig


def _client(path: Path):
    import chromadb

    return chromadb.PersistentClient(path=str(path))


def _legacy_install(rig, examiner: bool = True) -> None:
    """The layout before this change: one store, one state file; with
    examiner=True the note was refreshed into the shipped store."""
    data = rig.data
    (data / "chroma").mkdir(parents=True)
    client = _client(data / "chroma")
    col = client.create_collection("ir_knowledge", metadata={"hnsw:space": "cosine"})
    records = {
        "sigma_0": ("Sigma rule for PsExec service install.", {"source": "sigma"}),
        "user_ref_0": (REF, {"source": "user_ref", "file": "AppliedIR/ref.md"}),
    }
    files = {
        "AppliedIR/ref.md": {
            "hash": rig.utils.compute_file_hash(rig.know / "AppliedIR" / "ref.md"),
            "record_ids": ["user_ref_0"],
        }
    }
    if examiner:
        path = rig.know / "notes" / "probe-note.md"
        records["user_probe-note_0"] = (
            NOTE,
            {"source": "user_probe-note", "file": str(path)},
        )
        files["notes/probe-note.md"] = {
            "hash": rig.utils.compute_file_hash(path),
            "record_ids": ["user_probe-note_0"],
        }
    col.add(
        ids=list(records),
        documents=[d for d, _ in records.values()],
        metadatas=[m for _, m in records.values()],
        embeddings=[_vector(d) for d, _ in records.values()],
    )
    client.close()
    (data / "metadata.json").write_text(
        json.dumps({"model": MODEL, "record_count": len(records), "sources": ["sigma"]})
    )
    (data / "user_state.json").write_text(json.dumps({"version": 1, "files": files}))


def _new_process() -> None:
    """Chroma caches one system per path in a process; refresh and build run
    as separate processes in use, so drop the cache between them here."""
    from chromadb.api.client import SharedSystemClient

    SharedSystemClient.clear_system_cache()


def _ids(path: Path, collection: str) -> dict[str, str]:
    client = _client(path)
    try:
        got = client.get_collection(collection).get(include=["documents"])
        return dict(zip(got["ids"], got["documents"], strict=True))
    finally:
        client.close()


def _shipped(rig) -> dict[str, str]:
    return _ids(rig.data / "chroma", "ir_knowledge")


def _user(rig) -> dict[str, str]:
    return _ids(rig.data / "user" / "chroma", "user_knowledge")


def _refresh(rig, **kw):
    return rig.refresh.refresh(skip_online=True, data_dir=rig.data, **kw)


def _search(rig, query: str, top_k: int = 5) -> dict:
    index = rig.index.RAGIndex(index_dir=rig.data)
    try:
        return index.search(query, top_k=top_k)
    finally:
        index._close_stores()


def _user_unchanged(rig):
    """user/'s state and commit files byte for byte, and its records.

    Chroma rewrites chroma.sqlite3 on every open, even one that only reads
    (measured), so the store's own files can't be compared byte for byte.
    """
    files = {
        f: (rig.data / "user" / f).read_bytes()
        for f in ("user_state.json", "metadata.json")
    }
    return files, _user(rig)


def _snapshot(rig) -> dict[str, str]:
    return {
        str(p.relative_to(rig.data)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(rig.data.rglob("*"))
        if p.is_file()
    }


# --- the one-time build and the commit ------------------------------------


def test_the_first_refresh_builds_the_examiner_store_from_the_folder(rig):
    _legacy_install(rig)
    result = _refresh(rig)
    assert result.status == "success", result.errors
    assert _user(rig) == {"user_probe-note_0": NOTE}
    assert _shipped(rig) == {
        "sigma_0": "Sigma rule for PsExec service install.",
        "user_ref_0": REF,
    }
    state = json.loads((rig.data / "user_state.json").read_text())
    assert list(state["files"]) == ["AppliedIR/ref.md"]
    meta = json.loads((rig.data / "user" / "metadata.json").read_text())
    assert (meta["model"], meta["hnsw:space"], meta["record_count"]) == (
        MODEL,
        "cosine",
        1,
    )
    found = _search(rig, NOTE)["results"]
    assert (found[0]["text"], found[0]["origin"]) == (NOTE, "user")


def test_a_second_run_with_no_change_rewrites_nothing(rig):
    _legacy_install(rig)
    _refresh(rig)
    files = ("user_state.json", "user/user_state.json", "user/metadata.json")
    before = {f: (rig.data / f).read_bytes() for f in files}
    ids = (_shipped(rig), _user(rig))
    _refresh(rig)
    assert {f: (rig.data / f).read_bytes() for f in files} == before
    assert (_shipped(rig), _user(rig)) == ids


def test_a_crash_before_the_commit_keeps_every_record_reachable(rig, monkeypatch):
    _legacy_install(rig)
    real = rig.stores.atomic_write_json

    def crash(path, data, *a, **k):
        if Path(path).name == "metadata.json" and Path(path).parent.name == "user":
            raise OSError("killed before the commit")
        return real(path, data, *a, **k)

    monkeypatch.setattr(rig.stores, "atomic_write_json", crash)
    assert _refresh(rig).status == "error"
    assert rig.stores.layout(rig.data) == "uncommitted"
    assert _shipped(rig)["user_probe-note_0"] == NOTE  # still reachable
    result = _search(rig, NOTE)
    assert "origin" not in result["results"][0] and "notice" not in result
    assert result["warning"] == UNFINISHED
    assert result["results"][0]["text"] == NOTE

    monkeypatch.setattr(rig.stores, "atomic_write_json", real)
    (rig.know / "notes" / "probe-note.md").write_text(EDITED)
    assert _refresh(rig).status == "success"
    assert _user(rig) == {"user_probe-note_0": EDITED}
    assert "user_probe-note_0" not in _shipped(rig)


def test_a_crash_after_the_commit_shows_no_duplicate_and_converges(rig, monkeypatch):
    _legacy_install(rig)
    real = rig.refresh.cleanup_shipped

    def crash(*a, **k):
        raise OSError("killed before the cleanup")

    monkeypatch.setattr(rig.refresh, "cleanup_shipped", crash)
    result = _refresh(rig)  # a warning now, not a raise: the commit stands
    said = [w for w in result.warnings if "killed before the cleanup" in w]
    assert said and said[0].startswith("Examiner store updated ("), result.warnings
    assert "failed: OSError: killed before the cleanup. " in said[0], said
    assert said[0].endswith(UNREAD_KEPT), said
    assert _shipped(rig)["user_probe-note_0"] == NOTE
    assert _user(rig)["user_probe-note_0"] == NOTE
    texts = [r["text"] for r in _search(rig, NOTE, top_k=10)["results"]]
    assert texts.count(NOTE) == 1

    monkeypatch.setattr(rig.refresh, "cleanup_shipped", real)
    _refresh(rig)
    assert "user_probe-note_0" not in _shipped(rig)


def test_a_first_refresh_keeps_an_unreadable_note_s_legacy_records(rig):
    """The first refresh after the upgrade can't read the note, so user/ gets
    no entry for it: its legacy records stay in the shipped store, as the
    warning says, until a refresh reads it into user/."""
    _legacy_install(rig)
    path = rig.know / "notes" / "probe-note.md"
    raw = path.read_bytes()
    path.write_bytes(raw[:10] + b"\xff" + raw[10:])
    result = _refresh(rig)
    said = [w for w in result.warnings if w.startswith("notes/probe-note.md: ")]
    assert said and "are kept" in said[0], result.warnings
    assert _shipped(rig).get("user_probe-note_0") == NOTE, result.warnings
    assert "user_probe-note_0" not in _user(rig)
    _refresh(rig)  # still unreadable: still kept
    assert _shipped(rig).get("user_probe-note_0") == NOTE
    path.write_text(NOTE)  # readable again: moved, then cleaned up
    _refresh(rig)
    assert _user(rig).get("user_probe-note_0") == NOTE
    assert "user_probe-note_0" not in _shipped(rig)


# how a refresh's cleanup-failed warning ends, word for word: its bundled
# check's removals are held
UNREAD_KEPT = (
    "Records of files and folders that couldn't be read are kept, unless the "
    "knowledge folder has moved since they were written. Shipped documents "
    "removed from the release are deleted at the next refresh."
)
QUALIFIER = "unless the knowledge folder has moved since they were written"


def test_every_kept_warning_takes_its_qualifier_from_one_constant(rig):
    """The cleanup-failed warning and the per-file and per-folder lines say
    "unless the knowledge folder has moved" in one constant's words, spelled
    once in the source, so they can't drift apart."""
    assert rig.stores.UNLESS_MOVED == QUALIFIER
    warnings = (
        rig.refresh.UNREAD_KEPT,
        rig.stores.KEPT_UNTIL_READ,
        rig.stores.FOLDER_KEPT,
    )
    assert all(QUALIFIER in text for text in warnings), warnings
    assert rig.refresh.UNREAD_KEPT == UNREAD_KEPT
    spelled = {
        name: inspect.getsource(getattr(rig, name)).count(QUALIFIER)
        for name in ("stores", "refresh")
    }
    assert spelled == {"stores": 1, "refresh": 0}, spelled


def test_a_failed_shipped_state_write_suspends_the_bundled_deletions(rig, monkeypatch):
    """The cleanup can't write the shipped state, so that state still lists
    the unreadable note: the bundled check would read it as a deleted bundled
    file and drop its records. It deletes nothing this refresh, and says so."""
    _legacy_install(rig)
    _break_the_note(rig.know)
    shipped_state = rig.data / "user_state.json"
    real = rig.stores.atomic_write_json

    def write(path, data, *args, **kwargs):
        if Path(path) == shipped_state:
            raise OSError("read-only")
        return real(path, data, *args, **kwargs)

    monkeypatch.setattr(rig.stores, "atomic_write_json", write)
    result = _refresh(rig)
    _phases_ran(rig, result)
    said = [w for w in result.warnings if "failed: OSError: read-only" in w]
    assert said and said[0].endswith(UNREAD_KEPT), result.warnings
    assert _shipped(rig).get("user_probe-note_0") == NOTE, result.warnings
    assert result.documents_deleted == 0, result.documents_deleted


def test_a_removed_bundled_document_is_still_deleted_when_the_cleanup_works(rig):
    """The control: with the cleanup done, the bundled check deletes a bundled
    document that is gone, in the same refresh."""
    _legacy_install(rig)
    (rig.know / "AppliedIR" / "ref.md").unlink()
    result = _refresh(rig)
    _phases_ran(rig, result)
    assert not [w for w in result.warnings if UNREAD_KEPT in w], result.warnings
    assert "user_ref_0" not in _shipped(rig)


# what the refresh says of an unreadable note's earlier records, word for word
KEPT = (
    "Its earlier records are kept, unless the knowledge folder has moved since "
    "they were written; it is added again once it can be read."
)


def _break_the_note(know: Path) -> None:
    path = know / "notes" / "probe-note.md"
    raw = path.read_bytes()
    path.write_bytes(raw[:10] + b"\xff" + raw[10:])


# how a note that couldn't be opened is named, word for word
NOT_OPENED = "{}: not indexed: [Errno 13] Permission denied: '{}'. " + KEPT


def _unopenable(path: Path) -> None:
    if os.geteuid() == 0:
        pytest.fail("runs as root, which reads an unreadable file: run as a user")
    path.chmod(0)
    if os.access(path, os.R_OK):
        path.chmod(0o644)
        pytest.fail(f"{path} is still readable after chmod 0")


# what the lines say when the store was built again and no store holds the
# note's or the folder's records, word for word
NOT_SEARCHABLE = "It isn't searchable until it can be read; it is added again then."
FOLDER_KEPT = (
    "its files weren't read, and their records are kept, unless the knowledge "
    "folder has moved since they were written."
)
FOLDER_NOT_SEARCHABLE = (
    "its files weren't read, and aren't searchable until it can be listed; "
    "they are added again then."
)


def _line(result, rel: str) -> str:
    said = [w for w in result.warnings if w.startswith(f"{rel}: ")]
    assert len(said) == 1, result.warnings
    return said[0]


def _uncommit(rig) -> None:
    """A committed examiner store loses its commit point (an update that
    stopped part way), so the next refresh empties it and builds it again."""
    (rig.data / "user" / "metadata.json").unlink()
    _user(rig)  # its store is still there: reading a missing one raises


def _lock_notes(rig) -> Path:
    folder = rig.know / "notes"
    if os.geteuid() == 0:
        pytest.fail("runs as root, which lists an unlistable folder: run as a user")
    folder.chmod(0o311)  # searchable, so its own paths stat; not listable
    return folder


def test_a_committed_store_says_an_unreadable_note_s_records_are_kept(rig):
    """The committed path: the note's records are in the examiner store, and
    the line says they are kept."""
    _legacy_install(rig)
    assert _refresh(rig).status == "success"
    _break_the_note(rig.know)
    result = _refresh(rig)
    assert _line(result, "notes/probe-note.md").endswith(KEPT)
    assert _user(rig).get("user_probe-note_0") == NOTE


def test_a_rebuilt_store_says_an_unreadable_note_isn_t_searchable(rig):
    """The examiner store was committed, then lost its commit point; the
    refresh empties it and builds it again, and the note can't be read. No
    store holds its records any more, so the line doesn't say they are kept:
    it says the note isn't searchable until it can be read."""
    _legacy_install(rig)
    assert _refresh(rig).status == "success"
    assert "user_probe-note_0" not in _shipped(rig)
    _uncommit(rig)
    _break_the_note(rig.know)
    result = _refresh(rig)
    line = _line(result, "notes/probe-note.md")
    assert "kept" not in line, line
    assert line.endswith(NOT_SEARCHABLE), line
    assert "user_probe-note_0" not in _user(rig)
    assert "user_probe-note_0" not in _shipped(rig)


def test_a_rebuilt_store_says_kept_while_the_shipped_store_holds_the_note(rig):
    """The note couldn't be read at the first refresh after the upgrade, so
    its legacy records stayed in the shipped store. The examiner store then
    loses its commit point and is built again: the shipped store still holds
    the note's records, so the line says they are kept."""
    _legacy_install(rig)
    _break_the_note(rig.know)
    _refresh(rig)  # commits the examiner store, nothing new in it
    _uncommit(rig)
    result = _refresh(rig)
    assert _line(result, "notes/probe-note.md").endswith(KEPT)
    assert _shipped(rig).get("user_probe-note_0") == NOTE


def test_a_rebuilt_store_says_an_unlistable_folder_s_notes_aren_t_searchable(rig):
    """As for a note: no store holds the folder's records once the examiner
    store is built again, so its line doesn't say they are kept."""
    _legacy_install(rig)
    assert _refresh(rig).status == "success"
    _uncommit(rig)
    folder = _lock_notes(rig)
    try:
        result = _refresh(rig)
    finally:
        folder.chmod(0o755)
    line = _line(result, "notes")
    assert "kept" not in line, line
    assert line.endswith(FOLDER_NOT_SEARCHABLE), line
    assert "user_probe-note_0" not in _user(rig)
    assert "user_probe-note_0" not in _shipped(rig)


def test_a_rebuilt_store_says_kept_while_the_shipped_store_holds_the_folder(rig):
    """The folder couldn't be listed at the first refresh after the upgrade,
    so the shipped store kept its notes' legacy records; built again, the
    examiner store holds none, and the line says the shipped ones are kept."""
    _legacy_install(rig)
    folder = _lock_notes(rig)
    try:
        _refresh(rig)  # commits the examiner store, nothing new in it
        _uncommit(rig)
        result = _refresh(rig)
    finally:
        folder.chmod(0o755)
    assert _line(result, "notes").endswith(FOLDER_KEPT)
    assert _shipped(rig).get("user_probe-note_0") == NOTE


ADDED_WHEN_READ = "It is added again once it can be read."
FOLDER_ADDED_WHEN_LISTED = (
    "its files weren't read; they are added again once it can be listed."
)


def _shipped_unreadable_once(rig, monkeypatch) -> None:
    """The first ask of the shipped store's examiner records (the warning's)
    raises; the cleanup after it reads the store as before."""
    real = rig.stores.held_by_unread
    calls = []

    def once(*args, **kwargs):
        calls.append(1)
        if len(calls) == 1:
            raise OSError("synthetic: the shipped store couldn't be read")
        return real(*args, **kwargs)

    monkeypatch.setattr(rig.stores, "held_by_unread", once)


def test_a_rebuilt_store_that_can_t_ask_the_shipped_store_claims_neither(
    rig, monkeypatch
):
    """Built again, and the shipped store can't be asked what it holds for
    the note: the line says neither that its records are kept nor that it
    isn't searchable, only that it is added again once it can be read."""
    _legacy_install(rig)
    _break_the_note(rig.know)
    _refresh(rig)  # commits the examiner store, nothing new in it
    _uncommit(rig)
    _shipped_unreadable_once(rig, monkeypatch)
    line = _line(_refresh(rig), "notes/probe-note.md")
    assert KEPT not in line and NOT_SEARCHABLE not in line, line
    assert "kept" not in line and "searchable" not in line, line
    assert line.endswith(ADDED_WHEN_READ), line


def test_a_rebuilt_store_that_can_t_ask_the_shipped_store_claims_neither_for_a_folder(
    rig, monkeypatch
):
    """As for a note, for a folder that couldn't be listed."""
    _legacy_install(rig)
    folder = _lock_notes(rig)
    try:
        _refresh(rig)  # commits the examiner store, nothing new in it
        _uncommit(rig)
        _shipped_unreadable_once(rig, monkeypatch)
        result = _refresh(rig)
    finally:
        folder.chmod(0o755)
    line = _line(result, "notes")
    assert FOLDER_KEPT not in line and FOLDER_NOT_SEARCHABLE not in line, line
    assert "kept" not in line and "searchable" not in line, line
    assert line.endswith(FOLDER_ADDED_WHEN_LISTED), line


def test_a_check_over_an_unopenable_known_note_names_it_and_completes(rig):
    """A check hashes each known file to find the modified ones; a note it
    can't open is named as a refresh names it, and the check completes."""
    _legacy_install(rig)
    assert _refresh(rig).status == "success"
    path = rig.know / "notes" / "probe-note.md"
    _unopenable(path)
    try:
        result = _refresh(rig, check_only=True)
    finally:
        path.chmod(0o644)
    assert result.status != "error", result.errors
    said = NOT_OPENED.format("notes/probe-note.md", path)
    assert said in result.warnings, result.warnings
    assert result.documents_modified == 0, result


def test_a_build_names_an_unopenable_note_in_its_warnings(rig):
    """A build syncs the examiner store as a refresh does, and names a note it
    can't open in its warnings as a refresh does; the note's records stay."""
    _legacy_install(rig)
    assert _refresh(rig).status == "success"
    path = rig.know / "notes" / "probe-note.md"
    _unopenable(path)
    _new_process()
    try:
        result = rig.build.build(skip_online=True, data_dir=rig.data)
    finally:
        path.chmod(0o644)
    assert result.status == "success", result.errors
    said = NOT_OPENED.format("notes/probe-note.md", path)
    assert said in result.warnings, result.warnings
    assert _user(rig).get("user_probe-note_0") == NOTE


def test_the_same_folder_spelled_another_way_keeps_the_legacy_records(rig, monkeypatch):
    """The legacy records name the folder absolutely; this refresh is given
    it relatively (--knowledge-dir knowledge). One folder: still held."""
    _legacy_install(rig)
    _break_the_note(rig.know)
    monkeypatch.chdir(rig.know.parent)
    result = _refresh(rig, knowledge_dir=Path(rig.know.name))
    said = [w for w in result.warnings if w.startswith("notes/probe-note.md: ")]
    assert said and said[0].endswith(KEPT), result.warnings
    assert _shipped(rig).get("user_probe-note_0") == NOTE, result.warnings


def test_a_legacy_record_whose_file_loops_is_kept_and_the_refresh_completes(rig):
    """A legacy record's file is a symlink loop, which Path.resolve() raises
    on (RuntimeError to 3.12, OSError after), beside an unreadable note: the
    refresh runs every phase, and the record it can't place is kept."""
    _legacy_install(rig)
    loop, back = rig.tmp / "loop-a", rig.tmp / "loop-b"
    loop.symlink_to(back)
    back.symlink_to(loop)
    client = _client(rig.data / "chroma")
    client.get_collection("ir_knowledge").add(
        ids=["user_loop_0"],
        documents=[EDITED],
        metadatas=[{"source": "user_loop", "file": str(loop / "x.md")}],
        embeddings=[_vector(EDITED)],
    )
    client.close()
    _break_the_note(rig.know)
    result = _refresh(rig)
    assert result.status in ("success", "no_changes"), (result.status, result.errors)
    refreshed = json.loads((rig.data / "metadata.json").read_text())
    assert "refreshed" in refreshed, refreshed  # phase 4 ran
    assert _shipped(rig).get("user_loop_0") == EDITED  # unknown: held
    assert _shipped(rig).get("user_probe-note_0") == NOTE


def test_a_resolve_that_returns_the_loop_unresolved_holds_the_record(rig, monkeypatch):
    """Python 3.13's resolve returns a looping link as it is, raising nothing
    (modelled here, so the row runs on 3.10-3.12 too): resolution didn't
    finish, so the record can't be placed and is held."""
    _legacy_install(rig)
    loop, back = rig.tmp / "loop-a", rig.tmp / "loop-b"
    loop.symlink_to(back)
    back.symlink_to(loop)
    client = _client(rig.data / "chroma")
    client.get_collection("ir_knowledge").add(
        ids=["user_loop_0"],
        documents=[EDITED],
        metadatas=[{"source": "user_loop", "file": str(loop)}],
        embeddings=[_vector(EDITED)],
    )
    client.close()
    real = Path.resolve

    def unfinished(self, strict=False):
        return self if self == loop else real(self, strict=strict)

    monkeypatch.setattr(Path, "resolve", unfinished)
    _break_the_note(rig.know)
    result = _refresh(rig)
    _phases_ran(rig, result)
    assert _shipped(rig).get("user_loop_0") == EDITED  # unknown: held


def test_a_legacy_record_whose_file_is_a_dangling_link_is_cleaned_up(rig):
    """A dangling link (its target removed) resolves, as far as it goes, to
    where its target was: a moved file, not an unknown one, so beside an
    unreadable note it is NOT held, as before the strict-first resolve."""
    _legacy_install(rig)
    target, link = rig.tmp / "gone.md", rig.tmp / "dangling.md"
    target.write_text(EDITED)
    link.symlink_to(target)
    target.unlink()
    client = _client(rig.data / "chroma")
    client.get_collection("ir_knowledge").add(
        ids=["user_dangling_0"],
        documents=[EDITED],
        metadatas=[{"source": "user_dangling", "file": str(link)}],
        embeddings=[_vector(EDITED)],
    )
    client.close()
    _break_the_note(rig.know)
    result = _refresh(rig)
    _phases_ran(rig, result)
    assert "user_dangling_0" not in _shipped(rig)
    assert _shipped(rig).get("user_probe-note_0") == NOTE  # the unread note: held


def test_a_symlinked_knowledge_folder_still_holds_after_resolving(rig):
    """The control: the folder reached through a link resolves to the one
    the legacy records name, so the unreadable note's records are held."""
    _legacy_install(rig)
    link = rig.tmp / "knowledge-link"
    link.symlink_to(rig.know, target_is_directory=True)
    _break_the_note(rig.know)
    result = _refresh(rig, knowledge_dir=link)
    said = [w for w in result.warnings if w.startswith("notes/probe-note.md: ")]
    assert said and said[0].endswith(KEPT), result.warnings
    assert _shipped(rig).get("user_probe-note_0") == NOTE, result.warnings


def _phases_ran(rig, result) -> None:
    """The refresh returned, and its last phase (metadata.json) ran."""
    assert result.status in ("success", "no_changes"), (result.status, result.errors)
    refreshed = json.loads((rig.data / "metadata.json").read_text())
    assert "refreshed" in refreshed, refreshed


def test_an_unsearchable_legacy_folder_is_held_and_the_refresh_completes(rig):
    """notes/ is mode 000: the cleanup can't tell whether a legacy entry in it
    is bundled (a stat inside raises, before Python 3.13), so it holds it."""
    _legacy_install(rig)
    folder = rig.know / "notes"
    if os.geteuid() == 0:
        pytest.fail("runs as root, which reads an unreadable folder: run as a user")
    folder.chmod(0)
    try:
        if os.access(folder, os.R_OK):
            pytest.fail(f"{folder} is still readable after chmod 0")
        result = _refresh(rig)
    finally:
        folder.chmod(0o755)
    _phases_ran(rig, result)
    assert _shipped(rig).get("user_probe-note_0") == NOTE, result.warnings


def test_a_shipped_state_that_is_not_utf8_is_a_warning_and_the_phases_run(rig):
    """The shipped store's user_state.json can't be decoded: the cleanup and
    the bundled check say so, delete nothing, and the refresh goes on."""
    _legacy_install(rig)
    (rig.data / "user_state.json").write_bytes(b'{"version": 1, "files": {"\xff": 1}}')
    result = _refresh(rig)
    _phases_ran(rig, result)
    said = [w for w in result.warnings if "UnicodeDecodeError" in w]
    assert said and said[0].startswith("Examiner store updated ("), result.warnings
    assert _shipped(rig).get("user_ref_0") == REF  # nothing removed
    assert _shipped(rig).get("user_probe-note_0") == NOTE
    assert _user(rig).get("user_probe-note_0") == NOTE


def test_a_moved_folder_s_records_go_even_when_the_cleanup_then_fails(rig, monkeypatch):
    """The knowledge folder moved, the note can't be read, and the cleanup
    fails after its batch delete (at the package state's rename): the note's
    old-path records are gone, and the warning's qualifier is why that's true."""
    _legacy_install(rig)
    moved = rig.tmp / "moved-knowledge"
    rig.know.rename(moved)
    _break_the_note(moved)
    package_state = rig.pkg / "user_state.json"
    package_state.write_text('{"version": 1, "files": {}}')
    real = Path.rename

    def rename(self, target):
        if self == package_state:
            raise OSError("rename refused")
        return real(self, target)

    monkeypatch.setattr(Path, "rename", rename)
    result = _refresh(rig, knowledge_dir=moved)
    _phases_ran(rig, result)
    said = [w for w in result.warnings if "failed: OSError: rename refused" in w]
    assert said and said[0].endswith(UNREAD_KEPT), result.warnings
    assert QUALIFIER in said[0], said
    assert "user_probe-note_0" not in _shipped(rig)


def test_a_moved_folder_s_legacy_records_are_still_cleaned_up(rig):
    """The control: the legacy records name a folder that is gone (moved), so
    nothing holds them, and they are cleaned up as before."""
    _legacy_install(rig)
    moved = rig.tmp / "moved-knowledge"
    rig.know.rename(moved)
    _break_the_note(moved)
    result = _refresh(rig, knowledge_dir=moved)
    said = [w for w in result.warnings if w.startswith("notes/probe-note.md: ")]
    # named as unreadable in the new place; no store holds its records now
    assert said and said[0].endswith(NOT_SEARCHABLE), result.warnings
    assert "user_probe-note_0" not in _shipped(rig)
    assert "user_probe-note_0" not in _user(rig)


def test_a_first_refresh_moves_a_readable_note_and_cleans_its_legacy_records(rig):
    """The control: a note the refresh reads moves to user/, as before."""
    _legacy_install(rig)
    result = _refresh(rig)
    assert not [w for w in result.warnings if w.startswith("notes/")], result.warnings
    assert _user(rig).get("user_probe-note_0") == NOTE
    assert "user_probe-note_0" not in _shipped(rig)


def test_a_record_sharing_a_bundled_id_is_still_found(rig):
    """An examiner file named like a bundled file shares its record ids."""
    _legacy_install(rig, examiner=False)
    (rig.know / "notes" / "ref.md").write_text("My own notes on logon type 10.")
    _refresh(rig)
    assert _user(rig)["user_ref_0"] == "My own notes on logon type 10."
    origins = {(r["text"], r["origin"]) for r in _search(rig, REF, top_k=10)["results"]}
    assert (REF, "shipped") in origins
    assert ("My own notes on logon type 10.", "user") in origins


def test_a_lost_state_entry_still_replaces_the_file_s_old_records(rig):
    _legacy_install(rig, examiner=False)
    note = rig.know / "notes" / "probe-note.md"
    note.write_text("## one\n" + "a" * 900 + "\n## two\n" + "b" * 900)
    _refresh(rig)
    assert len([i for i in _user(rig) if i.startswith("user_probe-note_")]) == 2
    state_path = rig.data / "user" / "user_state.json"
    state = json.loads(state_path.read_text())
    state["files"].pop("notes/probe-note.md")
    state_path.write_text(json.dumps(state))
    note.write_text(EDITED)
    _refresh(rig)
    assert {i: d for i, d in _user(rig).items() if "probe-note" in i} == {
        "user_probe-note_0": EDITED
    }


def test_a_store_missing_a_listed_record_gets_the_file_again(rig):
    _legacy_install(rig)
    _refresh(rig)
    client = _client(rig.data / "user" / "chroma")
    client.get_collection("user_knowledge").delete(ids=["user_probe-note_0"])
    client.close()
    _refresh(rig)
    assert _user(rig) == {"user_probe-note_0": NOTE}


# --- lite: the state follows the data directory ---------------------------


def test_lite_a_new_document_is_one_document_and_one_record(rig, monkeypatch):
    _legacy_install(rig, examiner=False)
    monkeypatch.setenv("RAG_INDEX_DIR", str(rig.data))
    (rig.know / "notes" / "probe-note.md").unlink()
    rig.refresh.refresh(skip_online=True)
    (rig.know / "notes" / "probe-note.md").write_text(NOTE)
    result = rig.refresh.refresh(skip_online=True)
    assert (result.documents_added, result.records_added) == (1, 1)
    assert not (rig.pkg / "user_state.json").exists()


def test_lite_a_document_lost_before_the_upgrade_comes_back(rig, monkeypatch):
    """The package-dir state listed it; the index never held it."""
    _legacy_install(rig, examiner=False)
    monkeypatch.setenv("RAG_INDEX_DIR", str(rig.data))
    lost = {
        "notes/probe-note.md": {
            "hash": rig.utils.compute_file_hash(rig.know / "notes" / "probe-note.md"),
            "record_ids": ["user_probe-note_0"],
        }
    }
    (rig.pkg / "user_state.json").write_text(json.dumps({"version": 1, "files": lost}))
    rig.refresh.refresh(skip_online=True)
    assert _user(rig) == {"user_probe-note_0": NOTE}
    assert not (rig.pkg / "user_state.json").exists()
    assert (rig.pkg / "user_state.json.migrated").exists()


# --- build ----------------------------------------------------------------


def test_a_build_bundles_no_examiner_record_and_leaves_user_alone(rig):
    _legacy_install(rig)
    _refresh(rig)
    user_before = _user_unchanged(rig)
    _new_process()
    result = rig.build.build(skip_online=True, data_dir=rig.data)
    assert result.status == "success", result.errors
    assert _shipped(rig) == {"user_ref_0": REF}
    state = json.loads((rig.data / "user_state.json").read_text())
    assert list(state["files"]) == ["AppliedIR/ref.md"]
    assert _user_unchanged(rig) == user_before


def test_a_build_whose_shipped_cleanup_fails_says_the_examiner_store_was_updated(
    rig, monkeypatch
):
    """The examiner store is committed before the shipped store's cleanup, so
    a cleanup that fails then is named as that, never as "not updated"."""
    _legacy_install(rig)
    _new_process()

    def fails(*args, **kwargs):
        raise OSError("disk gone")

    monkeypatch.setattr(rig.build, "cleanup_shipped", fails)
    result = rig.build.build(skip_online=True, data_dir=rig.data)
    assert result.status == "error", result.errors
    said = [e for e in result.errors if e.startswith("Examiner store")]
    assert len(said) == 1, result.errors
    assert said[0].startswith("Examiner store updated ("), said[0]
    assert said[0].endswith("the shipped store failed: OSError: disk gone"), said[0]
    assert (rig.data / "user" / "metadata.json").is_file()  # it did commit


_READ_HNSW = """
import json, sys, chromadb
col = chromadb.PersistentClient(path=sys.argv[1]).get_collection("ir_knowledge")
conf = getattr(col, "configuration_json", None) or col.configuration
print(json.dumps(conf["hnsw"], default=str))
"""


def test_a_build_stores_its_hnsw_search_width_in_the_index(rig):
    """Chroma searches a collection with the HNSW settings stored in it, so the
    build stores them; a new process opening the built index reads them back."""
    _legacy_install(rig)
    _new_process()
    result = rig.build.build(skip_online=True, data_dir=rig.data)
    assert result.status == "success", result.errors
    _new_process()
    out = subprocess.run(
        [sys.executable, "-I", "-B", "-c", _READ_HNSW, str(rig.data / "chroma")],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert out.returncode == 0, out.stderr
    hnsw = json.loads(out.stdout.strip().splitlines()[-1])
    want = {"space": "cosine", "ef_construction": 100, "max_neighbors": 16}
    assert {k: hnsw.get(k) for k in want} == want
    assert hnsw.get("ef_search") == 1600


# --- download -------------------------------------------------------------


def _bundle(rig, extra: list[tuple[str, bytes]] = ()) -> Path:
    """A bundle made from a pristine shipped store, plus any extra members."""
    zstd = pytest.importorskip("zstandard")
    import io
    import tarfile

    src = rig.tmp / "bundle-src"
    _legacy_install_into(rig, src)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name in ("chroma", "metadata.json", "user_state.json"):
            tar.add(src / name, arcname=name)
        for name, data in extra:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    rel = rig.tmp / "release"
    rel.mkdir(exist_ok=True)
    (rel / "rag-index.tar.zst").write_bytes(
        zstd.ZstdCompressor().compress(buf.getvalue())
    )
    return rel


def _legacy_install_into(rig, path: Path) -> None:
    saved = rig.data
    rig.data = path
    try:
        _legacy_install(rig, examiner=False)
    finally:
        rig.data = saved


def _download(rig, monkeypatch, rel: Path) -> bool:
    dl = rig.download
    assets = [{"name": "rag-index.tar.zst", "url": str(rel / "rag-index.tar.zst")}]
    monkeypatch.setattr(dl, "ASSETS", ("rag-index.tar.zst",))
    monkeypatch.setattr(dl, "_fetch_release", lambda tag="latest": {"assets": assets})
    monkeypatch.setattr(
        dl,
        "_download_asset",
        lambda url, d: Path(d).write_bytes(Path(url).read_bytes()),
    )
    monkeypatch.setattr(dl, "_verify_index", lambda data_dir: True)
    return dl.download_index(rig.data)


def test_a_redownload_keeps_the_examiner_s_documents(rig, monkeypatch, capsys):
    _legacy_install(rig)
    assert _download(rig, monkeypatch, _bundle(rig)) is True
    assert _user(rig) == {"user_probe-note_0": NOTE}
    assert "user_probe-note_0" not in _shipped(rig)
    assert "1 record(s) kept" in capsys.readouterr().out
    found = _search(rig, NOTE)["results"]
    assert (found[0]["text"], found[0]["origin"]) == (NOTE, "user")


def test_a_bundle_s_user_members_are_skipped_and_named(rig, monkeypatch, capsys):
    _legacy_install(rig)
    _refresh(rig)
    before = _user_unchanged(rig)
    rel = _bundle(rig, [("user/user_state.json", b"{}"), ("notes.txt", b"x")])
    assert _download(rig, monkeypatch, rel) is True
    out = capsys.readouterr().out
    assert "Skipped (not part of the shipped index): user/user_state.json" in out
    assert "Skipped (not part of the shipped index): notes.txt" in out
    assert not (rig.data / "notes.txt").exists()
    assert _user_unchanged(rig) == before


def test_a_download_whose_examiner_sync_fails_extracts_nothing(
    rig, monkeypatch, capsys
):
    _legacy_install(rig)
    before = _snapshot(rig)

    def fail(*a, **k):
        raise RuntimeError("the model can't load")

    monkeypatch.setattr(rig.stores, "sync_examiner_store", fail)
    assert _download(rig, monkeypatch, _bundle(rig)) is False
    out = capsys.readouterr().out
    assert "python -m rag_mcp.refresh --skip-online" in out
    after = _snapshot(rig)
    assert {k: v for k, v in after.items() if not k.startswith("user/")} == {
        k: v for k, v in before.items() if not k.startswith("user/")
    }


class _NoModel:
    def __init__(self, *a, **k):
        raise OSError("couldn't connect to load the files")


@pytest.mark.parametrize("removed", [False, True], ids=["edited", "edited + removed"])
def test_a_download_whose_model_can_t_load_keeps_every_record(
    rig, monkeypatch, capsys, removed
):
    (rig.know / "notes" / "runbook.md").write_text(NOTE.replace("PsExec", "RDP"))
    _legacy_install(rig)
    _refresh(rig)
    before = _user_unchanged(rig)
    assert len(before[1]) == 2
    (rig.know / "notes" / "probe-note.md").write_text(EDITED)
    if removed:
        (rig.know / "notes" / "runbook.md").unlink()
    st = pytest.importorskip("sentence_transformers")
    monkeypatch.setattr(st, "SentenceTransformer", _NoModel)
    assert _download(rig, monkeypatch, _bundle(rig)) is False
    assert "Nothing was downloaded or changed" in capsys.readouterr().out
    assert _user_unchanged(rig) == before


# --- the model guard ------------------------------------------------------


@pytest.mark.parametrize("writer", ["refresh", "build", "download"])
def test_another_model_is_refused_before_anything_is_written(rig, monkeypatch, writer):
    _legacy_install(rig)
    before = _snapshot(rig)
    monkeypatch.setenv("RAG_MODEL_NAME", OTHER_MODEL)
    if writer == "refresh":
        result = _refresh(rig)
        ok, errors = result.status != "error", " ".join(result.errors)
    elif writer == "build":
        result = rig.build.build(skip_online=True, data_dir=rig.data)
        ok, errors = result.status != "error", " ".join(result.errors)
    else:
        ok, errors = _download(rig, monkeypatch, _bundle(rig)), ""
    assert not ok
    if errors:
        assert OTHER_MODEL in errors and MODEL in errors
    assert _snapshot(rig) == before
    assert not (rig.data / "user").exists()


# --- the reader -----------------------------------------------------------


def test_an_uncommitted_or_absent_examiner_store_searches_as_before(rig):
    _legacy_install(rig)
    before = _search(rig, NOTE)
    assert "origin" not in before["results"][0]
    assert "notice" not in before and "warning" not in before
    (rig.data / "user").mkdir()
    after = _search(rig, NOTE)
    assert after["results"] == before["results"]
    assert after["warning"] == UNFINISHED and "notice" not in after


@pytest.mark.parametrize("field, value", [("hnsw:space", "l2"), ("model", OTHER_MODEL)])
def test_an_examiner_store_embedded_differently_is_left_out(rig, field, value):
    _legacy_install(rig)
    _refresh(rig)
    meta_path = rig.data / "user" / "metadata.json"
    meta = json.loads(meta_path.read_text())
    meta[field] = value
    meta_path.write_text(json.dumps(meta))
    result = _search(rig, NOTE)
    assert all("origin" not in r for r in result["results"])
    assert NOTE not in [r["text"] for r in result["results"]]
    assert result["warning"] == EMBEDDED_UNLIKE


def test_stats_and_sources_cover_both_stores(rig):
    _legacy_install(rig)
    _refresh(rig)
    index = rig.index.RAGIndex(index_dir=rig.data)
    try:
        stats = index.get_stats()
        assert (stats["document_count"], stats["user_document_count"]) == (2, 1)
        assert (stats["model"], stats["user_model"]) == (MODEL, MODEL)
        assert stats["layout"] == "two-store"
        assert "user_probe-note" in index.sources()
        assert stats["user_sources"] == ["user_probe-note"]
    finally:
        index._close_stores()


def test_the_search_caveats_say_what_origin_user_means(rig):
    caveats = rig.__dict__.get("tool_metadata") or importlib.import_module(
        "rag_mcp.tool_metadata"
    )
    text = " ".join(caveats.TOOL_METADATA["search_knowledge"]["caveats"])
    assert "origin 'user'" in text


# --- status ---------------------------------------------------------------


def test_status_counts_the_shipped_store_and_reports_the_examiner_s(rig):
    _legacy_install(rig)
    _refresh(rig)
    status = rig.status.get_status(data_dir=rig.data, check_updates=False)
    assert status.document_count == 2
    assert (status.user_document_count, status.user_model, status.layout) == (
        1,
        MODEL,
        "two-store",
    )
    stores = {(d["file"], d["store"]) for d in status.watched_documents}
    assert stores == {("AppliedIR/ref.md", "shipped"), ("notes/probe-note.md", "user")}


def test_status_of_an_empty_shipped_store_beside_a_populated_examiner_store(rig):
    _legacy_install(rig)
    _refresh(rig)
    client = _client(rig.data / "chroma")
    col = client.get_collection("ir_knowledge")
    col.delete(ids=col.get(include=[])["ids"])
    client.close()
    status = rig.status.get_status(data_dir=rig.data, check_updates=False)
    assert (status.document_count, status.user_document_count) == (0, 1)


def test_with_no_bundled_the_shipped_store_still_drops_the_examiner_s_copies(rig):
    """The bundled pass is skipped, so the cleanup alone must do it."""
    _legacy_install(rig)
    assert _refresh(rig, no_bundled=True).status == "success"
    assert "user_probe-note_0" not in _shipped(rig)
    state = json.loads((rig.data / "user_state.json").read_text())
    assert list(state["files"]) == ["AppliedIR/ref.md"]


def test_a_build_whose_examiner_sync_fails_still_holds_no_examiner_record(
    rig, monkeypatch
):
    def fail(*a, **k):
        raise RuntimeError("the examiner store can't be written")

    monkeypatch.setattr(rig.build, "sync_examiner_store", fail)
    result = rig.build.build(skip_online=True, data_dir=rig.data)
    assert result.status == "error"
    assert _shipped(rig) == {"user_ref_0": REF}
    state = json.loads((rig.data / "user_state.json").read_text())
    assert list(state["files"]) == ["AppliedIR/ref.md"]


def test_two_same_stem_files_keep_the_first_and_stay_put(rig):
    """They share record ids; the first file's record stays, as it always
    has, and later runs don't swap it for the other's."""
    _legacy_install(rig, examiner=False)
    (rig.know / "notes" / "probe-note.md").unlink()
    (rig.know / "notes" / "a.md").write_text("Notes version of a.")
    (rig.know / "other").mkdir()
    (rig.know / "other" / "a.md").write_text("Other version of a.")
    _refresh(rig)
    assert _user(rig)["user_a_0"] == "Notes version of a."
    before = (rig.data / "user" / "metadata.json").read_bytes()
    _refresh(rig)
    assert _user(rig)["user_a_0"] == "Notes version of a."
    assert (rig.data / "user" / "metadata.json").read_bytes() == before


def test_cleanup_leaves_the_shipped_store_alone_while_uncommitted(rig):
    _legacy_install(rig)
    client = _client(rig.data / "chroma")
    try:
        col = client.get_collection("ir_knowledge")
        assert rig.stores.cleanup_shipped(rig.data, rig.know, col) == 0
        assert "user_probe-note_0" in col.get(include=[])["ids"]
    finally:
        client.close()
