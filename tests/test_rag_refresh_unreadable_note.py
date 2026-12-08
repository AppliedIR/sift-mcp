"""A refresh that can't read an examiner's note says so.

An edited note with one byte that isn't valid UTF-8 was read as no records:
the refresh dropped the note's old records from the examiner store and
replied success with no warning, so the note vanished from search unseen.
A folder the refresh can't list was read as empty: its notes were reported
deleted, their records dropped, and the reply was success.

Real chromadb (skipped where it isn't installed) with a stand-in embedding
model; the store and the knowledge folder are in scratch.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import os
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "packages/forensic-rag/src"
DIM = 8
MODEL = "BAAI/bge-base-en-v1.5"
NOTE = "Lateral movement used PsExec from the jump host at 03:12."
EDITED = "Lateral movement used WMI from the jump host at 03:53."
REL = "notes/probe-note.md"
# how an unlistable folder's line ends (the warning stays true when the folder moved)
FOLDER_KEPT = (
    "its files weren't read, and their records are kept, unless the knowledge "
    "folder has moved since they were written."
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
    """The rag_mcp modules with the stand-in model, a shipped store in
    scratch, and a knowledge folder holding one examiner note."""
    pytest.importorskip("chromadb")
    st = pytest.importorskip("sentence_transformers")
    monkeypatch.setenv("ANONYMIZED_TELEMETRY", "False")
    for var in ("RAG_INDEX_DIR", "RAG_MODEL_NAME", "RAG_KNOWLEDGE_DIR"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.syspath_prepend(str(SRC))
    monkeypatch.setattr(st, "SentenceTransformer", FakeModel)
    mods = {
        n: importlib.import_module(f"rag_mcp.{n}")
        for n in ("utils", "stores", "refresh")
    }
    monkeypatch.setattr(mods["refresh"], "SentenceTransformer", FakeModel)
    pkg = tmp_path / "pkg" / "data"
    pkg.mkdir(parents=True)
    for n in ("utils", "stores"):
        monkeypatch.setattr(mods[n], "PACKAGE_DATA_DIR", pkg)

    know = tmp_path / "knowledge"
    (know / "notes").mkdir(parents=True)
    (know / REL).write_text(NOTE)
    monkeypatch.setenv("RAG_KNOWLEDGE_DIR", str(know))

    data = tmp_path / "data"
    import chromadb

    client = chromadb.PersistentClient(path=str(data / "chroma"))
    col = client.create_collection("ir_knowledge", metadata={"hnsw:space": "cosine"})
    shipped = "Sigma rule for PsExec service install."
    col.add(
        ids=["sigma_0"],
        documents=[shipped],
        metadatas=[{"source": "sigma"}],
        embeddings=[_vector(shipped)],
    )
    client.close()
    (data / "metadata.json").write_text(
        json.dumps({"model": MODEL, "record_count": 1, "sources": ["sigma"]})
    )

    class Rig:
        pass

    rig = Rig()
    rig.__dict__.update(mods)
    rig.know, rig.data = know, data
    return rig


def _refresh(rig):
    return rig.refresh.refresh(skip_online=True, no_bundled=True, data_dir=rig.data)


def _user(rig) -> dict[str, str]:
    import chromadb

    client = chromadb.PersistentClient(path=str(rig.data / "user" / "chroma"))
    try:
        got = client.get_collection("user_knowledge").get(include=["documents"])
        return dict(zip(got["ids"], got["documents"], strict=True))
    finally:
        client.close()


def _said(result) -> list[str]:
    return result.warnings + result.errors


def _break_one_byte(path: Path) -> None:
    raw = path.read_bytes()
    path.write_bytes(raw[:10] + b"\xff" + raw[10:])


def test_a_readable_edit_replaces_the_note_s_records(rig):
    assert _refresh(rig).status == "success"
    assert list(_user(rig).values()) == [NOTE]
    (rig.know / REL).write_text(EDITED)
    result = _refresh(rig)
    assert result.status == "success", _said(result)
    assert list(_user(rig).values()) == [EDITED]


def test_an_unreadable_edit_is_not_a_silent_success(rig):
    assert _refresh(rig).status == "success"
    assert list(_user(rig).values()) == [NOTE]
    _break_one_byte(rig.know / REL)
    result = _refresh(rig)
    kept = NOTE in _user(rig).values()
    assert kept or result.status != "success" or _said(result), (
        f"the note's records are gone and the refresh said {result.status} "
        f"with nothing else: {_said(result)}"
    )


def test_an_unreadable_edit_names_the_note(rig):
    assert _refresh(rig).status == "success"
    _break_one_byte(rig.know / REL)
    result = _refresh(rig)
    assert any("probe-note.md" in line for line in _said(result)), _said(result)


def test_an_unreadable_note_leaves_the_other_notes_indexed(rig):
    """A control: the note beside an unreadable one is indexed."""
    (rig.know / "notes" / "other-note.md").write_text(EDITED)
    _break_one_byte(rig.know / REL)
    result = _refresh(rig)
    assert EDITED in _user(rig).values(), _said(result)


def _lock(folder: Path, mode: int = 0) -> None:
    """Make the folder unlistable, failing loudly where that can't hold:
    root reads a mode-000 folder, so the row would show nothing."""
    if os.geteuid() == 0:
        pytest.fail("runs as root, which reads an unreadable folder: run as a user")
    folder.chmod(mode)
    if os.access(folder, os.R_OK):
        folder.chmod(0o755)
        pytest.fail(f"{folder} is still readable after chmod 0")


def test_a_second_refresh_of_a_readable_folder_keeps_its_note(rig):
    assert _refresh(rig).status == "success"
    result = _refresh(rig)
    assert result.status in ("success", "no_changes"), _said(result)
    assert result.documents_deleted == 0
    assert list(_user(rig).values()) == [NOTE]


def test_an_unreadable_folder_is_not_a_silent_success(rig):
    assert _refresh(rig).status == "success"
    assert list(_user(rig).values()) == [NOTE]
    folder = rig.know / "notes"
    _lock(folder)
    try:
        result = _refresh(rig)
    finally:
        folder.chmod(0o755)
    kept = NOTE in _user(rig).values()
    assert kept or result.status != "success" or _said(result), (
        f"the folder's note is gone ({result.documents_deleted} reported deleted) "
        f"and the refresh said {result.status} with nothing else: {_said(result)}"
    )


def _shipped(rig) -> list[str]:
    import chromadb

    client = chromadb.PersistentClient(path=str(rig.data / "chroma"))
    try:
        got = client.get_collection("ir_knowledge").get(include=["documents"])
        return got["documents"]
    finally:
        client.close()


def test_an_unlistable_folder_in_bundled_knowledge_keeps_its_records(rig):
    """The bundled phase (the default refresh) read such a folder as empty
    and deleted its records; they are unknown, not gone."""
    bundled = rig.know / "vendor"
    (bundled / "sub").mkdir(parents=True)
    (bundled / ".bundled").write_text("")
    (bundled / "sub" / "ref.md").write_text(EDITED)
    first = rig.refresh.refresh(skip_online=True, data_dir=rig.data)
    assert EDITED in _shipped(rig), _said(first)
    folder = bundled / "sub"
    if os.geteuid() == 0:
        pytest.fail("runs as root, which reads an unreadable folder: run as a user")
    folder.chmod(0o311)  # searchable, so its own paths stat; not listable
    try:
        result = rig.refresh.refresh(skip_online=True, data_dir=rig.data)
    finally:
        folder.chmod(0o755)
    assert EDITED in _shipped(rig), (result.documents_deleted, _said(result))
    said = [line for line in _said(result) if line.startswith("vendor/sub: ")]
    assert said and said[0].endswith(FOLDER_KEPT), _said(result)


def test_the_download_sync_names_an_unlistable_bundled_folder(rig, capsys):
    """After a download, the examiner-store sync prints what it couldn't
    list, as the refresh result names it, and the bundled check counts none
    of that folder's files as removed (no drift, so no refresh)."""
    dl = importlib.import_module("rag_mcp.scripts.download_index")
    bundled = rig.know / "vendor"
    (bundled / "sub").mkdir(parents=True)
    (bundled / ".bundled").write_text("")
    (bundled / "sub" / "ref.md").write_text(EDITED)
    first = rig.refresh.refresh(skip_online=True, data_dir=rig.data)
    assert EDITED in _shipped(rig), _said(first)
    folder = bundled / "sub"
    _lock(folder, 0o311)  # searchable, so its own paths stat; not listable
    capsys.readouterr()
    try:
        dl._sync_examiner_store(rig.data)
        drift = dl._bundled_drift(rig.data)
    finally:
        folder.chmod(0o755)
    out = capsys.readouterr().out
    said = [ln for ln in out.splitlines() if ln.startswith("  vendor/sub: ")]
    assert said and "the folder couldn't be listed (" in said[0], out
    assert said[0].endswith(FOLDER_KEPT), out
    assert "  Removed: " not in out, out
    assert drift is False
    assert EDITED in _shipped(rig)


def test_an_unreadable_folder_is_named(rig):
    assert _refresh(rig).status == "success"
    folder = rig.know / "notes"
    _lock(folder)
    try:
        result = _refresh(rig)
    finally:
        folder.chmod(0o755)
    said = [line for line in _said(result) if line.startswith("notes: ")]
    assert said and said[0].endswith(FOLDER_KEPT), _said(result)
