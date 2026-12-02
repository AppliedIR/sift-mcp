"""An examiner note whose platform isn't text is stored with no platform.

A .json note in the knowledge folder can carry any metadata. A platform that
isn't text (true, 3) can't be compared with a platform filter, so the refresh
stores that note with no platform, where every platform filter keeps it, and
names the note and the reason in its result. A text platform is stored as
given. A note the store already holds with such a platform is stored again,
with no platform, at the next refresh; other unchanged notes aren't read
again.

Real chromadb with the stand-in embedding model from filtered_world.py; the
package data dir is redirected to scratch.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from rag_mcp import index as index_mod
from rag_mcp import refresh as refresh_mod
from rag_mcp import stores, utils
from rag_mcp.index import RAGIndex

from . import filtered_world as fw

Q = "schtasks scheduled task created on the host"
TYPED = f"Examiner note: {Q} WKSTN05 at 03:12."
WINDOWS = f"Examiner note: {Q} RD01 at 03:40."
PLAIN = f"Examiner note: {Q} and removed at 04:05."
SHIPPED_DOCS = {
    "sigma_0": (f"Sigma rule: {Q}.", {"source": "sigma"}),
    "elastic_0": (f"Elastic rule: {Q}.", {"source": "elastic"}),
    "atomic_0": (f"Atomic test: {Q} cron.", {"source": "atomic", "platform": "linux"}),
}


def _note(path, text, title, platform):
    meta = {"title": title}
    if platform is not None:
        meta["platform"] = platform
    path.write_text(json.dumps({"text": text, "metadata": meta}))


@pytest.fixture
def world(tmp_path, monkeypatch):
    """A shipped store, and three examiner notes: one whose platform is true,
    one for windows and one with no platform."""
    monkeypatch.setenv("ANONYMIZED_TELEMETRY", "False")
    for var in ("RAG_INDEX_DIR", "RAG_MODEL_NAME"):
        monkeypatch.delenv(var, raising=False)
    for mod in (refresh_mod, index_mod):
        monkeypatch.setattr(mod, "SentenceTransformer", fw.FakeModel)
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    for mod in (utils, stores):
        monkeypatch.setattr(mod, "PACKAGE_DATA_DIR", pkg)

    know = tmp_path / "knowledge"
    (know / "notes").mkdir(parents=True)
    _note(know / "notes" / "typed.json", TYPED, "typed note", True)
    _note(know / "notes" / "windows.json", WINDOWS, "windows note", "windows")
    (know / "notes" / "plain.md").write_text(PLAIN)
    monkeypatch.setenv("RAG_KNOWLEDGE_DIR", str(know))

    data = tmp_path / "data"
    client = fw._client(data / "chroma")
    col = client.create_collection(fw.SHIPPED, metadata={"hnsw:space": "cosine"})
    col.add(
        ids=list(SHIPPED_DOCS),
        documents=[d for d, _ in SHIPPED_DOCS.values()],
        metadatas=[m for _, m in SHIPPED_DOCS.values()],
        embeddings=[fw.vector(d) for d, _ in SHIPPED_DOCS.values()],
    )
    client.close()
    sources = sorted({m["source"] for _, m in SHIPPED_DOCS.values()})
    meta = {"model": fw.MODEL, "record_count": len(SHIPPED_DOCS), "sources": sources}
    (data / "metadata.json").write_text(json.dumps(meta))
    return SimpleNamespace(data=data, know=know)


def _refresh(world):
    return refresh_mod.refresh(
        skip_online=True, no_bundled=True, data_dir=world.data, knowledge_dir=world.know
    )


def _user_store(world):
    return fw._client(world.data / "user" / "chroma")


def _stored(world) -> dict[str, tuple[str, dict]]:
    """The examiner store's records: text -> (id, metadata)."""
    client = _user_store(world)
    try:
        got = client.get_collection(fw.USER).get(include=["documents", "metadatas"])
    finally:
        client.close()
    return {
        doc: (rid, meta or {})
        for rid, doc, meta in zip(
            got["ids"], got["documents"], got["metadatas"], strict=True
        )
    }


def _search(world, query, **kw):
    index = RAGIndex(index_dir=world.data)
    try:
        return index.search(query, **kw)
    finally:
        index._close_stores()


def _named(result, name):
    return [w for w in result.warnings if name in w]


def test_the_refresh_names_a_note_whose_platform_isnt_text(world):
    result = _refresh(world)
    assert result.status == "success", result.errors
    named = _named(result, "typed.json")
    assert len(named) == 1, result.warnings
    assert "platform" in named[0] and "text" in named[0], named
    assert not _named(result, "windows.json") and not _named(result, "plain.md")


def test_the_note_is_stored_with_no_platform(world):
    _refresh(world)
    assert "platform" not in _stored(world)[TYPED][1]


@pytest.mark.parametrize("platform", ["windows", "linux", "freebsd"])
def test_the_note_appears_in_a_platform_filtered_search(world, platform):
    _refresh(world)
    reply = _search(world, TYPED, top_k=10, platform=platform)
    found = [r for r in reply["results"] if r["text"] == TYPED]
    assert len(found) == 1, reply
    assert found[0]["platform"] == "", found


def test_a_platform_filtered_search_comes_back_full(world):
    """Five records are eligible for windows (two untagged shipped records, the
    untagged notes and the windows note); top_k 5 returns all five."""
    _refresh(world)
    reply = _search(world, Q, top_k=5, platform="windows")
    texts = {r["text"] for r in reply["results"]}
    assert len(reply["results"]) == 5, reply
    assert {TYPED, WINDOWS, PLAIN} <= texts, texts
    assert not any(r["platform"] == "linux" for r in reply["results"]), reply


ODD = f"Examiner note: {Q} on BUILD07 at 05:20."


@pytest.mark.parametrize(
    "value",
    [[], {}, ["linux"], 3, None],
    ids=["empty-list", "empty-object", "list", "number", "null"],
)
def test_a_note_whose_platform_is_any_other_json_value_is_stored_untagged(
    world, value
):
    """A list or an object isn't turned into text first ([] would be stored as
    "", ["linux"] as "linux"): every platform that isn't text in the note's
    file is taken off and named. The number and null rows are controls."""
    raw = {"text": ODD, "metadata": {"title": "odd note", "platform": value}}
    (world.know / "notes" / "odd.json").write_text(json.dumps(raw))
    result = _refresh(world)
    assert result.status == "success", result.errors
    assert "platform" not in _stored(world)[ODD][1], _stored(world)[ODD]
    named = _named(result, "odd.json")
    assert len(named) == 1 and repr(value) in named[0], result.warnings


def test_a_text_platform_is_stored_as_given(world):
    """Control: the windows note keeps its platform, and the filter still
    tells it apart."""
    _refresh(world)
    assert _stored(world)[WINDOWS][1]["platform"] == "windows"
    on = {r["text"] for r in _search(world, Q, top_k=10, platform="windows")["results"]}
    off = {r["text"] for r in _search(world, Q, top_k=10, platform="linux")["results"]}
    assert WINDOWS in on and WINDOWS not in off, (on, off)


def test_a_note_stored_before_with_such_a_platform_is_stored_again(world):
    """A store written before this change holds the note with platform true;
    the note's file is unchanged. The next refresh stores it with no platform
    and names it."""
    _refresh(world)
    rid, meta = _stored(world)[TYPED]
    client = _user_store(world)
    try:
        client.get_collection(fw.USER).update(
            ids=[rid], metadatas=[{**meta, "platform": True}]
        )
    finally:
        client.close()
    assert _stored(world)[TYPED][1]["platform"] is True
    result = _refresh(world)
    assert result.status in ("success", "no_changes"), result.errors
    assert "platform" not in _stored(world)[TYPED][1]
    assert _named(result, "typed.json"), result.warnings


def _set_stored_platform(world, text, platform):
    rid, meta = _stored(world)[text]
    client = _user_store(world)
    try:
        client.get_collection(fw.USER).update(
            ids=[rid], metadatas=[{**meta, "platform": platform}]
        )
    finally:
        client.close()
    assert _stored(world)[text][1]["platform"] == platform


@pytest.mark.parametrize("value", [{}, {"a": 1}], ids=["empty-object", "object"])
def test_a_note_stored_before_with_an_object_made_text_is_stored_again(world, value):
    """An earlier release stored an object platform made text: {} as "{}". The
    note's file is unchanged. The next refresh stores it with no platform and
    names it, and every platform filter keeps it."""
    raw = {"text": ODD, "metadata": {"title": "odd note", "platform": value}}
    (world.know / "notes" / "odd.json").write_text(json.dumps(raw))
    _refresh(world)
    _set_stored_platform(world, ODD, str(value))
    result = _refresh(world)
    assert result.status in ("success", "no_changes"), result.errors
    assert "platform" not in _stored(world)[ODD][1], _stored(world)[ODD]
    assert _named(result, "odd.json"), result.warnings
    for platform in ("windows", "linux", "freebsd"):
        reply = _search(world, ODD, top_k=10, platform=platform)
        found = [r for r in reply["results"] if r["text"] == ODD]
        assert len(found) == 1 and found[0]["platform"] == "", (platform, reply)


def test_a_note_stored_before_with_a_text_platform_is_left_as_it_is(world):
    """Control: a stored "linux" is a platform name; the note isn't read again
    and keeps it."""
    raw = {"text": ODD, "metadata": {"title": "odd note", "platform": "linux"}}
    (world.know / "notes" / "odd.json").write_text(json.dumps(raw))
    _refresh(world)
    _set_stored_platform(world, ODD, "linux")
    result = _refresh(world)
    assert result.status in ("success", "no_changes"), result.errors
    assert _stored(world)[ODD][1]["platform"] == "linux"
    assert not _named(result, "odd.json"), result.warnings


def test_a_note_whose_platform_is_an_object_written_as_text_is_stored_untagged(
    world,
):
    """A note's file that holds the text "{}" as its platform is stored with no
    platform and named, so the refresh after it doesn't store it again."""
    raw = {"text": ODD, "metadata": {"title": "odd note", "platform": "{}"}}
    (world.know / "notes" / "odd.json").write_text(json.dumps(raw))
    result = _refresh(world)
    assert "platform" not in _stored(world)[ODD][1], _stored(world)[ODD]
    assert _named(result, "odd.json"), result.warnings
    again = _refresh(world)
    assert again.status == "no_changes", (again.status, again.warnings)


def test_an_unchanged_note_with_a_text_platform_isnt_read_again(world, monkeypatch):
    """Control: an unchanged note is still skipped by its hash. A second
    refresh reads no note; with the stored typed note set back to platform
    true, the windows note and the plain note are still not read."""
    _refresh(world)
    reads = []
    real = stores.get_document_records

    def counted(path, *args, **kwargs):
        reads.append(path.name)
        return real(path, *args, **kwargs)

    monkeypatch.setattr(stores, "get_document_records", counted)
    result = _refresh(world)
    assert result.status in ("success", "no_changes"), result.errors
    assert reads == [], reads
    rid, meta = _stored(world)[TYPED]
    client = _user_store(world)
    try:
        client.get_collection(fw.USER).update(
            ids=[rid], metadatas=[{**meta, "platform": True}]
        )
    finally:
        client.close()
    _refresh(world)
    assert "windows.json" not in reads and "plain.md" not in reads, reads
    assert _stored(world)[WINDOWS][1]["platform"] == "windows"
