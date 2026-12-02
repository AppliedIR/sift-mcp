"""A platform filter keeps a record whose platform is "", and leaves out a
record for another platform that the store's query let through.

A platform "" names no platform, so it is untagged: a platform filter keeps
the record, and its result shows "". The filter's list of platforms to leave
out never holds "".

The store's query leaves out the platforms it read from the store. A record
written after that read can carry a platform the list doesn't hold; the
filtered search still leaves it out when its platform doesn't match, and keeps
it when it has no platform or the one asked for.

A small real chromadb store is built in scratch with the stand-in embedding
model from filtered_world.py.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from chromadb.api.models.Collection import Collection
from chromadb.errors import InternalError
from rag_mcp import index as index_mod
from rag_mcp.index import RAGIndex

from . import filtered_world as fw

Q = "scheduled task persistence schtasks create"
BLANK_TITLE = "blank platform rule"
LATE_TITLE = "late rule"


def _records():
    recs = []
    for i in range(3):
        meta = {"source": "sigma", "title": f"sigma {i}"}
        recs.append((f"sigma_{i}", f"{Q} sigma rule {i}", meta))
        meta = {"source": "atomic", "title": f"aw{i}", "platform": "windows"}
        recs.append((f"atomic_w{i}", f"{Q} atomic windows {i}", meta))
        meta = {"source": "atomic", "title": f"al{i}", "platform": "linux"}
        recs.append((f"atomic_l{i}", f"{Q} atomic linux cron {i}", meta))
    meta = {"source": "elastic", "title": BLANK_TITLE, "platform": ""}
    recs.append(("elastic_0", f"{Q} elastic blank rule", meta))
    return recs


@pytest.fixture
def world(tmp_path, monkeypatch):
    data = tmp_path / "data"
    recs = _records()
    client = fw._client(data / "chroma")
    col = client.create_collection(fw.SHIPPED, metadata={"hnsw:space": "cosine"})
    col.add(
        ids=[r[0] for r in recs],
        embeddings=[fw.vector(r[1]) for r in recs],
        documents=[r[1] for r in recs],
        metadatas=[r[2] for r in recs],
    )
    client.close()
    sources = sorted({r[2]["source"] for r in recs})
    meta = {"model": fw.MODEL, "record_count": len(recs), "sources": sources}
    (data / "metadata.json").write_text(json.dumps(meta))
    monkeypatch.setattr(index_mod, "SentenceTransformer", fw.FakeModel)
    index = RAGIndex(index_dir=data)
    index.load()
    yield SimpleNamespace(index=index, data=data)
    index._close_stores()


@pytest.fixture(params=[False, True], ids=["where", "failing-queries"])
def failing(request, monkeypatch):
    """Run a row twice: through the store's filtered query, and through the
    fallback that keeps matching records from an unrestricted pool."""
    if request.param:
        real = Collection.query

        def query(col, *args, **kwargs):
            if kwargs.get("where") is not None:
                raise InternalError("injected")
            return real(col, *args, **kwargs)

        monkeypatch.setattr(Collection, "query", query)
    return request.param


def _rules(platform):
    return {"sources": None, "technique": None, "platform": platform}


@pytest.mark.parametrize("platform", ["windows", "linux", "freebsd"])
def test_a_record_whose_platform_is_blank_is_kept(world, failing, platform):
    reply = world.index.search(Q, top_k=25, platform=platform)
    found = [r for r in reply["results"] if r["title"] == BLANK_TITLE]
    assert len(found) == 1, reply
    assert found[0]["platform"] == "", found


@pytest.mark.parametrize("platform", ["windows", "linux", "freebsd"])
def test_the_platforms_left_out_never_hold_blank(world, platform):
    index = world.index
    where = index._where("shipped", index.collection, _rules(platform))
    assert "" not in where["platform"]["$nin"], where


def _late(world, monkeypatch, platform):
    """Fill the values the store's query is built from, then add a record the
    way a write after that read would: the values aren't read again."""
    index = world.index
    monkeypatch.setattr(index, "_store_signal", lambda origin: ("unchanged",))
    before = index._where("shipped", index.collection, _rules("windows"))
    meta = {"source": "sigma", "title": LATE_TITLE}
    if platform is not None:
        meta["platform"] = platform
    doc = f"{Q} sigma late rule"
    index.collection.add(
        ids=["sigma_late"],
        documents=[doc],
        metadatas=[meta],
        embeddings=[fw.vector(doc)],
    )
    after = index._where("shipped", index.collection, _rules("windows"))
    assert after == before and "macos" not in before["platform"]["$nin"], before


def _titles(world, platform):
    reply = world.index.search(Q, top_k=25, platform=platform)
    return [r["title"] for r in reply["results"]]


def test_a_late_record_for_another_platform_is_left_out(world, monkeypatch):
    """The store's query doesn't name macos, so it returns the record; the
    search leaves it out by its platform."""
    _late(world, monkeypatch, "macos")
    unfiltered = [r["title"] for r in world.index.search(Q, top_k=25)["results"]]
    assert LATE_TITLE in unfiltered, unfiltered
    titles = _titles(world, "windows")
    assert LATE_TITLE not in titles, titles
    assert {"aw0", "aw1", "aw2"} <= set(titles), titles


@pytest.mark.parametrize("platform", [None, "windows"], ids=["untagged", "asked"])
def test_a_late_record_with_no_platform_or_the_one_asked_for_is_kept(
    world, monkeypatch, platform
):
    """Control."""
    _late(world, monkeypatch, platform)
    assert LATE_TITLE in _titles(world, "windows")
