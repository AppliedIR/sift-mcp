"""A platform filter keeps the records that carry no platform tag.

Most of the shipped knowledge base (sigma, elastic, splunk_security,
velociraptor and others) has no platform key: those records are generic, not
for another platform, so a platform filter leaves them in. A record tagged
with another platform is still left out, and a record whose platform isn't
text is never shown.

A small real chromadb store is built in scratch with the stand-in embedding
model from filtered_world.py.
"""

from __future__ import annotations

import asyncio
import json

import pytest
from chromadb.api.models.Collection import Collection
from chromadb.errors import InternalError
from mcp import types
from rag_mcp import index as index_mod
from rag_mcp.index import RAGIndex
from rag_mcp.server import RAGServer

from . import filtered_world as fw

Q = "scheduled task persistence schtasks create"
UNTAGGED = ["sigma", "elastic", "splunk_security", "velociraptor"]
TYPED_TITLE = "typed platform note"


def _records():
    recs = []
    for s in UNTAGGED:
        for i in range(3):
            meta = {"source": s, "title": f"{s} {i}", "mitre_techniques": "T1053.005"}
            recs.append((f"{s}_{i}", f"{Q} {s} rule {i}", meta))
    for i in range(3):
        meta = {"source": "atomic", "title": f"aw{i}", "platform": "windows"}
        recs.append((f"atomic_w{i}", f"{Q} atomic windows {i}", meta))
        meta = {"source": "atomic", "title": f"al{i}", "platform": "linux"}
        recs.append((f"atomic_l{i}", f"{Q} atomic linux cron {i}", meta))
    meta = {"source": "mitre_attack", "title": "T1053"}
    recs.append(("mitre_attack_0", f"{Q} attack technique", meta))
    meta = {"source": "mitre_attack", "title": "T1053 platforms"}
    meta["platform"] = "Windows, Linux, macOS"
    recs.append(("mitre_attack_1", f"{Q} attack platforms", meta))
    meta = {"source": "user_typed", "title": TYPED_TITLE, "platform": True}
    recs.append(("user_typed_0", f"{Q} typed note", meta))
    return recs


@pytest.fixture(scope="module")
def idx(tmp_path_factory):
    data = tmp_path_factory.mktemp("ragdata")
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
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(index_mod, "SentenceTransformer", fw.FakeModel)
        index = RAGIndex(index_dir=data)
        index.load()
    yield index
    index._close_stores()


@pytest.fixture(params=[False, True], ids=["where", "failing-queries"])
def failing(request, monkeypatch):
    """Run each row twice: through the store's filtered query, and through the
    fallback that keeps matching records from an unrestricted pool."""
    if request.param:
        real = Collection.query

        def query(col, *args, **kwargs):
            if kwargs.get("where") is not None:
                raise InternalError("injected")
            return real(col, *args, **kwargs)

        monkeypatch.setattr(Collection, "query", query)
    return request.param


def _sources(reply):
    return {r["source"] for r in reply["results"]}


def test_an_unfiltered_search_finds_the_untagged_sources(idx):
    assert set(UNTAGGED) <= _sources(idx.search(Q, top_k=25))


def test_a_platform_filter_still_leaves_out_another_platform(idx, failing):
    res = idx.search(Q, top_k=25, platform="windows")["results"]
    assert res and not any(r["platform"] == "linux" for r in res), res
    assert {"aw0", "aw1", "aw2"} <= {r["title"] for r in res}


@pytest.mark.parametrize("src", UNTAGGED)
def test_a_platform_filter_keeps_untagged_records(idx, failing, src):
    reply = idx.search(Q, top_k=25, platform="windows")
    assert src in _sources(reply), sorted(_sources(reply))
    for r in reply["results"]:
        if r["source"] == src:
            assert r["platform"] == ""


def test_source_ids_and_a_platform_keep_an_untagged_source(idx, failing):
    reply = idx.search(Q, top_k=5, source_ids=["sigma"], platform="windows")
    assert reply["results"] and _sources(reply) == {"sigma"}, reply


def test_a_platform_no_record_has_still_keeps_the_untagged_records(idx, failing):
    reply = idx.search(Q, top_k=25, platform="freebsd")
    assert set(UNTAGGED) <= _sources(reply), reply
    assert "T1053" in {r["title"] for r in reply["results"]}
    assert not any(r["platform"] for r in reply["results"]), reply


@pytest.mark.parametrize("platform", ["windows", "linux", "freebsd"])
def test_a_record_whose_platform_isnt_text_never_appears(idx, failing, platform):
    reply = idx.search(Q, top_k=25, platform=platform)
    assert "error" not in reply, reply
    assert TYPED_TITLE not in {r["title"] for r in reply["results"]}


def test_a_record_whose_platform_isnt_text_leaves_the_reply_full(idx, failing):
    # 17 records match windows: 12 untagged rules, 3 windows tests and 2 attack
    # entries. The typed note is one more candidate, and it is left out
    reply = idx.search(Q, top_k=17, platform="windows")
    titles = [r["title"] for r in reply["results"]]
    assert len(titles) == 17 and TYPED_TITLE not in titles, titles


def _tools(tmp_path, monkeypatch):
    (tmp_path / ".vhir").mkdir()
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VHIR_EXAMINER", "tester")
    for var in ("VHIR_CASE_DIR", "VHIR_AUDIT_DIR", "VHIR_ACTIVE_CASE"):
        monkeypatch.delenv(var, raising=False)
    handler = RAGServer().server.request_handlers[types.ListToolsRequest]
    reply = asyncio.run(handler(types.ListToolsRequest(method="tools/list")))
    return {t.name: t for t in reply.root.tools}


def test_the_platform_parameter_says_untagged_records_arent_excluded(
    tmp_path, monkeypatch
):
    tool = _tools(tmp_path, monkeypatch)["search_knowledge"]
    text = " ".join(tool.inputSchema["properties"]["platform"]["description"].split())
    assert "no platform tag" in text and "not excluded" in text, text
    doc = " ".join((RAGIndex.search.__doc__ or "").split())
    assert "no platform tag" in doc and "not excluded" in doc, doc


def test_the_platform_parameter_says_each_result_shows_its_tag(tmp_path, monkeypatch):
    tool = _tools(tmp_path, monkeypatch)["search_knowledge"]
    text = " ".join(tool.inputSchema["properties"]["platform"]["description"].split())
    assert "shows its platform tag" in text and '"" when none' in text, text
    doc = " ".join((RAGIndex.search.__doc__ or "").split())
    assert "shows its platform tag" in doc and '"" when none' in doc, doc
