"""A small knowledge base, built in scratch, for the filtered-search tests.

Real chromadb with a stand-in embedding model: each word maps to a fixed
pseudo-random vector and a text embeds as the normalised sum of its words, so
texts that share words are near and unrelated texts are not. The shipped
store holds hundreds of fillers near the two test queries, so an unfiltered
pool of top_k * 50 is full before the records a filter asks for appear.

Run as a script it is the second process the window tests need:
  filtered_world.py serve            the stdio server (RAG_INDEX_DIR names the data)
  filtered_world.py writer DATA OPS  writes to a store the way another process would
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import sys
from pathlib import Path

DIM = 384
MODEL = "BAAI/bge-base-en-v1.5"
OTHER_MODEL = "BAAI/bge-small-en-v1.5"
SHIPPED, USER = "ir_knowledge", "user_knowledge"
SOURCES = ["atomic", "elastic", "gtfobins", "hayabusa", "sansfeed", "sigma"]

Q = "LNK file shortcut target remote share wmiexec"
KER = "kerberos golden ticket krbtgt forged TGT"
C3_QUERY = "Suspicious Redirection to Local Admin Share"
ON_P = "Zylophone beacon scheduled task QuillFeather relaunch every nine minutes"
ON_T = "Marmoset dropper config alternate data stream desktop.ini"
RANK_Q = "registry run key persistence autorun"
NOTE = "Lab note: the courier van parked at the loading dock every Tuesday at dawn."
WORDS = [
    "amber", "basalt", "cobalt", "delta", "ember", "fjord", "garnet", "harbor",
    "indigo", "jasper", "kelp", "lumen", "marble", "nickel", "onyx", "pewter",
]  # fmt: skip


def vector(text: str) -> list[float]:
    total = [0.0] * DIM
    for word in re.findall(r"[a-z0-9]+", text.lower()) or ["empty"]:
        seed = hashlib.sha256(word.encode()).digest()
        stream = b"".join(
            hashlib.sha256(seed + i.to_bytes(4, "big")).digest()
            for i in range(DIM * 4 // 32)
        )
        for i, (v,) in enumerate(struct.iter_unpack(">i", stream)):
            total[i] += v / 2**31
    norm = sum(v * v for v in total) ** 0.5
    return [v / norm for v in total]


class _Embedded(list):
    def tolist(self):
        return list(self)


class FakeModel:
    def __init__(self, name: str = "", *a, **k) -> None:
        self.name = name

    def encode(self, texts, *a, **k):
        if isinstance(texts, str):
            return _Embedded(vector(texts))
        return _Embedded(_Embedded(vector(t)) for t in texts)


def _rec(rid, doc, source, title=None, technique="T1000", platform="windows"):
    meta = {"source": source, "title": title or doc}
    if technique is not None:
        meta["mitre_techniques"] = technique
    if platform is not None:
        meta["platform"] = platform
    return {"id": rid, "doc": doc, "meta": meta}


def shipped_records() -> list[dict]:
    recs = []
    for i in range(520):
        doc = f"{Q} filler f{i} g{i % 13}"
        recs.append(_rec(f"qfill_{i}", doc, "sansfeed", f"Shortcut filler {i}"))
    for i in range(300):
        doc = f"{KER} filler k{i} h{i % 11}"
        recs.append(_rec(f"kfill_{i}", doc, "sansfeed", f"Ticket filler {i}"))
    for i, w in enumerate(WORDS[:10]):
        recs.append(
            _rec(f"sigma_{i}", f"{C3_QUERY} {w}", "sigma", None, "T1021.002", "linux")
        )
    for i in range(2):
        title = f"Sigma remote share shortcut s{i}"
        recs.append(
            _rec(f"sigma_q{i}", f"{Q} s{i}", "sigma", title, "T1021.002", "linux")
        )
    for i in range(4):
        doc = f"Elastic endpoint rule process injection e{i}"
        recs.append(_rec(f"elastic_{i}", doc, "elastic", None, "T1055", "linux"))
    for i, w in enumerate(WORDS[:10]):
        doc = f"Hayabusa event detection lateral {w}"
        recs.append(_rec(f"hayabusa_{i}", doc, "hayabusa", None, "T1047"))
    for i in range(2):
        title = f"Hayabusa remote share shortcut y{i}"
        recs.append(_rec(f"hayabusa_q{i}", f"{Q} y{i}", "hayabusa", title, "T1047"))
    for i in range(6):
        doc = f"Atomic scheduled task schtasks creation test t{i}"
        recs.append(_rec(f"atomic_s{i}", doc, "atomic", None, "T1053.005"))
    for i in range(8):
        doc = f"{KER} atomic credential test a{i}"
        recs.append(
            _rec(f"atomic_c{i}", doc, "atomic", f"Atomic ticket test a{i}", "T1003.001")
        )
    for i in range(12):  # nearer by distance, no query term in the text
        rec = _rec(
            f"rank_n{i}", f"Plain startup entry n{i}", "sansfeed", None, "T1547.001"
        )
        recs.append({**rec, "embed": f"{RANK_Q} n{i}"})
    for i in range(12):  # farther, but the keyword boost ranks them first
        doc = f"{RANK_Q} far{i} pad{i}"
        recs.append(
            _rec(
                f"rank_f{i}", doc, "sansfeed", f"Boosted startup entry {i}", "T1547.001"
            )
        )
    for i, w in enumerate(WORDS[:3]):
        doc = f"GTFOBins sudo shell escape binary {w}"
        recs.append(_rec(f"gtfobins_{i}", doc, "gtfobins", None, "T1548", "linux"))
    return recs


def note_record(rid="user_note_0", source="user_note", title="probe note", **meta):
    rec = {"id": rid, "doc": NOTE, "meta": {"source": source, "title": title}}
    rec["meta"].update(meta)
    return rec


EXAMINER = {
    "seed1": lambda: [note_record()],
    "bulk": lambda: (
        [note_record()]
        + [
            {
                "id": f"user_bulk_{i}",
                "doc": f"{Q} examiner copy c{i}",
                "meta": {"source": "user_bulk", "title": f"examiner copy {i}"},
            }
            for i in range(60)
        ]
    ),
    "typed": lambda: [
        {
            "id": "user_typed_0",
            "doc": f"Lab note: the {ON_P}.",
            "meta": {
                "source": "user_typed",
                "title": "typed platform note",
                "platform": True,
            },
        },
        {
            "id": "user_typed_1",
            "doc": f"Lab note: the {ON_T}.",
            "meta": {
                "source": "user_typed",
                "title": "typed technique note",
                "mitre_techniques": 1003,
            },
        },
    ],
    "nodoc": lambda: [
        note_record(),
        {
            "id": "user_nodoc",
            "doc": None,
            "embed": "probe nodoc",
            "meta": {
                "source": "user_note",
                "title": "probe nodoc",
                "mitre_techniques": "T9876",
            },
        },
    ],
    "nonekey": lambda: [
        note_record(),
        note_record("user_notech", title="probe notech"),
    ],
    "mixedcase": lambda: [
        note_record(
            "user_mixed",
            title="probe mixed case",
            mitre_techniques="T1218.011, T1003.001",
            platform="Windows",
        ),
    ],
    "nonestr": lambda: [
        note_record(),
        note_record("user_notech", title="probe notech"),
        note_record("user_nonestr", title="probe nonestr", mitre_techniques="None"),
    ],
    "copied": lambda: (  # a shipped record also in the examiner's store, mid-migration
        [note_record()] + [r for r in shipped_records() if r["id"] == "atomic_c0"]
    ),
}


def _client(path: Path):
    import chromadb

    return chromadb.PersistentClient(path=str(path))


def _add(col, recs) -> None:
    for rec in recs:
        kw = {"documents": [rec["doc"]]} if rec["doc"] is not None else {}
        col.add(
            ids=[rec["id"]],
            embeddings=[rec.get("vec") or vector(rec.get("embed") or rec["doc"])],
            metadatas=[rec["meta"]],
            **kw,
        )


def _write_meta(path: Path, meta: dict) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(meta))
    os.replace(tmp, path)


def build(data: Path, examiner: str | None = None, model: str = MODEL) -> dict:
    """The shipped store and, when named, an examiner store; returns the records."""
    recs = shipped_records()
    client = _client(data / "chroma")
    col = client.create_collection(SHIPPED, metadata={"hnsw:space": "cosine"})
    for i in range(0, len(recs), 200):
        batch = recs[i : i + 200]
        col.add(
            ids=[r["id"] for r in batch],
            embeddings=[vector(r.get("embed") or r["doc"]) for r in batch],
            documents=[r["doc"] for r in batch],
            metadatas=[r["meta"] for r in batch],
        )
    client.close()
    meta = {"model": MODEL, "record_count": len(recs), "sources": SOURCES}
    _write_meta(data / "metadata.json", meta)
    stores = {SHIPPED: recs, USER: []}
    if examiner:
        urecs = EXAMINER[examiner]()
        client = _client(data / "user" / "chroma")
        _add(client.create_collection(USER, metadata={"hnsw:space": "cosine"}), urecs)
        client.close()
        sources = sorted({r["meta"]["source"] for r in urecs})
        umeta = {"model": model, "hnsw:space": "cosine", "sources": sources}
        _write_meta(
            data / "user" / "metadata.json", {**umeta, "record_count": len(urecs)}
        )
        stores[USER] = urecs
    return stores


# --- the second process -----------------------------------------------------


def _store(data: Path, name: str):
    path = data / "chroma" if name == SHIPPED else data / "user" / "chroma"
    return _client(path).get_collection(name)


def run_ops(data: Path, ops: list) -> dict:
    """Each op is [verb, store, ...]; "dump" returns every record, as stored now."""
    out = {}
    for op in ops:
        verb, name = op[0], op[1]
        col = _store(data, name)
        # add, store, donor id, new id, metadata changes, keep document
        if verb == "add":
            _, _, donor, new, changes, with_doc = op
            got = col.get(ids=[donor], include=["embeddings", "documents", "metadatas"])
            meta = {**got["metadatas"][0], "title": f"probe {new}", **changes}
            rec = {"id": new, "meta": meta, "vec": list(got["embeddings"][0])}
            rec["doc"] = f"probe {new}: {got['documents'][0]}" if with_doc else None
            _add(col, [rec])
        elif verb == "readd":  # the same id again, with metadata changes
            _, _, rid, changes = op
            got = col.get(ids=[rid], include=["embeddings", "documents", "metadatas"])
            col.delete(ids=[rid])
            rec = {
                "id": rid,
                "doc": got["documents"][0],
                "vec": list(got["embeddings"][0]),
            }
            rec["meta"] = {**got["metadatas"][0], **changes}
            _add(col, [rec])
        elif verb == "del":
            col.delete(ids=[op[2]])
        elif verb == "touch":  # rewrite metadata.json, adding any sources named
            path = data / ("metadata.json" if name == SHIPPED else "user/metadata.json")
            meta = json.loads(path.read_text())
            meta["sources"] = sorted(set(meta.get("sources", [])) | set(op[2:]))
            _write_meta(path, meta)
        elif verb == "dump":
            got = col.get(include=["documents", "metadatas"])
            out[name] = [
                {"id": i, "doc": d, "meta": m}
                for i, d, m in zip(
                    got["ids"], got["documents"], got["metadatas"], strict=True
                )
            ]
    return out


def writer(data: Path, ops: list) -> dict:
    """run_ops in a child process, so this process's open handles go stale."""
    import subprocess

    done = subprocess.run(
        [sys.executable, __file__, "writer", str(data), json.dumps(ops)],
        capture_output=True,
        text=True,
        timeout=120,
        env={**os.environ, "ANONYMIZED_TELEMETRY": "False"},
    )
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout.strip().splitlines()[-1])


def _serve() -> None:
    import sentence_transformers

    sentence_transformers.SentenceTransformer = FakeModel
    from rag_mcp import index, server

    index.SentenceTransformer = FakeModel
    server.main()


if __name__ == "__main__":
    if sys.argv[1] == "serve":
        _serve()
    else:
        print(json.dumps(run_ops(Path(sys.argv[2]), json.loads(sys.argv[3]))))
