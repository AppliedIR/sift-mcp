"""Knowledge stores in each state the knowledge-search replies speak to.

Real chromadb with a stand-in embedding model. Each state is built in its own
process, as an install would leave it, and every writer that fixes one runs as
another process beside the server, as the examiner would run it.

Run as a script:
  knowledge_world.py serve                     the stdio server (RAG_INDEX_DIR)
  knowledge_world.py build STATE DATA          one state in DATA
  knowledge_world.py refresh DATA              the update the examiner runs
  knowledge_world.py download DATA BUNDLE      a re-download from BUNDLE's release
  knowledge_world.py rebuild DATA              a full build of DATA, offline
  knowledge_world.py search DATA QUERY         a search's sources and texts
The knowledge folder is RAG_KNOWLEDGE_DIR, the package data dir WORLD_PACKAGE_DIR.
WORLD_FAULT=<point>[:raise] stops a refresh or download at that point (_fault).
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
from pathlib import Path

DIM = 8
MODEL = "BAAI/bge-base-en-v1.5"
OTHER_MODEL = "sentence-transformers/all-MiniLM-L6-v2"
NOTE = "Examiner note: certutil fetched a payload on host WKSTN05 at 03:12."
EDITED = "Examiner note: certutil fetched a payload on WKSTN05, edited after review."
NEW_NOTE = "Examiner note: PsExec ran from WKSTN05 to RD01 at 03:40."
SHIPPED = {
    "sigma_0": ("Sigma rule: certutil download of a remote payload.", "sigma"),
    "sigma_1": ("Sigma rule: PsExec service installed on a remote host.", "sigma"),
    "atomic_0": ("Atomic test: certutil urlcache fetches a file.", "atomic"),
}
STATES = (
    "no-index",
    "no-collection",
    "shipped-garbage",
    "uncommitted-a",
    "uncommitted-b",
    "mismatch-model",
    "mismatch-space",
    "unreadable-garbage",
    "unreadable-nocoll",
    "unreadable-perm",
    "legacy",
    "two-store",
)

# The texts each state's replies give, stated here rather than imported
GUIDE = (
    'Tell the examiner once; the "Knowledge index" section of the Valhuntir '
    "updating guide (docs/updating.md) gives the examiner the steps."
)
NOT_INSTALLED = (
    "The forensic knowledge index is missing or can't be opened, so knowledge "
    f"search is unavailable. {GUIDE}"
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
CANT_OPEN = (
    "The examiner's knowledge-folder documents are missing from knowledge search: "
    f"their store can't be opened. Use the results it returns. {GUIDE}"
)
# What a failed refresh prints, and the lines a failed download ends with,
# {} the error
NOT_UPDATED = "Examiner store not updated: {}"
NOT_DOWNLOADED = (
    "Your documents could not be put in their own store: {}",
    "Nothing was downloaded or changed. Fix the cause, then run",
    "  python -m rag_mcp.refresh --skip-online",
    "and download again.",
)
# The line a refresh or download names an examiner file it can't read with,
# {} the file's path in the knowledge folder and why
NOT_INDEXED = (
    "{}: not indexed: {}. Its earlier records are kept, unless the knowledge "
    "folder has moved since they were written; it is added again once it can be "
    "read."
)
# The line, in a rebuilt store that holds none of the file's records
NOT_INDEXED_UNHELD = (
    "{}: not indexed: {}. It isn't searchable until it can be read; it is added "
    "again then."
)
# What an update prints when a bundled file can't be read, {} the OS error
BUNDLED_STOPPED = (
    "Knowledge-base update stopped: a bundled file can't be read ({}). Until the "
    "update runs to the end, knowledge search may miss records, even ones status "
    "lists, or be unavailable if no index was built. Fix the file's access, or "
    "repair or reinstall the package if the file is damaged, then run the update "
    "again. File"
)


def vector(text: str) -> list[float]:
    digest = hashlib.sha256(text.encode()).digest()
    return [b / 255 + 0.01 for b in digest[:DIM]]


class _Embedded(list):
    def tolist(self):
        return list(self)


class FakeModel:
    def __init__(self, name: str = "", *args, **kwargs) -> None:
        self.name = name

    def encode(self, texts, *args, **kwargs):
        if isinstance(texts, str):
            return _Embedded(vector(texts))
        return _Embedded(_Embedded(vector(t)) for t in texts)


def _modules():
    """rag_mcp with the stand-in model and the package data dir in scratch."""
    import sentence_transformers

    sentence_transformers.SentenceTransformer = FakeModel
    from rag_mcp import build, index, refresh, stores, utils

    for mod in (build, index, refresh):
        mod.SentenceTransformer = FakeModel
    pkg = Path(os.environ["WORLD_PACKAGE_DIR"])
    for mod in (utils, stores):
        mod.PACKAGE_DATA_DIR = pkg
    if os.environ.get("WORLD_FAULT"):
        _fault(*os.environ["WORLD_FAULT"].split(":"))
    return refresh


def _fault(point: str, how: str = "kill") -> None:
    """Stop the examiner store's rebuild at one point: SIGKILL, as a kill from
    outside (no handler or finally runs), or raise, so the writer's own handler
    runs. Only chromadb's methods, the encoder handed to the sync and two
    rag_mcp functions are wrapped, in this process.

      read       reading an examiner document's records (raise: an I/O error)
      hash       hashing the examiner document recent-note.md (raise: an I/O error)
      encode     encoding the examiner records (raise: out of memory)
      encodenew  encoding the call that holds recent-note.md's text (raise: out of memory)
      reset      just after the examiner collection is deleted
      add        just before the examiner records are added
      added      just after they are added, before the commit point
    """
    import signal

    from chromadb.api.client import Client
    from chromadb.api.models.Collection import Collection
    from rag_mcp import ingest, refresh, stores

    def stop() -> None:
        if how == "raise" and point in ("read", "hash"):
            raise OSError(5, "Input/output error")
        if how == "raise" and point.startswith("encode"):
            raise RuntimeError("CUDA out of memory")
        if how == "raise":
            raise OSError(28, "No space left on device")
        os.kill(os.getpid(), signal.SIGKILL)

    orig_hash, orig_chunk = stores.compute_file_hash, ingest.chunk_text
    orig_sync = stores.sync_examiner_store
    orig_drop, orig_add = Client.delete_collection, Collection.add

    def compute_file_hash(path):
        if point == "hash" and Path(path).name == "recent-note.md":
            stop()
        return orig_hash(path)

    def chunk_text(text, path, source_prefix="user", *a, **k):
        if point == "read" and source_prefix == "user":
            stop()
        return orig_chunk(text, path, source_prefix, *a, **k)

    def sync_examiner_store(data_dir, knowledge_dir, model_name, encode, *a, **k):
        def encoded(texts):
            if point == "encode" or (
                point == "encodenew" and any(NEW_NOTE in t for t in texts)
            ):
                stop()
            return encode(texts)

        return orig_sync(
            data_dir, knowledge_dir, model_name, encoded if encode else None, *a, **k
        )

    def delete_collection(self, name, *a, **k):
        try:  # a store that can't be opened has no collection to delete
            orig_drop(self, name, *a, **k)
        finally:
            if point == "reset" and name == "user_knowledge":
                stop()

    def add(self, *a, **k):
        if point == "add" and self.name == "user_knowledge":
            stop()
        orig_add(self, *a, **k)
        if point == "added" and self.name == "user_knowledge":
            stop()

    stores.compute_file_hash, ingest.chunk_text = compute_file_hash, chunk_text
    stores.sync_examiner_store = refresh.sync_examiner_store = sync_examiner_store
    Client.delete_collection, Collection.add = delete_collection, add


def _client(path: Path):
    import chromadb

    return chromadb.PersistentClient(path=str(path))


def _shipped_only(data: Path) -> None:
    """A downloaded index: the three shipped records and nothing else."""
    (data / "chroma").mkdir(parents=True)
    client = _client(data / "chroma")
    col = client.create_collection("ir_knowledge", metadata={"hnsw:space": "cosine"})
    col.add(
        ids=list(SHIPPED),
        documents=[d for d, _ in SHIPPED.values()],
        metadatas=[{"source": s, "title": i} for i, (_, s) in SHIPPED.items()],
        embeddings=[vector(d) for d, _ in SHIPPED.values()],
    )
    client.close()
    sources = sorted({s for _, s in SHIPPED.values()})
    meta = {"model": MODEL, "record_count": len(SHIPPED), "sources": sources}
    (data / "metadata.json").write_text(json.dumps(meta))
    (data / "user_state.json").write_text(json.dumps({"version": 1, "files": {}}))


def _legacy(data: Path) -> None:
    """Before the examiner store: the note refreshed into the shipped store."""
    _shipped_only(data)
    from rag_mcp.utils import compute_file_hash

    note = Path(os.environ["RAG_KNOWLEDGE_DIR"]) / "notes" / "probe-note.md"
    client = _client(data / "chroma")
    client.get_collection("ir_knowledge").add(
        ids=["user_probe-note_0"],
        documents=[NOTE],
        metadatas=[{"source": "user_probe-note", "file": str(note)}],
        embeddings=[vector(NOTE)],
    )
    client.close()
    meta = json.loads((data / "metadata.json").read_text())
    meta["sources"] = sorted([*meta["sources"], "user_probe-note"])
    meta["record_count"] += 1
    (data / "metadata.json").write_text(json.dumps(meta))
    entry = {"hash": compute_file_hash(note), "record_ids": ["user_probe-note_0"]}
    state = {"version": 1, "files": {"notes/probe-note.md": entry}}
    (data / "user_state.json").write_text(json.dumps(state))


def _two_store(data: Path) -> None:
    _legacy(data)
    result = _modules().refresh(skip_online=True, data_dir=data)
    assert result.status == "success", result.errors


def _user_meta(data: Path, **changes) -> None:
    path = data / "user" / "metadata.json"
    meta = json.loads(path.read_text())
    for key, value in changes.items():
        if value is None:
            meta.pop(key, None)
        else:
            meta[key] = value
    path.write_text(json.dumps(meta))


def build_state(state: str, data: Path) -> None:
    _modules()
    if state == "no-index":
        data.mkdir(parents=True)
        return
    if state == "legacy":
        _legacy(data)
        return
    if state == "uncommitted-a":
        # the first migration stopped: user/ without its commit point, the
        # records still in the shipped store
        done = data.with_name(data.name + "-migrated")
        _two_store(done)
        _legacy(data)
        shutil.copytree(done / "user", data / "user")
        (data / "user" / "metadata.json").unlink()
        return
    _two_store(data)
    user = data / "user"
    if state == "uncommitted-b":
        (user / "metadata.json").unlink()  # the records are only in user/
    elif state == "mismatch-model":
        _user_meta(data, model=OTHER_MODEL)
    elif state == "mismatch-space":
        _user_meta(data, **{"hnsw:space": None})
    elif state == "unreadable-garbage":
        (user / "chroma" / "chroma.sqlite3").write_bytes(b"not a database " * 100)
    elif state == "unreadable-nocoll":
        client = _client(user / "chroma")
        client.delete_collection("user_knowledge")
        client.close()
    elif state == "unreadable-perm":
        (user / "chroma").chmod(0)
    elif state == "no-collection":
        client = _client(data / "chroma")
        client.delete_collection("ir_knowledge")
        client.close()
    elif state == "shipped-garbage":
        (data / "chroma" / "chroma.sqlite3").write_bytes(b"not a database " * 100)
    elif state != "two-store":
        raise SystemExit(f"unknown state {state}")


def bundle(release: Path) -> None:
    """A release holding a pristine shipped index."""
    import io
    import tarfile

    import zstandard

    src = release.with_name(release.name + "-src")
    _shipped_only(src)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name in ("chroma", "metadata.json", "user_state.json"):
            tar.add(src / name, arcname=name)
    release.mkdir(parents=True)
    packed = zstandard.ZstdCompressor().compress(buf.getvalue())
    (release / "rag-index.tar.zst").write_bytes(packed)


def download(data: Path, release: Path) -> int:
    _modules()
    from rag_mcp.scripts import download_index as dl

    asset = release / "rag-index.tar.zst"
    dl.ASSETS = ("rag-index.tar.zst",)
    dl._fetch_release = lambda tag="latest": {
        "assets": [{"name": asset.name, "url": str(asset)}]
    }
    dl._download_asset = lambda url, dest: Path(dest).write_bytes(
        Path(url).read_bytes()
    )
    dl._verify_index = lambda data_dir: True
    return 0 if dl.download_index(data) else 1


def _serve() -> None:
    _modules()
    from rag_mcp import server

    server.main()


if __name__ == "__main__":
    command = sys.argv[1]
    if command == "serve":
        _serve()
    elif command == "build":
        build_state(sys.argv[2], Path(sys.argv[3]))
    elif command == "bundle":
        bundle(Path(sys.argv[2]))
    elif command == "refresh":
        result = _modules().refresh(skip_online=True, data_dir=Path(sys.argv[2]))
        print("\n".join([*result.errors, *result.warnings]))
        sys.exit(0 if result.status in ("success", "no_changes") else 1)
    elif command == "download":
        sys.exit(download(Path(sys.argv[2]), Path(sys.argv[3])))
    elif command == "rebuild":  # a full build, offline
        _modules()
        from rag_mcp import build

        result = build.build(skip_online=True, data_dir=Path(sys.argv[2]))
        print("\n".join([*result.errors, *result.warnings]))
        sys.exit(0 if result.status == "success" else 1)
    elif command == "search":  # the sources and texts a search returns, as JSON
        _modules()
        from rag_mcp.index import RAGIndex

        found = RAGIndex(index_dir=Path(sys.argv[2])).search(sys.argv[3], top_k=10)
        print(json.dumps([[r["source"], r["text"]] for r in found["results"]]))
