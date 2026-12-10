"""The shipped store and the examiner's store, under one data directory.

    <data>/chroma         ir_knowledge: online sources and bundled knowledge
    <data>/metadata.json  the shipped store's model and counts
    <data>/user_state.json   the bundled knowledge files it holds
    <data>/user/chroma    user_knowledge: the examiner's knowledge-folder files
    <data>/user/user_state.json  the files it holds
    <data>/user/metadata.json    the commit point: model, space, counts

A download replaces the shipped store and never writes user/; a build
rebuilds chroma/ and never touches user/. Readers use user/ only once its
metadata.json exists (committed). Every writer brings the examiner store in
line with the knowledge folder, commits it, and only then removes the
examiner's old copies from the shipped store, so a crash at any point leaves
every examiner record reachable in one store or the other.
"""

from __future__ import annotations

import json
import logging
import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .ingest import (
    ScanResult,
    _is_in_bundled_dir,
    _sanitize_id,
    read_document_records,
    scan_knowledge_folder,
)
from .utils import (
    DEFAULT_MODEL_NAME,
    PACKAGE_DATA_DIR,
    atomic_write_json,
    compute_file_hash,
    sanitize_metadata,
)

logger = logging.getLogger(__name__)

SHIPPED_COLLECTION = "ir_knowledge"
USER_COLLECTION = "user_knowledge"
USER_DIR = "user"
DEFAULT_SPACE = "cosine"
_EXAMINER_ID = re.compile(r"^(user|ingested)_")


def user_dir(data_dir: Path) -> Path:
    return data_dir / USER_DIR


def is_committed(data_dir: Path) -> bool:
    return (user_dir(data_dir) / "metadata.json").is_file()


def read_json(path: Path) -> dict[str, Any]:
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def read_state(path: Path) -> dict[str, Any]:
    state = read_json(path)
    if not isinstance(state.get("files"), dict):
        state = _empty_state()
    return state


def _empty_state() -> dict[str, Any]:
    return {"version": 1, "files": {}}


def layout(data_dir: Path) -> str:
    """two-store (committed), uncommitted (user/ without its commit point),
    or legacy (no user/)."""
    if is_committed(data_dir):
        return "two-store"
    return "uncommitted" if user_dir(data_dir).exists() else "legacy"


# --- the model guard ---------------------------------------------------------


class ModelMismatchError(RuntimeError):
    """RAG_MODEL_NAME names a model other than the index's."""


def guard_model(data_dir: Path, requested: str | None = None) -> str:
    """The model both stores are embedded with: the shipped store's recorded
    model (DEFAULT_MODEL_NAME before there is one). A different requested
    model is refused before anything is written."""
    model = read_json(data_dir / "metadata.json").get("model") or DEFAULT_MODEL_NAME
    requested = requested or os.environ.get("RAG_MODEL_NAME")
    if requested and requested != model:
        raise ModelMismatchError(
            f"RAG_MODEL_NAME is {requested}, but the index is embedded with "
            f"{model}. Nothing was changed. Unset RAG_MODEL_NAME (or set it to "
            f"{model}); a different model needs both stores re-embedded."
        )
    return model


# --- the examiner store: sync, then commit ------------------------------------


@dataclass
class SyncResult:
    new: list[str] = field(default_factory=list)
    modified: list[str] = field(default_factory=list)
    deleted: list[str] = field(default_factory=list)
    records_added: int = 0
    records_removed: int = 0
    record_count: int = 0
    committed: bool = False  # this run wrote the commit point
    rebuilt: bool = False  # this run emptied user/ and built it again
    # (relative path, why): a file that couldn't be read, and a folder that
    # couldn't be listed. Neither is read as empty: the records the store
    # holds for them are kept.
    unreadable: list[tuple[str, str]] = field(default_factory=list)
    unlistable: list[tuple[str, str]] = field(default_factory=list)
    untagged: list[str] = field(default_factory=list)  # a file's platform not text


def _untyped(meta) -> bool:
    """A platform is present and isn't a platform name: it isn't text, or it
    is an object made text ("{}", as an earlier release stored an object).
    No platform filter can match it. No platform name is in braces."""
    if not meta or "platform" not in meta:
        return False
    value = meta["platform"]
    if not isinstance(value, str):
        return True
    return value.startswith("{") and value.endswith("}")


def _examiner_metadata(rel: str, records: list[dict], untagged: list[str]) -> list:
    """The records' metadata as stored. A platform that isn't text, or is an
    object made text, is taken off, so every platform filter keeps the record,
    and the file is named.
    It is checked as read, before a list or an object would be made text."""
    metas, bad = [], []
    for n, r in enumerate(records, 1):
        raw = dict(r.get("metadata", {}))
        if _untyped(raw):
            value = raw.pop("platform")
            bad.append(f"{n} ({value!r})")
        metas.append(sanitize_metadata(raw))
    if bad:
        untagged.append(
            f"{rel}: platform isn't text in record {', '.join(bad)}; "
            "stored with no platform"
        )
    return metas


# The legacy records of an unreadable note are held by its resolved path
# (cleanup_shipped), so a folder moved since they were written doesn't hold
# them. Every warning that says records are kept says so in these words.
UNLESS_MOVED = "unless the knowledge folder has moved since they were written"
KEPT_UNTIL_READ = (
    f"Its earlier records are kept, {UNLESS_MOVED}; it is added again once it can "
    "be read."
)
FOLDER_KEPT = f"its files weren't read, and their records are kept, {UNLESS_MOVED}."
# What the lines say when the sync built user/ again and the shipped store
# holds none of the file's or folder's records: none are searchable
NOT_SEARCHABLE_UNTIL_READ = (
    "It isn't searchable until it can be read; it is added again then."
)
FOLDER_NOT_SEARCHABLE = (
    "its files weren't read, and aren't searchable until it can be listed; "
    "they are added again then."
)
# What they say when the shipped store couldn't be read, so what it holds for
# the file or folder isn't known
ADDED_WHEN_READ = "It is added again once it can be read."
FOLDER_ADDED_WHEN_LISTED = (
    "its files weren't read; they are added again once it can be listed."
)


def unread_lines(sync: SyncResult, held: set[str] | None = frozenset()) -> list[str]:
    """Each file a sync couldn't read and each folder it couldn't list, with
    why: never read as empty. A committed store keeps the records it holds for
    each. A store this sync built again holds none, so a line says records
    are kept only for a path in ``held`` (shipped_holds): the shipped store
    holds records for it, which its cleanup keeps. ``held`` None: the shipped
    store couldn't be read, so a line says neither."""

    def said(rel: str, kept: str, unheld: str, unknown: str) -> str:
        if not sync.rebuilt:
            return kept
        if held is None:
            return unknown
        return kept if rel in held else unheld

    return [
        f"{rel}: not indexed: {why}. "
        + said(rel, KEPT_UNTIL_READ, NOT_SEARCHABLE_UNTIL_READ, ADDED_WHEN_READ)
        for rel, why in sync.unreadable
    ] + [
        f"{rel}: the folder couldn't be listed ({why}); "
        + said(rel, FOLDER_KEPT, FOLDER_NOT_SEARCHABLE, FOLDER_ADDED_WHEN_LISTED)
        for rel, why in sync.unlistable
    ]


def shipped_holds(
    data_dir: Path, knowledge_dir: Path, collection: Any, sync: SyncResult
) -> set[str] | None:
    """The files and folders ``sync`` couldn't read or list for which the
    shipped store ``collection`` holds examiner records that cleanup_shipped
    keeps: the same records, matched the same way. Only a store the sync
    built again is asked: a committed one holds their records itself. None:
    the shipped store couldn't be read, so what it holds isn't known."""
    if not sync.rebuilt:
        return set()
    try:
        _, bundled = _bundled_state(data_dir, knowledge_dir)
        unplaced = _unplaced_examiner_ids(collection, bundled)
        held = held_by_unread(collection, unplaced, knowledge_dir, sync)
    except Exception as e:
        logger.warning("Couldn't read the shipped store's examiner records: %s", e)
        return None
    return {rel for rel, ids in held.items() if ids}


def examiner_files(
    knowledge_dir: Path, scan: ScanResult | None = None
) -> dict[str, Path]:
    """The examiner's knowledge-folder files: every supported file outside a
    .bundled directory, by path relative to the folder."""
    scan = scan or scan_knowledge_folder(knowledge_dir)
    return {
        str(p.relative_to(knowledge_dir)): p
        for p in scan.supported
        if not _is_in_bundled_dir(p, knowledge_dir)
    }


def sync_examiner_store(
    data_dir: Path,
    knowledge_dir: Path,
    model_name: str,
    encode: Callable[[list[str]], list[list[float]]] | None,
    space: str = DEFAULT_SPACE,
    check_only: bool = False,
) -> SyncResult:
    """Bring user/ in line with the knowledge folder, then commit it.

    An uncommitted user/ (a crash before its commit point) is reset. A file
    is added again when its state lists records the store doesn't hold.
    Before a file's records are added, its old ids and every id of its stem
    are deleted, so an edit made while user/ was out of use still lands.
    """
    import chromadb

    udir = user_dir(data_dir)
    result = SyncResult()
    committed = is_committed(data_dir)
    meta = read_json(udir / "metadata.json")
    if committed and (meta.get("model"), meta.get("hnsw:space")) != (model_name, space):
        committed = False  # embedded unlike the shipped store: build it again
    scan = scan_knowledge_folder(knowledge_dir)
    files = examiner_files(knowledge_dir, scan)
    blind = [p for p, _ in scan.unlistable]
    result.unlistable = [
        (os.path.relpath(p, knowledge_dir), why) for p, why in scan.unlistable
    ]

    def gone(rel: str) -> bool:
        """Deleted: not in the scan, and not inside a folder it couldn't list."""
        return rel not in files and not any(
            (knowledge_dir / rel).is_relative_to(b) for b in blind
        )

    if check_only:
        state = read_state(udir / "user_state.json") if committed else _empty_state()
        known = state["files"]
        result.new = sorted(r for r in files if r not in known)
        for rel in sorted(r for r in files if r in known):
            try:
                digest = compute_file_hash(files[rel])
            except OSError as e:  # named as a refresh names it: its records stay
                result.unreadable.append((rel, str(e) or type(e).__name__))
                continue
            if digest != known[rel].get("hash"):
                result.modified.append(rel)
        result.deleted = sorted(r for r in known if gone(r))
        return result

    udir.mkdir(parents=True, exist_ok=True)
    client = chromadb.PersistentClient(path=str(udir / "chroma"))
    try:
        collection = None
        if committed:
            try:
                collection = client.get_collection(USER_COLLECTION)
            except Exception:
                committed = False  # its store is gone: build it again
        if not committed:
            result.rebuilt = True
            # The commit point goes before the store is emptied, so a rebuild that
            # stops part way reads as uncommitted, in this process and the next
            (udir / "metadata.json").unlink(missing_ok=True)
            try:
                client.delete_collection(USER_COLLECTION)
            except Exception:
                pass  # nothing to reset
            collection = client.create_collection(
                USER_COLLECTION, metadata={"hnsw:space": space}
            )
        state = read_state(udir / "user_state.json") if committed else _empty_state()
        known = state["files"]
        held = collection.get(include=["metadatas"])
        have = set(held["ids"])
        # records stored before a platform that isn't a platform name was taken off
        untyped = {
            i
            for i, m in zip(held["ids"], held["metadatas"], strict=True)
            if _untyped(m)
        }

        # Every file is hashed, and every changed file read and encoded, before
        # anything is deleted, so a failed read leaves a committed store as it
        # was. A store reset above has no commit point until this run writes one.
        changes = []
        for rel, path in sorted(files.items()):
            entry = known.get(rel)
            try:
                digest, size = compute_file_hash(path), path.stat().st_size
            except OSError as e:  # named as a failed read is: its records stay
                result.unreadable.append((rel, str(e) or type(e).__name__))
                continue
            held_ids = set((entry or {}).get("record_ids") or [])
            if entry is None or not held_ids <= have:
                kind = result.new
            # an unchanged file whose stored records hold a platform that isn't
            # text is stored again, with no platform
            elif digest != entry.get("hash") or held_ids & untyped:
                kind = result.modified
            else:
                continue
            records, why = read_document_records(path, source_prefix="user")
            if why:  # named; its old records and state stay, so it's read again
                result.unreadable.append((rel, why))
                continue
            kind.append(rel)
            if records and encode is None:
                raise RuntimeError("no embedding model to add examiner records")
            texts = [r["text"] for r in records]
            vectors = encode(texts) if texts else []
            changes.append((rel, path, entry, digest, size, records, vectors))

        # The commit point goes before the first write, so an update that stops
        # part way reads as uncommitted too, in this process and the next
        if changes or any(gone(r) for r in known):
            (udir / "metadata.json").unlink(missing_ok=True)
        for rel in sorted(known):
            if gone(rel):
                ids = known.pop(rel).get("record_ids") or []
                if ids:
                    collection.delete(ids=ids)
                    result.records_removed += len(ids)
                result.deleted.append(rel)
        for rel, path, entry, digest, size, records, embeddings in changes:
            stale = set((entry or {}).get("record_ids") or [])
            stem = re.compile(rf"^user_{re.escape(_sanitize_id(path.stem))}_\d+$")
            # Ids another file's entry owns stay: same-stem files share ids
            owned = {
                i
                for other, e in known.items()
                if other != rel
                for i in e.get("record_ids") or []
            }
            stale |= {i for i in have if stem.match(i) and i not in owned}
            stale &= have
            if stale:
                collection.delete(ids=sorted(stale))
                result.records_removed += len(stale)
                have -= stale
            ids = [r["id"] for r in records]
            if records:
                collection.add(
                    ids=ids,
                    documents=[r["text"] for r in records],
                    embeddings=embeddings,
                    metadatas=_examiner_metadata(rel, records, result.untagged),
                )
                have |= set(ids)
                result.records_added += len(ids)
            known[rel] = {  # a file with no records too, so it isn't re-read
                "hash": digest,
                "size": size,
                "id_prefix": f"user_{path.stem}",
                "records": len(ids),
                "record_ids": ids,
                "processed_at": datetime.now(timezone.utc).isoformat(),
            }

        # A rebuilt store commits even when no document changed
        changed = bool(result.new or result.modified or result.deleted)
        if changed or not committed:
            atomic_write_json(udir / "user_state.json", state)
        result.record_count = collection.count()
        if changed or not committed:
            sources = sorted(
                {
                    (m or {}).get("source", "")
                    for m in collection.get(include=["metadatas"])["metadatas"]
                }
                - {""}
            )
            atomic_write_json(
                udir / "metadata.json",
                {
                    "model": model_name,
                    "hnsw:space": space,
                    "record_count": result.record_count,
                    "sources": sources,
                    "updated": datetime.now(timezone.utc).isoformat(),
                },
            )
            result.committed = True
    finally:
        try:
            client.close()
        except Exception:
            pass
    return result


# --- a full build: the examiner's records an uncommitted install holds ---------


def records_to_carry(data_dir: Path, rebuilt: set[str]) -> dict[str, list]:
    """The examiner's knowledge-folder records the shipped store holds while
    user/ isn't committed (an install from before the examiner store, or one
    whose first update didn't finish), with their embeddings, but for the ids
    in ``rebuilt`` (bundled files a build writes again). A build adds them to
    the store it writes, and cleanup_shipped then places each, as after a
    refresh. No store, or no shipped collection: none. A store that can't be
    read raises, so the build leaves it as it is."""
    import chromadb
    from chromadb.errors import NotFoundError

    keys = ("ids", "documents", "metadatas", "embeddings")
    carried: dict[str, list] = {key: [] for key in keys}
    path = data_dir / "chroma"
    if is_committed(data_dir) or not (path / "chroma.sqlite3").exists():
        return carried
    client = chromadb.PersistentClient(path=str(path))
    try:
        try:
            old = client.get_collection(SHIPPED_COLLECTION)
        except NotFoundError:
            return carried
        ids = [
            i
            for i in old.get(include=[])["ids"]
            if i.startswith("user_") and i not in rebuilt
        ]
        for start in range(0, len(ids), 500):
            got = old.get(ids=ids[start : start + 500], include=list(keys[1:]))
            got["embeddings"] = [[float(x) for x in e] for e in got["embeddings"]]
            for key in keys:
                carried[key] += list(got[key])
    finally:
        client.close()
    return carried


# --- after the commit: the shipped store keeps only shipped records ----------


def cleanup_shipped(
    data_dir: Path,
    knowledge_dir: Path,
    collection: Any,
    log: Callable[[str], None] = logger.info,
    unread: SyncResult | None = None,
) -> int:
    """Remove the examiner's records from the shipped store, once user/ is
    committed. Repeatable. Returns the number of records removed.

    The shipped state keeps only bundled files; every user_*/ingested_* id it
    doesn't list is deleted from ir_knowledge, except the records of a file
    ``unread`` (the sync before) couldn't read, or that lies in a folder it
    couldn't list: unknown, not deleted, they go once the file is read into
    user/. A lite install's state in the package's data/ is renamed, so an
    older version sees the examiner's files as new again.
    """
    if not is_committed(data_dir):
        return 0
    state_path = data_dir / "user_state.json"
    state, bundled = _bundled_state(data_dir, knowledge_dir)
    if bundled != state["files"]:
        state["files"] = bundled
        atomic_write_json(state_path, state)
    stale = _unplaced_examiner_ids(collection, bundled)
    held = held_by_unread(collection, stale, knowledge_dir, unread)
    kept = set().union(*held.values())
    stale = [i for i in stale if i not in kept]
    if stale:
        in_user = _user_ids(data_dir)
        gone = sorted(
            {
                (m or {}).get("file") or i
                for i, m in zip(
                    stale,
                    collection.get(ids=stale, include=["metadatas"])["metadatas"],
                    strict=False,
                )
                if i not in in_user
            }
        )
        for start in range(0, len(stale), 500):
            collection.delete(ids=stale[start : start + 500])
        log(
            f"  Removed {len(stale)} examiner record(s) from the shipped store "
            "(the examiner store holds the knowledge folder's files)"
        )
        if gone:
            log(
                f"  Removed {len(gone)} record source(s) whose file is no longer "
                f"in knowledge/: {', '.join(Path(g).name for g in gone)}"
            )
    package_state = PACKAGE_DATA_DIR / "user_state.json"
    if package_state.is_file() and package_state.resolve() != state_path.resolve():
        package_state.rename(package_state.with_name("user_state.json.migrated"))
        log(f"  Renamed {package_state} to user_state.json.migrated")
    return len(stale)


def _bundled_state(data_dir: Path, knowledge_dir: Path) -> tuple[dict, dict]:
    """The shipped state, and its entries for bundled files: the only files
    it keeps once user/ is committed."""
    state = read_state(data_dir / "user_state.json")
    bundled = {
        rel: entry
        for rel, entry in state["files"].items()
        if _bundled_or_unknown(knowledge_dir / rel, knowledge_dir)
    }
    return state, bundled


def _unplaced_examiner_ids(collection: Any, bundled: dict) -> list[str]:
    """The examiner record ids in the shipped store that no bundled file's
    entry lists: the cleanup deletes each one no unread path holds."""
    keep = {i for entry in bundled.values() for i in entry.get("record_ids") or []}
    return [
        i
        for i in collection.get(include=[])["ids"]
        if _EXAMINER_ID.match(i) and i not in keep
    ]


def held_by_unread(
    collection: Any, ids: list[str], knowledge_dir: Path, unread: SyncResult | None
) -> dict[str, set[str]]:
    """For each file ``unread`` couldn't read and each folder it couldn't
    list, the ids among ``ids`` it holds: a record whose file, from its
    metadata, lies in it. Both sides resolved: one folder spelled two ways
    (relative, "..", a link) is still one folder. A held path that won't
    resolve stays as spelled; a record's file that won't resolve (None) can't
    be placed, so every one holds it: unknown, not deleted. A record with no
    file isn't held."""
    named = [*unread.unreadable, *unread.unlistable] if unread else []
    if not ids or not named:
        return {}
    got = collection.get(ids=list(ids), include=["metadatas"])
    files = {
        i: _resolved(Path(m["file"]))
        for i, m in zip(got["ids"], got["metadatas"], strict=True)
        if (m or {}).get("file")
    }
    return {
        rel: {i for i, file in files.items() if _within(file, [path])}
        for rel, path in (
            (rel, _resolved(knowledge_dir / rel) or knowledge_dir / rel)
            for rel, _ in named
        )
    }


def _resolved(path: Path) -> Path | None:
    """``path`` resolved; None when resolution doesn't finish. A symlink loop
    makes a strict resolve raise (RuntimeError to Python 3.12, OSError from
    3.13), as an unsearchable folder does; a non-strict one, for a path that
    no longer exists, raises on a loop to 3.12 and from 3.13 returns the link
    itself. A result that is still a link didn't finish either."""
    try:
        real = path.resolve(strict=True)
    except FileNotFoundError:  # gone (a moved folder): resolved as far as it goes
        try:
            real = path.resolve()
        except (RuntimeError, OSError):
            return None
    except (RuntimeError, OSError):
        return None
    return None if real.is_symlink() else real


def _bundled_or_unknown(path: Path, root: Path) -> bool:
    """Kept by the cleanup: in a .bundled directory, or where that can't be
    told (a stat inside an unsearchable folder raises before Python 3.13)."""
    try:
        return _is_in_bundled_dir(path, root)
    except OSError:
        return True  # unknown, not deleted


def cleanup_failed(sync: SyncResult, error: BaseException) -> str:
    """What a writer says when the shipped store's cleanup fails after the
    examiner store committed: the store was updated; the cleanup wasn't done."""
    return (
        f"Examiner store updated ({sync.record_count} records), but cleaning its "
        f"records out of the shipped store failed: {type(error).__name__}: {error}"
    )


def _within(file: Path | None, held: list[Path]) -> bool:
    """A record's file is held: under a held path, or unplaceable (None)."""
    return file is None or any(file.is_relative_to(h) for h in held)


def _user_ids(data_dir: Path) -> set[str]:
    state = read_state(user_dir(data_dir) / "user_state.json")
    return {
        i for entry in state["files"].values() for i in entry.get("record_ids") or []
    }
