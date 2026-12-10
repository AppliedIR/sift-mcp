#!/usr/bin/env python3
"""
Build - Full index build from online sources and user documents.

Usage:
    python -m rag_mcp.build                  # Build from cache or fetch missing
    python -m rag_mcp.build --force-fetch    # Re-fetch all online sources
    python -m rag_mcp.build --skip-online    # Only process user documents
    python -m rag_mcp.build --dry-run        # Show what would be built
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import chromadb
from sentence_transformers import SentenceTransformer

from .constants import MANAGED_SENTINEL
from .fs_safety import FilesystemSafetyError, create_sentinel, safe_rmtree
from .ingest import (
    DEFAULT_KNOWLEDGE_DIR,
    get_document_records,
    load_ingested_state,
    save_user_state,
    scan_knowledge_folder,
)
from .sources import (
    SOURCES,
    get_cached_sources,
    load_disabled_sources,
    sources_dir,
    sync_source,
)
from .stores import (
    DEFAULT_SPACE,
    ModelMismatchError,
    cleanup_failed,
    cleanup_shipped,
    examiner_files,
    guard_model,
    records_to_carry,
    shipped_holds,
    sync_examiner_store,
    unread_lines,
)
from .utils import (
    ALLOWED_MODELS,
    augment_text_with_mitre,
    compute_file_hash,
    load_jsonl_records,
    load_mitre_lookup,
    resolve_data_dir,
    sanitize_metadata,
)

logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stdout)
logger = logging.getLogger(__name__)

# The shipped index's HNSW settings, stored in the collection so every reader
# searches with them. At chroma's default search width (ef_search 100) the
# graph a build makes can miss a query's exact best matches, and how many it
# misses at a given width changes from build to build: one build lost little
# at 400 and the next lost more there, while at 1600 that build missed the
# fewest, for about 1.5 ms more per search than at 400. The graph's own
# settings are chroma's defaults, written out so a chroma upgrade can't
# change them.
HNSW_CONFIG = {
    "space": "cosine",
    "ef_construction": 100,
    "max_neighbors": 16,
    "ef_search": 1600,
}


@dataclass
class BuildResult:
    """Result of a build operation."""

    status: str  # "success", "error"
    total_records: int = 0
    online_sources: int = 0
    online_records: int = 0
    user_documents: int = 0
    user_records: int = 0
    ingested_documents: int = 0
    ingested_records: int = 0
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def build(
    force_fetch: bool = False,
    skip_online: bool = False,
    no_bundled: bool = False,
    dry_run: bool = False,
    data_dir: Path | None = None,
    knowledge_dir: Path | None = None,
    model_name: str | None = None,
    strict_sources: bool = False,
) -> BuildResult:
    """
    Build complete ChromaDB index from scratch.

    Args:
        force_fetch: Re-fetch all online sources regardless of cache
        skip_online: Only process user documents (offline mode)
        no_bundled: Skip bundled reference content (AppliedIR, SANS)
        dry_run: Report what would be built without building
        strict_sources: A source that fails to sync fails the build before
            indexing (a release build), rather than falling back to its cache

    Returns:
        BuildResult with summary
    """
    data_dir = resolve_data_dir(data_dir)
    knowledge_dir = knowledge_dir or Path(
        os.environ.get("RAG_KNOWLEDGE_DIR", DEFAULT_KNOWLEDGE_DIR)
    )

    result = BuildResult(status="success")
    all_records = []

    # The examiner store keeps the index's model; another is refused before
    # anything is written
    try:
        model_name = guard_model(data_dir, model_name)
    except ModelMismatchError as e:
        result.status = "error"
        result.errors.append(str(e))
        logger.error(f"  {e}")
        return result

    # Ensure directories exist and are marked as managed
    src = sources_dir(data_dir)
    src.mkdir(parents=True, exist_ok=True)
    data_dir.mkdir(parents=True, exist_ok=True)

    # Create sentinel files to mark directories as managed by rag-mcp
    data_sentinel = data_dir / MANAGED_SENTINEL
    if not data_sentinel.exists():
        data_sentinel.touch()
        logger.debug(f"Created sentinel: {data_sentinel}")

    sources_sentinel = src / MANAGED_SENTINEL
    if not sources_sentinel.exists():
        sources_sentinel.touch()
        logger.debug(f"Created sentinel: {sources_sentinel}")

    # =========================================================================
    # Phase 1: Online Sources
    # =========================================================================
    if not skip_online:
        logger.info("=" * 60)
        logger.info(
            "Phase 1: Online Sources (clones ~20 repos, may take several minutes)"
        )
        logger.info("=" * 60)

        disabled = load_disabled_sources(data_dir)
        get_cached_sources(data_dir)  # warm cache for later use

        for name, source in SOURCES.items():
            if name in disabled:
                logger.info(f"  {name}: DISABLED (skipped)")
                continue

            cache_path = src / f"{name}.jsonl"

            # Check if we need to fetch
            need_fetch = force_fetch or not cache_path.exists()

            if need_fetch:
                if dry_run:
                    logger.info(f"  {name}: Would fetch from {source.repo}")
                    continue
                else:
                    fetch_result = sync_source(
                        name, force=force_fetch, data_dir=data_dir
                    )
                    if fetch_result.status != "success":
                        if strict_sources:  # a release never ships an old cache
                            result.status = "error"
                            result.errors.append(f"{name}: {fetch_result.message}")
                            return result
                        result.warnings.append(f"{name}: {fetch_result.message}")
                        # Try to use existing cache if available
                        if not cache_path.exists():
                            continue
                    elif strict_sources and not fetch_result.records:
                        # a sync that found nothing is no source for a release
                        result.status = "error"
                        result.errors.append(f"{name}: 0 records")
                        return result
                    elif fetch_result.licence_error:
                        problem = f"{name}: {fetch_result.licence_error}"
                        if strict_sources:  # a release ships each licence
                            result.status = "error"
                            result.errors.append(problem)
                            return result
                        result.warnings.append(problem)

            # Load from cache
            if cache_path.exists():
                records = load_jsonl_records(cache_path)
                all_records.extend(records)
                result.online_sources += 1
                result.online_records += len(records)
                logger.info(f"  {name}: {len(records)} records")
            else:
                logger.info(f"  {name}: No cache available")

    # =========================================================================
    # Phase 2: Watched User Documents (knowledge/)
    # =========================================================================
    logger.info("")
    logger.info("=" * 60)
    logger.info("Phase 2: Bundled Documents (knowledge/)")
    logger.info("=" * 60)

    # The examiner's own files go to the examiner store (after the build),
    # never into the shipped index or its bundle
    scan = scan_knowledge_folder(knowledge_dir, only_bundled=True)
    if no_bundled:
        scan.supported = []
        logger.info("  (bundled content skipped: --no-bundled)")

    # Report unsupported files
    for path, message in scan.unsupported:
        rel_path = (
            path.relative_to(knowledge_dir) if knowledge_dir in path.parents else path
        )
        result.warnings.append(f"{rel_path}: {message}")
        logger.info(f"  {rel_path}: UNSUPPORTED ({message})")

    # Process supported files
    user_state = {"version": 1, "files": {}}

    for path in scan.supported:
        rel_path = str(path.relative_to(knowledge_dir))

        if dry_run:
            logger.info(f"  {rel_path}: Would process")
            continue

        records = get_document_records(path, source_prefix="user")
        if records:
            all_records.extend(records)
            result.user_documents += 1
            result.user_records += len(records)
            logger.info(f"  {rel_path}: {len(records)} records")

            # Track in state
            user_state["files"][rel_path] = {
                "hash": compute_file_hash(path),
                "size": path.stat().st_size,
                "id_prefix": f"user_{path.stem}",
                "records": len(records),
                "record_ids": [r["id"] for r in records],
                "processed_at": datetime.now(timezone.utc).isoformat(),
            }

    if not scan.supported:
        logger.info("  (no user documents)")

    # =========================================================================
    # Phase 3: Ingested Documents
    # =========================================================================
    logger.info("")
    logger.info("=" * 60)
    logger.info("Phase 3: Ingested Documents")
    logger.info("=" * 60)

    ingested_state = load_ingested_state(data_dir)
    ingested_docs = ingested_state.get("documents", {})

    if ingested_docs:
        # WARNING: Full rebuild destroys ChromaDB including ingested documents.
        # The original files may no longer exist, so we cannot re-index them.
        # User must re-ingest after rebuild.
        total_ingested = sum(info.get("records", 0) for info in ingested_docs.values())
        result.warnings.append(
            f"Full rebuild will DESTROY {len(ingested_docs)} ingested document(s) "
            f"({total_ingested} records). Re-ingest them after build completes."
        )
        logger.info("")
        logger.info(
            f"  WARNING: {len(ingested_docs)} ingested document(s) will be lost!"
        )
        logger.info("           ChromaDB is rebuilt from scratch.")
        logger.info(
            "           Re-run 'python -m rag_mcp.refresh --skip-online' after build."
        )
        logger.info("")
        for name, info in ingested_docs.items():
            result.ingested_documents += 1
            result.ingested_records += info.get("records", 0)
            logger.info(f"  {name}: {info.get('records', 0)} records (WILL BE LOST)")
    else:
        logger.info("  (no ingested documents)")

    # =========================================================================
    # Phase 4: Build ChromaDB Index
    # =========================================================================
    if dry_run:
        logger.info("")
        logger.info("=" * 60)
        logger.info("Dry Run Summary")
        logger.info("=" * 60)
        logger.info(f"  Would build index with ~{len(all_records)} records")
        result.total_records = len(all_records)
        return result

    logger.info("")
    logger.info("=" * 60)
    logger.info(
        "Phase 4: Building ChromaDB Index (slowest step, ~5-15 minutes depending on CPU)"
    )
    logger.info("=" * 60)

    if not all_records:
        logger.info("  No records to index!")
        result.status = "error"
        result.errors.append("No records to index")
        return result

    # Validate model
    if model_name not in ALLOWED_MODELS:
        result.status = "error"
        result.errors.append(f"Invalid model: {model_name}")
        return result

    # Load MITRE lookup for text augmentation
    logger.info("  Loading MITRE technique lookup for text augmentation...")
    mitre_lookup = load_mitre_lookup(src)
    logger.info(f"  Loaded {len(mitre_lookup)} MITRE technique mappings")

    # Load embedding model
    logger.info(f"  Loading embedding model: {model_name}")
    model = SentenceTransformer(model_name)

    # Initialize ChromaDB
    chroma_path = data_dir / "chroma"
    logger.info(f"  Initializing ChromaDB at: {chroma_path}")

    # The examiner's records this store holds before user/ is committed go
    # into the new store; cleanup_shipped places each once user/ commits
    try:
        carried = records_to_carry(data_dir, {r["id"] for r in all_records})
    except Exception as e:
        why = (
            "The index was not rebuilt, and nothing in it was changed: the "
            f"examiner's records in it can't be read ({e}). Move {chroma_path} "
            "aside to build without them."
        )
        result.status = "error"
        result.errors.append(why)
        logger.error(f"  {why}")
        return result

    # Safely remove old index if exists (requires sentinel file)
    if chroma_path.exists():
        try:
            safe_rmtree(chroma_path, root=data_dir, require_sentinel_file=True)
            logger.info("  Removed existing ChromaDB index")
        except FilesystemSafetyError as e:
            # First build or missing sentinel - use safe_rmtree without sentinel requirement
            # All other safety checks (forbidden paths, root containment, depth) still apply
            logger.warning(f"  Could not safely remove old index: {e}")
            logger.warning(
                "  Attempting first-time setup removal (sentinel not required)..."
            )
            try:
                safe_rmtree(chroma_path, root=data_dir, require_sentinel_file=False)
                logger.info("  Removed old index (first-time setup, no sentinel)")
            except FilesystemSafetyError as e2:
                result.status = "error"
                result.errors.append(f"Filesystem safety error: {e2}")
                return result

    # Create ChromaDB directory with sentinel
    chroma_path.mkdir(parents=True, exist_ok=True)
    create_sentinel(chroma_path)
    logger.info(f"  Created managed directory with sentinel: {chroma_path}")

    client = chromadb.PersistentClient(path=str(chroma_path))
    collection = client.create_collection(
        name="ir_knowledge",
        metadata={"hnsw:space": "cosine"},
        configuration={"hnsw": dict(HNSW_CONFIG)},
    )

    # Batch embed and add records
    batch_size = 100
    total = len(all_records)

    logger.info(f"  Embedding {total} records (this takes 5-15 minutes)...")

    augmented_count = 0
    for i in range(0, total, batch_size):
        batch = all_records[i : i + batch_size]

        ids = [r["id"] for r in batch]
        # Augment text with MITRE technique names before embedding
        texts = []
        for r in batch:
            original = r["text"]
            augmented = augment_text_with_mitre(original, mitre_lookup)
            texts.append(augmented)
            if augmented != original:
                augmented_count += 1
        metadatas = [sanitize_metadata(r.get("metadata", {})) for r in batch]

        # Embed batch (using augmented text for richer embeddings)
        embeddings = model.encode(texts).tolist()

        # Add to collection
        collection.add(
            ids=ids, documents=texts, embeddings=embeddings, metadatas=metadatas
        )

        if (i + batch_size) % 1000 == 0 or i + batch_size >= total:
            logger.info(f"    {min(i + batch_size, total)}/{total} records")

    result.total_records = total
    logger.info(
        f"  Text augmentation: {augmented_count} records enriched with MITRE technique names"
    )
    for start in range(0, len(carried["ids"]), 500):
        collection.add(**{k: v[start : start + 500] for k, v in carried.items()})
    if carried["ids"]:
        logger.info(f"  Kept {len(carried['ids'])} examiner record(s) of the old index")

    # =========================================================================
    # Phase 5: Save State and Metadata
    # =========================================================================
    logger.info("")
    logger.info("=" * 60)
    logger.info("Phase 5: Saving State")
    logger.info("=" * 60)

    # Save the shipped state: bundled files only
    save_user_state(user_state, data_dir)
    logger.info(f"  Saved user_state.json ({len(user_state['files'])} bundled files)")

    # Collect all sources for metadata
    all_sources = set()
    for rec in all_records:
        source = rec.get("metadata", {}).get("source", "unknown")
        all_sources.add(source)

    # Save metadata
    metadata = {
        "version": "2.0.0",
        "created": datetime.now(timezone.utc).isoformat(),
        "model": model_name,
        "install_method": "build",
        "chromadb_version": chromadb.__version__,
        "record_count": total,
        "source_count": len(all_sources),
        "sources": sorted(all_sources),
    }

    metadata_path = data_dir / "metadata.json"
    with open(metadata_path, "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)
    logger.info("  Saved metadata.json")

    # The examiner store: user/ is outside chroma/, so the rebuild left it
    # alone; bring it in line with the folder, commit, then clean up
    logger.info(f"  Your documents: {len(examiner_files(knowledge_dir))} file(s)")
    sync = None  # set once the examiner store has committed
    try:
        sync = sync_examiner_store(
            data_dir,
            knowledge_dir,
            model_name,
            lambda texts: model.encode(texts).tolist(),
            space=(collection.metadata or {}).get("hnsw:space", DEFAULT_SPACE),
        )
        logger.info(f"  Examiner store: {sync.record_count} records")
        held = shipped_holds(data_dir, knowledge_dir, collection, sync)
        for line in [*unread_lines(sync, held), *sync.untagged]:
            logger.warning(f"  {line}")
            result.warnings.append(line)
        cleanup_shipped(data_dir, knowledge_dir, collection, logger.info, sync)
    except Exception as e:
        result.status = "error"
        why = (
            f"Examiner store not updated: {e}"
            if sync is None
            else cleanup_failed(sync, e)  # it committed: only the cleanup failed
        )
        result.errors.append(why)
        logger.error(f"  {why}")

    # =========================================================================
    # Summary
    # =========================================================================
    logger.info("")
    logger.info("=" * 60)
    logger.info("Build Complete")
    logger.info("=" * 60)
    logger.info(f"  Total records: {result.total_records}")
    logger.info(
        f"  Online sources: {result.online_sources} ({result.online_records} records)"
    )
    logger.info(
        f"  User documents: {result.user_documents} ({result.user_records} records)"
    )
    logger.info(
        f"  Ingested documents: {result.ingested_documents} ({result.ingested_records} records)"
    )

    if result.warnings:
        logger.info("")
        logger.info("Warnings:")
        for w in result.warnings:
            logger.info(f"  - {w}")

    return result


def main() -> int:
    """Main entry point."""
    parser = argparse.ArgumentParser(description="Build RAG index")
    parser.add_argument(
        "--force-fetch", action="store_true", help="Re-fetch all online sources"
    )
    parser.add_argument(
        "--skip-online", action="store_true", help="Only process user documents"
    )
    parser.add_argument(
        "--no-bundled",
        action="store_true",
        help="Skip bundled reference content (AppliedIR, SANS)",
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="Show what would be built"
    )
    parser.add_argument(
        "--data-dir", type=Path, help="Data directory (default: ./data)"
    )
    parser.add_argument(
        "--knowledge-dir", type=Path, help="Knowledge directory (default: ./knowledge)"
    )
    args = parser.parse_args()

    result = build(
        force_fetch=args.force_fetch,
        skip_online=args.skip_online,
        no_bundled=args.no_bundled,
        dry_run=args.dry_run,
        data_dir=args.data_dir,
        knowledge_dir=args.knowledge_dir,
    )

    return 0 if result.status == "success" else 1


if __name__ == "__main__":
    sys.exit(main())
