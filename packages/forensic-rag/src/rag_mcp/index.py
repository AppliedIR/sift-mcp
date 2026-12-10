"""
RAG Index - ChromaDB and embedding model wrapper.

This module provides the core search functionality, keeping the embedding
model and vector index loaded in memory for fast queries (~50ms).
"""

from __future__ import annotations

import json
import logging
import math
import os
import re
import threading
from pathlib import Path
from typing import Any

import chromadb
from chromadb.errors import ChromaError
from sentence_transformers import SentenceTransformer

from .stores import (
    DEFAULT_SPACE,
    USER_COLLECTION,
    is_committed,
    layout,
    read_json,
    user_dir,
)
from .tuning_config import TuningConfig, load_tuning_config
from .utils import (
    ALLOWED_MODELS,
    DEFAULT_MODEL_NAME,
    MAX_RETRIEVE,
    MAX_TOP_K,
    MITRE_ID_PATTERN,
    augment_text_with_mitre,
    load_mitre_lookup,
    resolve_data_dir,
)

logger = logging.getLogger(__name__)

# Query logging is OFF by default for privacy.
# Users must explicitly enable by adding handlers to these loggers.
# See README.md "Query Analysis and Tuning" section.
_metrics_logger = logging.getLogger("rag_mcp.query_metrics")
_attention_logger = logging.getLogger("rag_mcp.attention")
_metrics_logger.addHandler(logging.NullHandler())
_attention_logger.addHandler(logging.NullHandler())
_metrics_logger.propagate = False
_attention_logger.propagate = False

# Search constants
MAX_TEXT_LENGTH = 1500  # Truncate results for display
EMPTY_MATCH = (
    "No record in the knowledge base matches all of these filters together. Remove a filter or "
    "change its value to widen the search; list_knowledge_sources lists the sources to filter on."
)
FILTER_FIELDS = ("source", "mitre_techniques", "platform")

# Default values (can be overridden by tuning_config.json)
# These are used if no config file exists
DEFAULT_SOURCE_BOOST = {
    "forensic_clarifications": 1.15,  # Authoritative forensic guidance
}
DEFAULT_KEYWORD_BOOST = 1.15  # 15% boost for results containing query terms
DEFAULT_LOW_SCORE_THRESHOLD = 0.50  # Queries with top scores below this need attention
DEFAULT_WEAK_MITRE_THRESHOLD = (
    0.60  # MITRE queries scoring below this may have missing data
)


def _tell(fact: str) -> str:
    """A fault only the examiner can fix, as the AI is told it: the fact, the
    hand-off, and where the examiner's steps are."""
    return (
        f'{fact} Tell the examiner once; the "Knowledge index" section of the '
        "Valhuntir updating guide (docs/updating.md) gives the examiner the steps."
    )


def _names_source(text: str, source: str) -> bool:
    """The one source comparison for a source= filter: either names the
    other, case ignored. text is already lower case."""
    return text in source.lower() or source.lower() in text


def _other_platform(asked: str, tag: str) -> bool:
    """The one platform comparison: a tag that names a platform, not the one
    asked for. A tag of "" names none, so it is untagged and never left out."""
    return bool(tag) and asked.lower() not in tag.lower()


NOT_INSTALLED = _tell(
    "The forensic knowledge index is missing or can't be opened, so knowledge "
    "search is unavailable."
)
FALLBACK = _tell(
    "These filtered results may be incomplete: the knowledge base could not apply the filters, which "
    "happens while an update is being written to it. Use what is returned and search again once the "
    "update finishes; get_knowledge_stats shows whether its record count is still changing. If this "
    "warning stays after that, the update did not complete."
)


def _unlisted_note(sources: list[str]) -> str:
    """A source text that names stored sources the index's source list doesn't
    name yet: an update wrote their records and hasn't finished."""
    names = ", ".join(sources)
    return _tell(
        f"These filtered results may be incomplete: the knowledge base holds records "
        f"of {names}, which its source list doesn't name yet, so this source filter "
        "leaves them out. That happens while an update is being written to it. To "
        "include them now, search again with source_ids naming them; once the update "
        "finishes, this filter includes them. If this warning stays after that, the "
        "update did not complete."
    )


def _left_out(cause: str, may: bool = False) -> str:
    """What search lacks when the examiner store is out."""
    verb = "may be" if may else "are"
    return _tell(
        f"The examiner's knowledge-folder documents {verb} missing from knowledge "
        f"search: {cause}. Use the results it returns."
    )


class RAGIndex:
    """
    Wrapper for ChromaDB vector store and embedding model.

    Keeps the model (~400MB) and index loaded in memory for fast queries.

    Attributes:
        model: SentenceTransformer embedding model
        collection: ChromaDB collection
        available_sources: Cached list of source names
    """

    def __init__(
        self, index_dir: Path | None = None, model_name: str | None = None
    ) -> None:
        """
        Initialize the RAG index.

        Args:
            index_dir: Path to ChromaDB index directory
            model_name: Sentence transformer model name
        """
        self.index_dir = resolve_data_dir(index_dir)
        self.model_name = model_name or os.environ.get(
            "RAG_MODEL_NAME", DEFAULT_MODEL_NAME
        )

        self.model: SentenceTransformer | None = None
        self.collection: Any | None = None
        self.available_sources: list[str] = []
        self._mitre_lookup: dict[str, str] = {}  # T1003 -> "OS Credential Dumping"
        self._tuning_config: TuningConfig | None = None
        self._loaded = False
        # One client per store for the life of the process; a refresh or
        # download by another process changes metadata.json, and the next
        # call closes and reopens it (the lock keeps searches out meanwhile)
        self._client: Any | None = None
        self._marker: tuple[int | None, ...] | None = None
        self._lock = threading.RLock()
        # The examiner's store, merged into search only when committed and
        # embedded like the shipped store
        self._user_client: Any | None = None
        self._user_collection: Any | None = None
        self._user_meta: dict[str, Any] = {}
        self._store_warning: str | None = None
        self._values: dict[
            str, tuple[Any, tuple, dict[str, set[str]]]
        ] = {}  # per store: FILTER_FIELDS' values, as of its signal

    @property
    def is_loaded(self) -> bool:
        """Check if the index is loaded and ready for queries."""
        return self._loaded

    def load(self) -> None:
        """Load the embedding model and ChromaDB index into memory."""
        with self._lock:
            if self._loaded:
                return

            # Security: validate model name against allowlist
            if self.model_name not in ALLOWED_MODELS:
                raise ValueError(
                    f"Model '{self.model_name}' is not allowed. "
                    "Use one of the approved embedding models."
                )

            logger.info(f"Loading embedding model: {self.model_name}")
            self.model = SentenceTransformer(self.model_name)
            self._open_stores()
            self._loaded = True

    def _metadata_marker(self) -> tuple[int | None, ...]:
        """Both stores' metadata.json ctimes: every write and every extraction
        changes them (an extracted file keeps the archive's mtime), and the
        examiner's appears when its store is committed; and the examiner
        folder's, which changes when an update creates the folder."""

        def ctime(path: Path) -> int | None:
            try:
                return path.stat().st_ctime_ns
            except OSError:
                return None

        return (
            ctime(self.index_dir / "metadata.json"),
            ctime(user_dir(self.index_dir) / "metadata.json"),
            ctime(user_dir(self.index_dir)),
        )

    def _store_signal(self, origin: str) -> tuple:
        """What changes when a store's records do: its database and write-ahead
        log. A refresh that stops part way leaves metadata.json, and so the
        marker, as it was. Opening a client changes it too, which costs only a
        re-read."""
        base = self.index_dir if origin == "shipped" else user_dir(self.index_dir)

        def stat(name: str) -> tuple | None:
            try:
                s = (base / "chroma" / name).stat()
            except OSError:
                return None
            return (s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)

        return (stat("chroma.sqlite3"), stat("chroma.sqlite3-wal"))

    def _reload_if_changed(self) -> None:
        """Reopen the store when another process has changed it since loading.

        Chroma caches one system per path, so the client is closed before the
        store is reopened; otherwise the reopened handle reads the old data.
        """
        with self._lock:
            if not self._loaded or self._metadata_marker() == self._marker:
                return
            logger.info("Index changed on disk; reloading")
            self._close_stores()
            self._open_stores()

    def _close_stores(self) -> None:
        for client in (self._client, self._user_client):
            if client is not None:
                try:
                    client.close()
                except Exception as e:  # a failed close mustn't block the reopen
                    logger.warning(f"Closing an index client failed: {e}")
        self._client = self._user_client = None
        self.collection = self._user_collection = None
        self._values = {}

    def _open_user_store(self) -> None:
        """Open the examiner store when it is committed and comparable."""
        self._user_client = self._user_collection = None
        self._user_meta = {}
        self._store_warning = None
        if not is_committed(self.index_dir):
            # legacy: the examiner's records are in the shipped store
            if layout(self.index_dir) == "uncommitted":
                self._store_warning = _left_out(
                    "the last update of their store didn't finish", may=True
                )
            return
        meta = read_json(user_dir(self.index_dir) / "metadata.json")
        shipped_model = (
            read_json(self.index_dir / "metadata.json").get("model")
            or DEFAULT_MODEL_NAME
        )
        shipped_space = (self.collection.metadata or {}).get(
            "hnsw:space", DEFAULT_SPACE
        )
        if (meta.get("model"), meta.get("hnsw:space")) != (
            shipped_model,
            shipped_space,
        ):
            self._store_warning = _left_out(
                "their store was embedded with a different model or distance "
                "setting than the shipped sources"
            )
            return
        try:
            client = chromadb.PersistentClient(
                path=str(user_dir(self.index_dir) / "chroma")
            )
            self._user_collection = client.get_collection(USER_COLLECTION)
            self._user_client = client
            self._user_meta = meta
        except Exception as e:
            logger.warning(f"Examiner store can't be opened: {e}")
            self._store_warning = _left_out("their store can't be opened")

    def _open_stores(self) -> None:
        """Open the index and its per-index lookups. The marker is read
        first (so a change made meanwhile still reloads) and kept only once
        the open succeeds (so a failed open is retried)."""
        marker = self._metadata_marker()
        logger.info("Loading ChromaDB index...")
        chroma_path = self.index_dir / "chroma"
        if not chroma_path.exists():
            # Security: Log internal path but don't expose in exception
            logger.error(f"Index not found at: {chroma_path}")
            raise FileNotFoundError(NOT_INSTALLED)
        try:
            self._client = chromadb.PersistentClient(path=str(chroma_path))
            self.collection = self._client.get_collection("ir_knowledge")
        except Exception as e:
            logger.error(f"Shipped store can't be opened: {e}")
            self._close_stores()
            raise FileNotFoundError(NOT_INSTALLED) from e
        self._open_user_store()

        # Cache available sources
        self._load_available_sources()
        for source in self._user_meta.get("sources") or []:
            if source not in self.available_sources:
                self.available_sources.append(source)

        # Build MITRE technique lookup from source data (dynamic - updates with refresh)
        self._load_mitre_lookup()

        # Load tuning configuration (thresholds, boosts)
        self._tuning_config = load_tuning_config()
        if self._tuning_config.last_modified:
            logger.info(
                f"Tuning config loaded (last modified: {self._tuning_config.last_modified})"
            )

        count = self.collection.count()
        logger.info(
            f"Ready. {count} documents indexed from {len(self.available_sources)} sources."
        )
        logger.info(f"MITRE lookup loaded: {len(self._mitre_lookup)} technique IDs")
        self._marker = marker

    def _load_available_sources(self) -> None:
        """Load source names from metadata.json or scan collection."""
        metadata_file = self.index_dir / "metadata.json"
        if metadata_file.exists():
            try:
                with open(metadata_file, encoding="utf-8") as f:
                    metadata = json.load(f)
                    self.available_sources = metadata.get("sources", [])
                    if self.available_sources:
                        return
            except (OSError, json.JSONDecodeError):
                pass

        # Fallback: scan collection
        if self.collection is None:
            return
        logger.info("Scanning collection for sources (metadata.json missing)")
        results = self.collection.get(include=["metadatas"])
        sources: set[str] = set()
        for meta in results["metadatas"]:
            if meta and "source" in meta:
                sources.add(meta["source"])
        self.available_sources = sorted(sources)

    def _load_mitre_lookup(self) -> None:
        """
        Build MITRE technique ID -> name lookup from source data.

        Uses the shared load_mitre_lookup function from utils.py, which loads
        dynamically from mitre_attack.jsonl so it stays current when MITRE
        data is refreshed.
        """
        sources_dir = self.index_dir / "sources"
        self._mitre_lookup = load_mitre_lookup(sources_dir)

    def _augment_query(self, query: str) -> str:
        """
        Augment query by expanding MITRE technique IDs with their names.

        Example: "T1003" -> "T1003 OS Credential Dumping"
        Example: "T1003.001 detection" -> "T1003.001 LSASS Memory detection"

        Uses the shared augment_text_with_mitre function from utils.py.

        Args:
            query: Original user query

        Returns:
            Query with MITRE IDs expanded to include technique names
        """
        return augment_text_with_mitre(query, self._mitre_lookup)

    @staticmethod
    def _extract_boost_terms(query: str) -> list[str]:
        """
        Extract significant terms from query for keyword boosting.

        Extracts:
        - Tool/technique names (mimikatz, malfind, volatility)
        - MITRE IDs (T1003, T1003.001)
        - Significant technical terms (3+ chars, not stopwords)

        Args:
            query: Search query

        Returns:
            List of terms to boost in results
        """
        # Common stopwords to ignore
        stopwords = {
            "the",
            "and",
            "for",
            "how",
            "what",
            "when",
            "where",
            "why",
            "with",
            "from",
            "this",
            "that",
            "these",
            "those",
            "are",
            "was",
            "were",
            "been",
            "being",
            "have",
            "has",
            "had",
            "does",
            "did",
            "will",
            "would",
            "could",
            "should",
            "may",
            "might",
            "must",
            "can",
            "detect",
            "detection",
            "find",
            "search",
            "query",
            "using",
            "via",
            "through",
        }

        terms = []
        # Split on non-alphanumeric (preserve dots for T1003.001)
        for word in re.split(r"[^\w.]", query.lower()):
            word = word.strip(".")
            if len(word) >= 3 and word not in stopwords:
                terms.append(word)

        # Also extract MITRE IDs specifically
        mitre_ids = MITRE_ID_PATTERN.findall(query)
        terms.extend(tid.upper() for tid in mitre_ids)

        return list(set(terms))

    @staticmethod
    def _term_weights(candidates: list, terms: list[str]) -> dict[str, float]:
        """
        Weigh each query term by how few of the nearest records hold it.

        A term most of them hold (incident, guide) says little about which
        record answers the query; a term few hold (nist, emotet) says much.

        Args:
            candidates: The nearest records, nearest first
            terms: The query's terms to boost

        Returns:
            Each term's weight, log(1 + records / records holding it)
        """
        texts = [
            f"{(meta or {}).get('title', '')} {doc or ''}".lower()
            for doc, meta, _distance, _origin in candidates[:MAX_TOP_K]
        ]
        weights = {}
        for term in terms:
            held = sum(1 for text in texts if term.lower() in text)
            weights[term] = math.log(1 + len(texts) / max(held, 1))
        return weights

    def _calculate_keyword_boost(
        self, text: str, title: str, weights: dict[str, float]
    ) -> float:
        """
        Calculate keyword boost multiplier based on exact term matches.

        Args:
            text: Document text
            title: Document title
            weights: Each term to check for, with its weight (_term_weights)

        Returns:
            Boost multiplier: 1.0 with none of the terms, the configured full
            boost with all of them, and the share of the terms' weight the
            record holds between
        """
        total = sum(weights.values())
        if total <= 0:
            return 1.0

        # Get keyword boost from tuning config
        keyword_boost = DEFAULT_KEYWORD_BOOST
        if self._tuning_config:
            keyword_boost = self._tuning_config.keyword_boost

        combined = f"{title.lower()} {text.lower()}"
        held = sum(w for term, w in weights.items() if term.lower() in combined)
        return 1.0 + (keyword_boost - 1.0) * held / total

    def get_matching_sources(self, source_filter: str | None) -> list[str]:
        """
        Get sources matching a partial filter string.

        Args:
            source_filter: Partial source name (e.g., "sigma" matches "sigma_rules_rag")

        Returns:
            List of matching source names, or all sources if filter is None
        """
        if not source_filter:
            return self.available_sources
        source_filter = source_filter.lower()
        return [s for s in self.available_sources if _names_source(source_filter, s)]

    def _unlisted(self, source_filter: str) -> list[str]:
        """The stored source values a source text names that metadata.json
        doesn't list (a refresh writes its records before metadata.json), as
        read for this search: the filter, built from the list, leaves them out."""
        stored = {s for entry in self._values.values() for s in entry[2]["source"]}
        listed = set(self.available_sources)
        return sorted(
            s for s in stored if s not in listed and _names_source(source_filter, s)
        )

    @staticmethod
    def _values_of(metas) -> dict[str, set[str]]:
        """Each filter field's distinct string values (a value of another type matches no filter)."""
        return {
            f: {m[f] for m in metas if m and isinstance(m.get(f), str)}
            for f in FILTER_FIELDS
        }

    @staticmethod
    def _allowed(values, sources, technique, platform) -> dict[str, tuple[str, set]]:
        """The one place a filter is decided: per filtered field, "$in" and the
        given values it keeps, or "$nin" and the given values it leaves out.
        A platform filter leaves out only the other platforms, so a record with
        no platform tag, or a tag of "", is kept."""
        tests = {}
        if sources is not None:
            tests["source"] = ("$in", sources.__contains__)
        if technique:
            t = technique.upper()
            tests["mitre_techniques"] = ("$in", lambda v: t in v.upper())
        if platform:
            tests["platform"] = ("$nin", lambda v: _other_platform(platform, v))
        return {
            f: (op, {v for v in values[f] if test(v)})
            for f, (op, test) in tests.items()
        }

    def _where(self, origin, collection, rules):
        """The filter as one store's stored values: None when an "$in" field has
        none there (no query), {} when nothing is left out (no where)."""
        # The signal is read first, so a write made during the read re-reads
        signal = self._store_signal(origin)
        entry = self._values.get(origin)
        if entry is None or entry[0] is not collection or entry[1] != signal:
            got = collection.get(include=["metadatas"])
            entry = (collection, signal, self._values_of(got["metadatas"]))
            self._values[origin] = entry
        allowed = self._allowed(entry[2], **rules)
        if not all(v for op, v in allowed.values() if op == "$in"):
            return None
        clauses = [{f: {op: sorted(v)}} for f, (op, v) in allowed.items() if v]
        if len(clauses) < 2:
            return clauses[0] if clauses else {}
        return {"$and": clauses}

    @staticmethod
    def _readable(doc, meta, platform=None) -> bool:
        """A string document, metadata, and string source/title/mitre_techniques/platform where present.
        Under a platform filter, not tagged for another platform: a record
        written after the store's values were read can pass the store's query."""
        if not isinstance(doc, str) or meta is None:
            return False
        if not all(
            isinstance(meta[f], str)
            for f in ("source", "title", "mitre_techniques", "platform")
            if f in meta
        ):
            return False
        return not (platform and _other_platform(platform, meta.get("platform", "")))

    def _kept(self, candidates, rules):
        """A store's unrestricted pool, (id, doc, meta, distance) each: the
        records whose values the filter matches."""
        allowed = self._allowed(self._values_of([c[2] for c in candidates]), **rules)

        def keeps(meta, f, op, v) -> bool:
            if op == "$nin" and f not in meta:
                return True  # no tag: nothing to leave out
            if not isinstance(meta.get(f), str):
                return False
            return (meta[f] in v) == (op == "$in")

        return [
            c
            for c in candidates
            if all(keeps(c[2] or {}, f, op, v) for f, (op, v) in allowed.items())
        ]

    @staticmethod
    def _is_mitre_id(query: str) -> bool:
        """Check if query is a MITRE technique ID (T1003, TA0001, etc.)."""
        return bool(re.match(r"^T[AS]?\d{4}(\.\d{3})?$", query.strip().upper()))

    @staticmethod
    def _boost_mitre_matches(
        results: list[dict[str, Any]], mitre_id: str, top_k: int
    ) -> list[dict[str, Any]]:
        """
        Re-rank results to boost exact MITRE technique ID matches to the top.

        Args:
            results: List of search result dicts
            mitre_id: MITRE technique ID to boost (e.g., "T1003")
            top_k: Maximum results to return

        Returns:
            Re-ranked results with exact MITRE matches first
        """
        mitre_id_upper = mitre_id.strip().upper()
        exact_matches: list[dict[str, Any]] = []
        other_results: list[dict[str, Any]] = []

        for r in results:
            techniques = r.get("mitre_techniques", "").upper()
            technique_list = [t.strip() for t in techniques.split(",")]
            if mitre_id_upper in technique_list:
                exact_matches.append(r)
            else:
                other_results.append(r)

        combined = exact_matches + other_results
        for i, r in enumerate(combined[:top_k]):
            r["rank"] = i + 1

        return combined[:top_k]

    def search(
        self,
        query: str,
        top_k: int = 5,
        source: str | None = None,
        source_ids: list[str] | None = None,
        technique: str | None = None,
        platform: str | None = None,
    ) -> dict[str, Any]:
        """
        Search the knowledge base using semantic similarity.

        Args:
            query: Natural language search query
            top_k: Number of results to return (max 100)
            source: Optional source filter (partial/substring match, for backward compatibility)
            source_ids: Optional list of exact source IDs to filter (deterministic matching)
            technique: Optional MITRE technique filter
            platform: Optional platform filter (windows, linux, macos): records
                tagged for another platform are left out; records with no
                platform tag are not excluded. Each result's platform field
                shows its platform tag, "" when none

        Note:
            If both source and source_ids are provided, source_ids takes precedence
            for deterministic behavior. Use source_ids for reliable, exact filtering.

        Returns:
            dict with results, matched_sources, and any warnings
        """
        if not self._loaded:
            self.load()
        with self._lock:
            self._reload_if_changed()
            return self._search(query, top_k, source, source_ids, technique, platform)

    def _search(
        self,
        query: str,
        top_k: int,
        source: str | None,
        source_ids: list[str] | None,
        technique: str | None,
        platform: str | None,
    ) -> dict[str, Any]:
        # Enforce top_k bounds (defense-in-depth)
        if not isinstance(top_k, int) or top_k < 1:
            top_k = 5
        elif top_k > MAX_TOP_K:
            top_k = MAX_TOP_K

        is_mitre_query = self._is_mitre_id(query)

        # Determine retrieval count
        # source_ids (exact match) takes precedence over source (substring match)
        source_filter = source.lower() if source and not source_ids else None
        source_ids_set = set(source_ids) if source_ids else None
        matched_sources = (
            self.get_matching_sources(source_filter) if source_filter else []
        )

        # Every search scores the same nearest records, so a record the boosts lift
        # into the top_k is found whatever top_k is asked for
        retrieve_k = MAX_TOP_K
        rules = None  # the filter; _allowed decides it per store and the store's query applies it
        if source_filter or source_ids_set or technique or platform:
            retrieve_k = min(MAX_RETRIEVE, top_k * 50)
            sources = source_ids_set or (
                set(matched_sources) if source_filter else None
            )
            rules = {"sources": sources, "technique": technique, "platform": platform}

        # Augment query with MITRE technique names for better semantic matching
        augmented_query = self._augment_query(query)
        if augmented_query != query:
            logger.debug(f"Query augmented: '{query}' -> '{augmented_query}'")

        # Extract terms for keyword boosting (hybrid search)
        boost_terms = self._extract_boost_terms(query)

        # Embed query and search
        query_embedding = self.model.encode(augmented_query).tolist()
        notes: list[str] = []
        unlisted: list[str] = []
        if rules is None:
            candidates = self._nearest(query_embedding, retrieve_k)
        else:
            self._fell_back = False
            candidates = self._nearest(query_embedding, retrieve_k, rules)
            # a source text naming no source has its own answer (matched_sources)
            named = not (source_filter and not matched_sources)
            if not candidates and not self._fell_back and named:
                self._values = {}  # an empty match is rechecked against the stores as they are now
                candidates = self._nearest(query_embedding, retrieve_k, rules)
            unlisted = self._unlisted(source_filter) if source_filter else []
            if self._fell_back:
                notes.append(FALLBACK)
            elif not candidates and named and not unlisted:
                notes.append(EMPTY_MATCH)
            if unlisted:
                notes.append(_unlisted_note(unlisted))
        merged = self._user_collection is not None
        term_weights = self._term_weights(candidates, boost_terms)

        # Format and filter results
        formatted = []
        for doc, meta, distance, origin in candidates:
            meta = meta or {}
            score = 1 - distance
            raw_score = score

            # Apply source boost for authoritative sources
            result_source = meta.get("source", "")
            source_boosts = DEFAULT_SOURCE_BOOST
            if self._tuning_config:
                source_boosts = self._tuning_config.source_boosts
            if result_source in source_boosts:
                score = min(1.0, score * source_boosts[result_source])

            # Apply keyword boost for hybrid search (semantic + keyword matching)
            title = meta.get("title", "")
            keyword_boost = self._calculate_keyword_boost(doc, title, term_weights)
            score = min(1.0, score * keyword_boost)

            # Cap combined boost to prevent "fair" results appearing "excellent"
            score = min(score, raw_score * 1.20)

            item = {
                "rank": 0,  # Will be set after sorting
                "score": round(score, 3),
                "source": result_source if result_source else "unknown",
                "mitre_techniques": meta.get("mitre_techniques", ""),
                "platform": meta.get("platform", ""),
                "title": meta.get("title", ""),
                "text": doc[:MAX_TEXT_LENGTH],
            }
            if merged:
                item["origin"] = origin
            formatted.append(item)

        # Boost MITRE matches if applicable
        if is_mitre_query and formatted:
            formatted = self._boost_mitre_matches(formatted, query, top_k)

        # Re-sort by score (descending) after all boosts and trim to top_k
        formatted.sort(key=lambda x: x["score"], reverse=True)
        formatted = formatted[:top_k]

        # Update ranks after sorting
        for i, result in enumerate(formatted):
            result["rank"] = i + 1

        # Log query metrics for production threshold monitoring
        self._log_query_metrics(query, augmented_query, formatted)

        response = {
            "results": formatted,
            "source_filter": source_filter,
            "source_ids": list(source_ids_set) if source_ids_set else None,
            "matched_sources": matched_sources if source_filter else None,
            "unlisted_sources": unlisted,
        }
        warn = notes + ([self._store_warning] if self._store_warning else [])
        if warn:
            response["warning"] = " | ".join(warn)
        return response

    def _nearest(
        self, embedding: list[float], k: int, rules: dict | None = None
    ) -> list[tuple[str, dict, float, str]]:
        """The k nearest records over both stores, by raw distance. With rules,
        a store is asked only for the records the filter matches.

        A record is a duplicate only when its id **and** text match: an
        examiner file can share a bundled file's stem, and so its ids.
        """
        stores = [("shipped", self.collection)]
        if self._user_collection is not None:
            stores.append(("user", self._user_collection))
        found = []
        for origin, collection in stores:
            ask = {"query_embeddings": [embedding]}
            ask["include"] = ["documents", "metadatas", "distances"]
            pool = False
            try:
                n = k if origin == "shipped" else min(k, collection.count())
                where = self._where(origin, collection, rules) if rules else None
                if n < 1 or (rules and where is None):
                    continue
                got = collection.query(
                    **ask, n_results=n, **({"where": where} if where else {})
                )
            except ChromaError as e:
                if not rules:
                    raise
                logger.warning(
                    f"Filtered retrieval failed ({e}); using this store's unrestricted pool"
                )
                self._fell_back = pool = True
                try:
                    n = k if origin == "shipped" else min(k, collection.count())
                    if n < 1:
                        continue
                    got = collection.query(**ask, n_results=n)
                except ChromaError as again:
                    raise RuntimeError(
                        _tell(f"The knowledge index can't be searched ({again}).")
                    ) from again
            rows = list(
                zip(
                    got["ids"][0],
                    got["documents"][0],
                    got["metadatas"][0],
                    got["distances"][0],
                    strict=True,
                )
            )
            if rules:
                # a filtered search leaves out a record it can't show, so it never breaks the reply
                rows = [
                    r for r in rows if self._readable(r[1], r[2], rules["platform"])
                ]
            if pool:
                rows = self._kept(rows, rules)
            found += [(*r, origin) for r in rows]
        found.sort(key=lambda r: r[3])
        seen: set[tuple[str, str]] = set()
        nearest = []
        for record_id, doc, meta, distance, origin in found:
            if (record_id, doc) in seen:
                continue
            seen.add((record_id, doc))
            nearest.append((doc, meta, distance, origin))
        return nearest[:k]

    def _log_query_metrics(
        self, original_query: str, augmented_query: str, results: list[dict[str, Any]]
    ) -> None:
        """
        Log query metrics for production threshold analysis.

        Logs to two dedicated loggers:
        1. rag_mcp.query_metrics - All queries for general analysis
        2. rag_mcp.attention - Problematic queries needing review

        Attention logger flags:
        - Low scores (< 0.50) indicating poor semantic match
        - Zero results indicating missing content
        - MITRE IDs not in lookup (potential data gaps)
        - MITRE queries with mediocre scores (< 0.60)

        Args:
            original_query: Original user query
            augmented_query: Query after MITRE augmentation
            results: Search results
        """
        metrics_logger = logging.getLogger("rag_mcp.query_metrics")
        attention_logger = logging.getLogger("rag_mcp.attention")

        # Classify query type for analysis
        query_type = "general"
        is_mitre_query = False
        mitre_ids_in_query = MITRE_ID_PATTERN.findall(original_query)
        if mitre_ids_in_query:
            query_type = "mitre_id"
            is_mitre_query = True
        elif any(kw in original_query.lower() for kw in ["detect", "sigma", "rule"]):
            query_type = "detection"
        elif any(
            kw in original_query.lower() for kw in ["forensic", "artifact", "evidence"]
        ):
            query_type = "forensic"

        top_score = results[0]["score"] if results else 0.0
        result_count = len(results)
        was_augmented = original_query != augmented_query

        # Log all queries to metrics logger
        metrics_logger.info(
            f"query_type={query_type} "
            f"top_score={top_score:.3f} "
            f"result_count={result_count} "
            f"augmented={was_augmented} "
            f"query={original_query!r}"
        )

        # Get thresholds from tuning config
        low_score_threshold = DEFAULT_LOW_SCORE_THRESHOLD
        weak_mitre_threshold = DEFAULT_WEAK_MITRE_THRESHOLD
        if self._tuning_config:
            low_score_threshold = self._tuning_config.low_score_threshold
            weak_mitre_threshold = self._tuning_config.weak_mitre_threshold

        # Check for attention-worthy conditions
        attention_reasons = []

        # Zero results - definite content gap
        if result_count == 0:
            attention_reasons.append("zero_results")

        # Low score - poor semantic match
        if top_score < low_score_threshold and result_count > 0:
            attention_reasons.append(f"low_score:{top_score:.3f}")

        # MITRE ID not in lookup - potential data gap
        if is_mitre_query:
            unknown_ids = [
                tid.upper()
                for tid in mitre_ids_in_query
                if tid.upper() not in self._mitre_lookup
            ]
            if unknown_ids:
                attention_reasons.append(f"unknown_mitre_ids:{','.join(unknown_ids)}")

            # MITRE query with mediocre score even after augmentation
            if was_augmented and top_score < weak_mitre_threshold:
                attention_reasons.append(f"weak_mitre_match:{top_score:.3f}")

        # Log to attention logger if any issues found
        if attention_reasons:
            top_result_info = ""
            if results:
                r = results[0]
                top_result_info = f" top_result_source={r.get('source', 'unknown')}"

            attention_logger.warning(
                f"reasons=[{','.join(attention_reasons)}] "
                f"query_type={query_type} "
                f"top_score={top_score:.3f} "
                f"result_count={result_count} "
                f"augmented={was_augmented}{top_result_info} "
                f"query={original_query!r}"
            )

        # Log structured JSON summary for easy parsing
        import json
        from datetime import datetime, timezone

        summary_logger = logging.getLogger("rag_mcp.query_summary")
        top_sources = list(set(r.get("source", "unknown") for r in results[:5]))
        summary = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "query_type": query_type,
            "query_length": len(original_query),
            "top_score": round(top_score, 3),
            "result_count": result_count,
            "augmented": was_augmented,
            "top_sources": top_sources,
            "attention_flags": attention_reasons if attention_reasons else None,
        }
        summary_logger.info(json.dumps(summary))

    def get_stats(self) -> dict[str, Any]:
        """Get index statistics (excludes internal paths for security)."""
        if not self._loaded:
            self.load()
        with self._lock:
            self._reload_if_changed()
            return self._stats()

    def sources(self) -> list[str]:
        """The sources, after reopening a store another process changed."""
        if not self._loaded:
            self.load()
        with self._lock:
            self._reload_if_changed()
            return list(self.available_sources)

    def _stats(self) -> dict[str, Any]:
        user = self._user_collection
        return {
            "user_document_count": user.count() if user is not None else 0,
            "user_model": self._user_meta.get("model"),
            "user_sources": list(self._user_meta.get("sources") or []),
            "layout": layout(self.index_dir),
            "document_count": self.collection.count(),
            "source_count": len(self.available_sources),
            "sources": self.available_sources,
            "model": self.model_name,
            **({"warning": self._store_warning} if self._store_warning else {}),
            # Note: index_dir intentionally omitted to avoid path disclosure
        }
