#!/usr/bin/env python3
"""
RAG MCP Server - Semantic search over IR knowledge base.

Exposes the RAG knowledge base (23K+ records from 23 authoritative security
sources) as MCP tools for Claude Code integration.

Tools:
    search_knowledge: Semantic search with optional filters (source, technique, platform)
    list_knowledge_sources: Get available knowledge sources
    get_knowledge_stats: Get index statistics

Usage:
    # Run directly
    python -m rag_mcp.server

    # Or via entry point after install
    rag-mcp

Configuration:
    RAG_INDEX_DIR: Path to ChromaDB index (default: ./data)
    RAG_MODEL_NAME: Embedding model (default: BAAI/bge-base-en-v1.5)

Security:
    - Model allowlist prevents arbitrary model loading
    - Input length limits prevent DoS
    - Internal paths not disclosed in responses
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import TextContent, Tool
from sift_common.instructions import FORENSIC_RAG as _INSTRUCTIONS

from .audit import AuditWriter, resolve_examiner
from .index import RAGIndex
from .oplog import setup_logging
from .tool_metadata import DEFAULT_METADATA, TOOL_METADATA
from .utils import MAX_TOP_K

logger = logging.getLogger(__name__)

# Input validation constants
MAX_QUERY_LENGTH = 1000
MAX_FILTER_LENGTH = 100


def _validate_length(value: Any, max_length: int, field: str) -> None:
    """Validate input length to prevent DoS."""
    if value is not None and isinstance(value, str) and len(value) > max_length:
        raise ValueError(f"{field} exceeds maximum length of {max_length}")


class RAGServer:
    """
    MCP Server for RAG knowledge base search.

    Keeps the embedding model and ChromaDB index loaded in memory
    for fast query responses (~50ms).
    """

    def __init__(self) -> None:
        self.server = Server("rag-knowledge", instructions=_INSTRUCTIONS)
        self.index = RAGIndex()
        self._audit = AuditWriter("forensic-rag-mcp")
        self._register_tools()

    @staticmethod
    def _error_response(error_code: str, message: str) -> list[TextContent]:
        """Format error response consistently."""
        return [
            TextContent(
                type="text", text=json.dumps({"error": error_code, "message": message})
            )
        ]

    def _wrap_response(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        result: dict[str, Any],
        audit_id: str | None = None,
        elapsed_ms: float | None = None,
    ) -> dict[str, Any]:
        """Wrap tool result with evidence ID, caveats, and audit trail.

        Always generates audit_id and writes audit — including for errors.
        """
        summary = result if "error" not in result else {"error": result["error"]}
        outcome = self._audit.record(
            tool=tool_name,
            params=arguments,
            result_summary=summary,
            audit_id=audit_id,
            elapsed_ms=elapsed_ms,
        )
        outcome.note(result)
        audit_id = outcome.audit_id
        meta = TOOL_METADATA.get(tool_name, DEFAULT_METADATA)

        result["audit_id"] = audit_id
        result["examiner"] = resolve_examiner()
        if "error" not in result:
            result["caveats"] = meta["caveats"]
            result["interpretation_constraint"] = meta["interpretation_constraint"]
        return result

    def _register_tools(self) -> None:
        """Register MCP tools."""

        @self.server.list_tools()
        async def list_tools() -> list[Tool]:
            return [
                Tool(
                    name="search_knowledge",
                    description=(
                        "Semantic search across 23K+ incident response knowledge records. "
                        "Sources include: Sigma rules, MITRE ATT&CK, Atomic Red Team, "
                        "Splunk Security, KAPE, Velociraptor, LOLBAS, GTFOBins, and more. "
                        "Returns ranked results with relevance scores (0-1, higher is better). "
                        "Scores above 0.85 are excellent matches; 0.75-0.84 are good."
                    ),
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "query": {
                                "type": "string",
                                "description": (
                                    "Natural language search query. Examples: "
                                    "'credential dumping detection', 'lateral movement windows', "
                                    "'T1003' (MITRE technique ID)"
                                ),
                            },
                            "top_k": {
                                "type": "integer",
                                "description": "Number of results to return (default: 5, max: 50)",
                                "default": 5,
                            },
                            "source": {
                                "type": "string",
                                "description": (
                                    "Filter by source (partial/substring match). Examples: "
                                    "'sigma', 'mitre', 'atomic'. Use source_ids for exact matching."
                                ),
                            },
                            "source_ids": {
                                "type": "array",
                                "items": {"type": "string"},
                                "description": (
                                    "Filter by exact source IDs (deterministic). Examples: "
                                    "['sigma', 'mitre_attack'], ['velociraptor', 'kape']. "
                                    "Use list_knowledge_sources to see valid IDs. Takes precedence over 'source'."
                                ),
                            },
                            "technique": {
                                "type": "string",
                                "description": "Filter by MITRE technique ID (e.g., 'T1003', 'T1059.001')",
                            },
                            "platform": {
                                "type": "string",
                                "description": (
                                    "Filter by platform: leaves out records tagged for "
                                    "another platform. Records with no platform tag "
                                    "(most rules and references) are not excluded. "
                                    "Each result's platform field shows its platform "
                                    'tag, "" when none.'
                                ),
                                "enum": ["windows", "linux", "macos"],
                            },
                        },
                        "required": ["query"],
                    },
                ),
                Tool(
                    name="list_knowledge_sources",
                    description=(
                        "List all available knowledge sources in the RAG index. "
                        "Use this to discover what sources can be used with the 'source' filter in search_knowledge."
                    ),
                    inputSchema={"type": "object", "properties": {}},
                ),
                Tool(
                    name="get_knowledge_stats",
                    description="Get RAG index statistics (document count, sources, model info).",
                    inputSchema={"type": "object", "properties": {}},
                ),
            ]

        @self.server.call_tool()
        async def call_tool(name: str, arguments: dict[str, Any]) -> list[TextContent]:
            import time

            audit_id = self._audit._next_audit_id()
            start = time.monotonic()
            try:
                if name == "search_knowledge":
                    result = await self._search(arguments)
                elif name == "list_knowledge_sources":
                    result = await self._list_sources()
                elif name == "get_knowledge_stats":
                    result = await self._get_stats()
                else:
                    result = {"error": f"Unknown tool: {name}"}

                elapsed_ms = (time.monotonic() - start) * 1000
                result = self._wrap_response(
                    name,
                    arguments,
                    result,
                    audit_id=audit_id,
                    elapsed_ms=elapsed_ms,
                )

                return [
                    TextContent(
                        type="text", text=json.dumps(result, indent=2, default=str)
                    )
                ]

            except ValueError as e:
                elapsed_ms = (time.monotonic() - start) * 1000
                logger.warning(f"Tool {name} validation failed: {e}")
                error_result = {"error": "validation_error", "message": str(e)}
                error_result = self._wrap_response(
                    name,
                    arguments,
                    error_result,
                    audit_id=audit_id,
                    elapsed_ms=elapsed_ms,
                )
                return [TextContent(type="text", text=json.dumps(error_result))]
            except Exception as exc:
                elapsed_ms = (time.monotonic() - start) * 1000
                logger.exception(f"Tool {name} internal error")
                # Surface the actual error so LLMs can diagnose
                msg = str(exc)
                if isinstance(exc, ImportError):
                    msg = f"Missing dependency: {exc}"
                error_result = {
                    "error": "internal_error",
                    "message": msg
                    or "An unexpected error occurred. Check server logs.",
                }
                error_result = self._wrap_response(
                    name,
                    arguments,
                    error_result,
                    audit_id=audit_id,
                    elapsed_ms=elapsed_ms,
                )
                return [TextContent(type="text", text=json.dumps(error_result))]

    async def _search(self, arguments: dict[str, Any]) -> dict[str, Any]:
        """
        Execute search tool.

        Args:
            arguments: Tool arguments (query, top_k, source, technique, platform)

        Returns:
            Search results with status, query echo, and ranked matches
        """
        query = arguments.get("query", "")
        top_k = arguments.get("top_k", 5)
        source = arguments.get("source")
        source_ids = arguments.get("source_ids")
        technique = arguments.get("technique")
        platform = arguments.get("platform")

        # Validate inputs
        _validate_length(query, MAX_QUERY_LENGTH, "query")
        _validate_length(source, MAX_FILTER_LENGTH, "source")
        _validate_length(technique, MAX_FILTER_LENGTH, "technique")
        _validate_length(platform, MAX_FILTER_LENGTH, "platform")

        # Validate source_ids if provided
        if source_ids is not None:
            if not isinstance(source_ids, list):
                raise ValueError("source_ids must be a list of strings")
            if len(source_ids) > 20:
                raise ValueError("source_ids cannot contain more than 20 items")
            for sid in source_ids:
                _validate_length(sid, MAX_FILTER_LENGTH, "source_ids item")

        if not query:
            raise ValueError("query is required")

        # Validate top_k is a positive integer
        if not isinstance(top_k, int) or top_k < 1:
            top_k = 5
        elif top_k > MAX_TOP_K:
            top_k = MAX_TOP_K

        # Run search (CPU-bound, so run in thread pool)
        loop = asyncio.get_running_loop()
        search_result = await loop.run_in_executor(
            None,
            lambda: self.index.search(
                query=query,
                top_k=top_k,
                source=source,
                source_ids=source_ids,
                technique=technique,
                platform=platform,
            ),
        )

        response = {"status": "ok", "query": query, "results": search_result["results"]}
        warnings = []

        # Add context about filters
        if search_result["source_filter"]:
            if search_result["matched_sources"]:
                response["matched_sources"] = search_result["matched_sources"]
            elif not search_result.get("unlisted_sources"):
                warnings.append(
                    f"No sources match filter '{source}'. "
                    "Use list_knowledge_sources tool to see available sources."
                )
        if search_result.get("warning"):
            warnings.append(search_result["warning"])
        if warnings:
            response["warning"] = " | ".join(warnings)

        return response

    async def _list_sources(self) -> dict[str, Any]:
        """List available sources."""
        loop = asyncio.get_running_loop()
        sources = await loop.run_in_executor(None, self.index.sources)
        stats = await loop.run_in_executor(None, self.index.get_stats)
        return {
            "status": "ok",
            "sources": sources,
            "count": len(sources),
            "user_sources": stats["user_sources"],
            **({"warning": stats["warning"]} if stats.get("warning") else {}),
        }

    async def _get_stats(self) -> dict[str, Any]:
        """Get index statistics."""
        loop = asyncio.get_running_loop()
        stats = await loop.run_in_executor(None, self.index.get_stats)
        return {"status": "ok", **stats}

    async def run(self) -> None:
        """Run the MCP server.

        Index loads lazily on first tool call (search/list_sources/get_stats)
        so the stdio handshake completes immediately.
        """
        logger.info("Starting MCP server (index loads on first query)...")

        async with stdio_server() as (read_stream, write_stream):
            await self.server.run(
                read_stream, write_stream, self.server.create_initialization_options()
            )


def main() -> None:
    """Entry point."""
    setup_logging("forensic-rag-mcp")
    server = RAGServer()
    asyncio.run(server.run())


if __name__ == "__main__":
    main()
