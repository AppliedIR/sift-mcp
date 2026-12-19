"""JSON output parser — Volatility, Hayabusa, and other JSON-producing tools."""

from __future__ import annotations

import json
import logging
from typing import Any

from sift_common.parsers.cut import cut_record

logger = logging.getLogger(__name__)


def parse_json(
    text: str, *, max_entries: int = 100000, byte_budget: int = 0
) -> dict[str, Any]:
    """Parse JSON text output.

    Handles both single objects and arrays. For JSONL (one object per line),
    use parse_jsonl().

    Args:
        text: Raw JSON text.
        max_entries: Maximum entries for arrays (secondary safety limit).
        byte_budget: If > 0, fill complete entries until budget exhausted. A
            first entry, or a value that isn't an array, over it is given as
            {"_raw": the start of its JSON text}, and "cut_note" says so.

    Returns:
        {"data": parsed, "total_entries": int, "truncated": bool}
    """
    if not text.strip():
        return {
            "data": None,
            "total_entries": 0,
            "truncated": False,
            "preview_entries": 0,
            "preview_bytes": 0,
        }

    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, RecursionError) as e:
        # nested past the parser's depth (RecursionError) is not JSON it can read
        pos = getattr(e, "pos", None) or 0
        logger.warning("JSON parse error at position %d: %s", pos, e)
        return {
            "data": None,
            "total_entries": 0,
            "truncated": False,
            "preview_entries": 0,
            "preview_bytes": 0,
            "parse_error": f"Invalid JSON: {e}",
        }

    if isinstance(parsed, list):
        total = len(parsed)
        preview = []
        used_bytes = 0
        cut_note = ""
        for entry in parsed:
            if max_entries and len(preview) >= max_entries:
                break
            if byte_budget:
                entry_text = json.dumps(entry)
                entry_bytes = len(entry_text.encode("utf-8"))
                if entry_bytes > byte_budget and not preview:
                    raw, used_bytes, cut_note = cut_record(
                        entry_text, byte_budget, "the first entry"
                    )
                    preview.append({"_raw": raw})
                    break
                if used_bytes + entry_bytes > byte_budget and preview:
                    break
                used_bytes += entry_bytes
            preview.append(entry)
        return {
            "data": preview,
            "total_entries": total,
            "preview_entries": len(preview),
            "preview_bytes": used_bytes,
            "truncated": bool(cut_note) or total > len(preview),
            **({"cut_note": cut_note} if cut_note else {}),
        }

    if byte_budget:
        value_text = json.dumps(parsed)
        if len(value_text.encode("utf-8")) > byte_budget:
            raw, used_bytes, cut_note = cut_record(
                value_text, byte_budget, "the JSON value"
            )
            return {
                "data": {"_raw": raw},
                "total_entries": 1,
                "truncated": True,
                "preview_entries": 1,
                "preview_bytes": used_bytes,
                "cut_note": cut_note,
            }

    return {
        "data": parsed,
        "total_entries": 1,
        "truncated": False,
        "preview_entries": 1,
        "preview_bytes": 0,
    }


def parse_jsonl(
    text: str, *, max_entries: int = 100000, byte_budget: int = 0
) -> dict[str, Any]:
    """Parse JSONL (newline-delimited JSON) output.

    Args:
        text: Raw JSONL text.
        max_entries: Maximum entries to return (secondary safety limit).
        byte_budget: If > 0, fill complete entries until budget exhausted. A
            first entry over it is given as {"_raw": the start of its line},
            and "cut_note" says so.

    Returns:
        {"data": [...], "total_entries": int, "truncated": bool}
    """
    entries = []
    total = 0
    used_bytes = 0
    budget_hit = False
    cut_note = ""
    for line in text.strip().split("\n"):
        if not line.strip():
            continue
        total += 1
        if budget_hit or (max_entries and len(entries) >= max_entries):
            continue  # keep counting total
        if byte_budget:
            line_bytes = len(line.encode("utf-8"))
            if line_bytes > byte_budget and not entries:
                raw, used_bytes, cut_note = cut_record(
                    line, byte_budget, "the first entry"
                )
                entries.append({"_raw": raw})
                budget_hit = True
                continue
            if used_bytes + line_bytes > byte_budget and entries:
                budget_hit = True
                continue
            used_bytes += line_bytes
        try:
            entries.append(json.loads(line))
        except json.JSONDecodeError:
            entries.append({"_raw": line})

    return {
        "data": entries,
        "total_entries": total,
        "preview_entries": len(entries),
        "preview_bytes": used_bytes,
        "truncated": bool(cut_note) or total > len(entries),
        **({"cut_note": cut_note} if cut_note else {}),
    }
