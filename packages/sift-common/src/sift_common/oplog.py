"""Operational logging for Valhuntir MCP servers.

Structured JSON logging to stderr and optionally to ~/.vhir/logs/.
Canonical implementation shared by all SIFT-platform MCPs via sift-common.
"""

from __future__ import annotations

import json
import logging
import os
import sys
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

LOOKUPS_LOG = "lookups.jsonl"  # in ~/.vhir/logs: reference lookups, and reads in a case
NO_CASE_LOG = "no-case-audit.jsonl"  # in ~/.vhir/logs: every other line with no case
_ARG_CHARS = 120  # each string argument in lookups.jsonl
_REFUSED_CHARS = 400  # a refused call's reason in lookups.jsonl


class _StructuredFormatter(logging.Formatter):
    """JSON log formatter for structured logging."""

    def __init__(self, service_name: str = "forensic-mcp") -> None:
        super().__init__()
        self.service_name = service_name

    def format(self, record: logging.LogRecord) -> str:
        log_data: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "service": self.service_name,
        }
        if record.levelno >= logging.WARNING:
            log_data["location"] = {
                "file": record.pathname,
                "line": record.lineno,
                "function": record.funcName,
            }
        if record.exc_info and record.exc_info[0]:
            log_data["exception"] = {
                "type": record.exc_info[0].__name__,
                "message": str(record.exc_info[1]) if record.exc_info[1] else None,
            }
        return json.dumps(log_data, default=str)


def setup_logging(
    service_name: str = "forensic-mcp",
    *,
    level: int = logging.INFO,
    json_format: bool | None = None,
    log_to_file: bool | None = None,
) -> None:
    """Configure operational logging.

    Args:
        service_name: Service name for log entries.
        level: Logging level.
        json_format: Use JSON formatting. If None, checks VHIR_LOG_FORMAT env
            var (default: "json"). Set to "text" for plain text.
        log_to_file: Write to ~/.vhir/logs/{service_name}.jsonl. If None,
            checks VHIR_LOG_FILE env var (default: "true").
    """
    if json_format is None:
        json_format = os.environ.get("VHIR_LOG_FORMAT", "json").lower() != "text"
    if log_to_file is None:
        log_to_file = os.environ.get("VHIR_LOG_FILE", "true").lower() in (
            "true",
            "1",
            "yes",
        )

    pkg_logger = logging.getLogger(service_name.replace("-", "_"))
    pkg_logger.setLevel(level)
    pkg_logger.handlers.clear()

    formatter: logging.Formatter
    if json_format:
        formatter = _StructuredFormatter(service_name)
    else:
        formatter = logging.Formatter(
            "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
        )

    # Always log to stderr
    stderr_handler = logging.StreamHandler(sys.stderr)
    stderr_handler.setLevel(level)
    stderr_handler.setFormatter(formatter)
    pkg_logger.addHandler(stderr_handler)

    # Optionally log to ~/.vhir/logs/
    if log_to_file:
        try:
            log_dir = Path.home() / ".vhir" / "logs"
            log_dir.mkdir(parents=True, exist_ok=True)
            file_handler = logging.FileHandler(
                log_dir / f"{service_name}.jsonl",
                encoding="utf-8",
            )
            file_handler.setLevel(level)
            file_handler.setFormatter(_StructuredFormatter(service_name))
            pkg_logger.addHandler(file_handler)
        except OSError as exc:
            pkg_logger.warning(
                "Failed to set up file logging to ~/.vhir/logs/: %s: %s",
                type(exc).__name__,
                exc,
            )
        except Exception as exc:
            pkg_logger.warning(
                "Unexpected error setting up file logging: %s: %s",
                type(exc).__name__,
                exc,
            )

    pkg_logger.propagate = False


def log_lookup(
    source: str,
    lookup: str,
    args: dict | None = None,
    case_dir_resolver: Callable[[], Any] | None = None,
    refused: str = "",
    active_case: str = "",
    case_read: bool = False,
) -> None:
    """One line for a call with no case audit entry: the time, the writer,
    the tool, the active case's name and the scalar arguments (each string
    cut). Outside every case, so never exported. Never raises: a failure is
    an oplog warning.

    Where: ~/.vhir/logs/lookups.jsonl for a reference lookup (no case entry
    by design), naming its case, or null with none; and for a read of a
    case's data (`case_read`) that names its case. Every other line with no
    case (a read of a case's data, a failure or a refusal: one with a kind
    in "not_recorded") goes to ~/.vhir/logs/no-case-audit.jsonl, where the
    audit hook writes its own lines with no case. Each file 0600. The tool
    is "lookup" in lookups.jsonl, and "tool" in no-case-audit.jsonl (the
    hook's key there).

    The case is chosen as the writer's AuditWriter chooses it: its own case
    resolver first (the one it passes here), then VHIR_CASE_DIR, then the
    active case pointer. The resolver's answer is final when it is a path,
    "" (no case: the line's case is null) or a CaseResolution: a failure
    (no case, case gone, write failed) gives case null and the kind in
    "not_recorded", never another case; for case_gone, "not_a_case" names
    the folder (or case id) that is no case. Its None falls through. A path
    that is no case (no CASE.yaml) is case_gone too. `refused`:
    why the call was refused, kept on the line (cut). `active_case`: for a
    line in no case, the case active when the call was made (the case the AI
    client's own line of it is in), so vhir's summary of that case can count
    the call as one its server refused or couldn't write, not client-side
    only."""
    try:
        from sift_common import resolve_case_dir
        from sift_common.audit import CaseResolution, is_case, line_written

        line_written()  # the call's line, written or tried

        found = case_dir_resolver() if case_dir_resolver else None
        failed = gone = ""
        if isinstance(found, CaseResolution):
            failed = "" if found.outcome == "case" else found.outcome
            gone = found.path if found.outcome == "case_gone" else ""
            found = found.path if found.outcome == "case" else ""
        case_dir = resolve_case_dir() if found is None else found
        if case_dir and not failed and not is_case(case_dir):
            # a folder that is no case (no CASE.yaml): case_gone, never named
            failed, gone, case_dir = "case_gone", str(case_dir), ""
        case = Path(case_dir).name or None
        kept = {
            k: v[:_ARG_CHARS] if isinstance(v, str) else v
            for k, v in (args or {}).items()
            if isinstance(v, (str, int, bool))
        }
        no_case = case is None and bool(failed or case_read)
        line = {
            "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "source": source,
            # the tool: "tool" in the no-case log, as the hook's lines there
            ("tool" if no_case else "lookup"): lookup,
            "case": case,
            "args": kept,
        }
        if failed:
            line["not_recorded"] = failed
        if gone:  # the case the call named or resolved, which is no case
            line["not_a_case"] = gone
        if refused:
            line["refused"] = refused[:_REFUSED_CHARS]
        if active_case and failed:
            line["active_case"] = active_case
        name = NO_CASE_LOG if no_case else LOOKUPS_LOG
        path = Path.home() / ".vhir" / "logs" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, (json.dumps(line) + "\n").encode("utf-8"))
        finally:
            os.close(fd)
    except Exception as e:
        # the writer's own oplog (setup_logging's logger for the service)
        logging.getLogger(source.replace("-", "_")).warning(
            "lookups log not written: %s: %s", type(e).__name__, e
        )
