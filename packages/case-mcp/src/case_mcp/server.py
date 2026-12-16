"""Valhuntir case management MCP server.

Exposes 16 tools wrapping vhir CLI _data() functions for LLM-callable
case management. No new logic — thin wrappers around tested code.
"""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path

from mcp.server.fastmcp import FastMCP
from sift_common import file_identity as fi
from sift_common import host_proposal as hp
from sift_common import show_tool_replies
from sift_common.approvals import mark_approvals
from sift_common.audit import (
    AuditWriter,
    CaseResolution,
    every_call_leaves_a_line,
    failed_resolution,
    named_case,
    resolve_examiner,
)
from sift_common.case_files import open_case_file
from sift_common.host_identity import HostLogError, ensure_case_uuid
from sift_common.instructions import CASE_MCP as _INSTRUCTIONS
from sift_common.oplog import log_lookup, setup_logging
from sift_common.urls import url_host
from vhir_cli.case_io import (
    bundle_too_deep as _bundle_too_deep,
)
from vhir_cli.case_io import (
    export_bundle as _export_bundle,
)
from vhir_cli.case_io import (
    import_bundle as _import_bundle,
)
from vhir_cli.case_io import (
    load_findings as _load_findings,
)
from vhir_cli.case_io import (
    load_timeline as _load_timeline,
)
from vhir_cli.commands.audit_cmd import audit_summary_data
from vhir_cli.commands.evidence import (
    list_evidence_data,
    register_evidence_data,
    verify_evidence_data,
)
from vhir_cli.commands.join import (
    _repoint_samba_share,
    notify_wintools_case_activated,
)
from vhir_cli.ledger import LedgerError
from vhir_cli.main import (
    _case_activate_data,
    _case_init_data,
    _case_list_data,
    _case_status_data,
    _set_case_wintools_permissions,
)

logger = logging.getLogger(__name__)

_DEFAULT_CASES_DIR = str(Path.home() / "cases")
_ACTIVE_CASE_FILE = Path.home() / ".vhir" / "active_case"
_MAX_NAME = 200
_MAX_TEXT = 10_000
_MAX_SHORT = 200
# The case start's one owner is the vhir-start-case procedure
_CASE_START = (
    "Follow the vhir-start-case procedure (vhir skills, else get_procedure): it "
    "asks for context, surveys and unpacks the evidence and shows you the "
    "inventory before analysis."
)


def _wintools_configured() -> bool:
    """Check if Samba sharing is set up (samba.yaml exists with share_name)."""
    import yaml

    p = Path.home() / ".vhir" / "samba.yaml"
    if not p.is_file():
        return False
    try:
        doc = yaml.safe_load(p.read_text())
        return bool(doc and doc.get("share_name"))
    except Exception:
        return False


def _build_platform_capabilities() -> dict:
    """Layer 4 platform capabilities: what was checked, never whether the
    backend answers. "installed" means its package imports here, "configured"
    means gateway.yaml (or ~/.claude.json for REMnux) names it, and False
    means neither. Nothing is contacted, so a listed backend may be down."""
    import importlib.util

    def installed(module: str):
        return "installed" if importlib.util.find_spec(module) is not None else False

    capabilities = {
        "opensearch": installed("opensearch_mcp"),
        "remnux": False,
        "wintools": False,
        "forensic_rag": installed("rag_mcp"),
        "opencti": installed("opencti_mcp"),
        "sift_tools": installed("sift_mcp"),
    }
    try:
        import yaml

        gw_path = Path.home() / ".vhir" / "gateway.yaml"
        if gw_path.exists():
            gw_config = yaml.safe_load(gw_path.read_text()) or {}
            backends = gw_config.get("backends", {})
            capabilities["remnux"] = "remnux-mcp" in backends and "configured"
            capabilities["wintools"] = "wintools-mcp" in backends and "configured"
    except Exception:
        pass
    # REMnux connects directly to client (not via gateway) — check .claude.json
    if not capabilities["remnux"]:
        try:
            import json

            claude_json = Path.home() / ".claude.json"
            if claude_json.exists():
                cj = json.loads(claude_json.read_text())
                mcp_servers = cj.get("mcpServers", {})
                capabilities["remnux"] = "remnux-mcp" in mcp_servers and "configured"
        except Exception:
            pass

    guidance = [
        "Investigation capabilities installed or configured here"
        " (none was contacted, so one may be down):"
    ]
    if capabilities["sift_tools"]:
        guidance.append(
            "- If connected: SIFT forensic tools via run_command (65+ tools)"
        )
    if capabilities["opensearch"]:
        guidance.append(
            "- If connected: evidence indexing: idx_ingest for structured querying at scale"
        )
    if capabilities["remnux"]:
        guidance.append(
            "- If connected: malware analysis on REMnux, each step logged with"
            " log_external_action (recorded as declared): upload_from_host + analyze_file"
        )
    if capabilities["wintools"]:
        guidance.append(
            "- If connected: Windows offline analysis: run_windows_command on forensic"
            " workstation"
        )
    if capabilities["forensic_rag"]:
        guidance.append(
            "- If connected: knowledge search: search_knowledge (Sigma, MITRE ATT&CK, KAPE)"
        )
    if capabilities["opencti"]:
        guidance.append(
            "- If connected: threat intel: lookup_ioc, search_threat_intel on OpenCTI"
        )
    guidance.append("")
    guidance.append(
        "Do not rely solely on OpenSearch queries. "
        "Call suggest_tools(artifact_type='...') for deep analysis recommendations."
    )

    return {
        "platform_capabilities": capabilities,
        "investigation_guidance": "\n".join(guidance),
    }


def _host_list_hint(case_dir: Path) -> str:
    """The host-list encouragement while the case has no list; "" otherwise."""
    from sift_common.host_gate import host_list_hint

    return host_list_hint(case_dir)


def _folder_hashes(case_dir, paths: list[str]) -> tuple[dict[str, str], str, dict]:
    """A folder's file hashes within a tool call's time limit: what a
    completed background job recorded for an unchanged file is taken (its
    hash, or the error it couldn't be read with: used up only by a call that
    starts no job, so a failure is never lost while another file hashes); the
    rest are hashed in the call up to the inline limit, else in one background
    job, whose id means "call again"."""
    done = fi.completed_hashes(case_dir, paths)
    hashes = {p: r["sha256"] for p, r in done.items() if "sha256" in r}
    errors = {p: r["error"] for p, r in done.items() if "error" in r}
    batch = fi.hash_files_for_call(
        [p for p in paths if p not in done],
        case_dir=case_dir,
        requested_by="evidence_register",
        inline_limit=fi.INLINE_LIMIT,
    )
    hashes.update((p, r.sha256) for p, r in batch.done.items())
    errors.update((p, "not a regular file") for p in batch.not_regular)
    if not batch.job_id:  # used now: the next request hashes them again
        fi.take_failures(done)
    return hashes, batch.job_id, errors


def _validate_str_length(
    value: str | None, field: str, max_len: int, *, free_text: bool = False
) -> None:
    """Reject strings exceeding max_len, containing null bytes, or path traversal.

    free_text: the field is prose or a command line that is stored, never
    used as a path, so ".." in it ("then prefetch...", "cd ..") is kept.
    """
    if value is not None and isinstance(value, str):
        if len(value) > max_len:
            raise ValueError(f"{field} exceeds maximum length of {max_len} characters")
        if "\x00" in value:
            raise ValueError(f"{field} contains invalid null byte")
        if ".." in value and not free_text:
            raise ValueError(f"{field} contains invalid path traversal")


def _resolve_case_dir(case_id: str = "") -> Path:
    """Resolve case directory without sys.exit.

    Same priority as vhir CLI get_case_dir(), but raises ValueError
    instead of calling sys.exit(). It has no side effects: the audit writer
    calls it (through _audit_case_dir) to put each entry in this case.
    """
    if case_id:
        if ".." in case_id or "/" in case_id or "\\" in case_id:
            raise ValueError(f"Invalid case ID: {case_id}")
        cases_dir = Path(os.environ.get("VHIR_CASES_DIR", _DEFAULT_CASES_DIR))
        case_dir = cases_dir / case_id
        if not case_dir.exists():
            raise ValueError(f"Case not found: {case_id}")
        return case_dir

    # Read active_case file first (detects case switches without restart)
    active_file = _ACTIVE_CASE_FILE
    if active_file.exists():
        try:
            content = active_file.read_text().strip()
        except OSError:
            content = ""
        if content:
            if os.path.isabs(content):
                case_dir = Path(content)
            else:
                if ".." in content or "/" in content or "\\" in content:
                    raise ValueError(f"Invalid case ID in active_case: {content}")
                cases_dir = Path(os.environ.get("VHIR_CASES_DIR", _DEFAULT_CASES_DIR))
                case_dir = cases_dir / content
            if case_dir.is_dir():
                return case_dir

    # Fallback: env var (containers, tests, non-standard deployments)
    env_dir = os.environ.get("VHIR_CASE_DIR")
    if env_dir:
        p = Path(env_dir)
        if not p.is_dir():
            raise ValueError(f"VHIR_CASE_DIR does not exist: {env_dir}")
        return p

    raise ValueError("No active case. Use case_init or case_activate first.")


def _cases_root() -> str:
    """The folder a case id names a case in."""
    return os.environ.get("VHIR_CASES_DIR", _DEFAULT_CASES_DIR)


def _audit_case_dir() -> Path | CaseResolution | None:
    """The case this server's tools act on, for its audit entries. When it
    fails on the pointer, the pointer's own kind (case gone, write failed):
    the line goes to the no-case log, never to VHIR_CASE_DIR's case. None
    when there is simply no case."""
    try:
        return _resolve_case_dir()
    except (ValueError, OSError):
        return failed_resolution(_ACTIVE_CASE_FILE)


def create_server() -> FastMCP:
    """Create and configure the case management MCP server."""
    server = FastMCP("case-mcp", instructions=_INSTRUCTIONS)
    audit = AuditWriter(mcp_name="case-mcp", case_dir_resolver=_audit_case_dir)

    server._audit = audit

    def _lookup(name: str, args: dict | None = None, case_read: bool = True) -> None:
        """A read with no case audit entry, naming the case this server's
        audit would go to (sift-common's log_lookup: a read of a case's data,
        `case_read`, with no case goes to the no-case log)."""
        log_lookup("case-mcp", name, args, _audit_case_dir, case_read=case_read)

    # ------------------------------------------------------------------
    # Tool 1: case_init (CONFIRM)
    # ------------------------------------------------------------------
    @server.tool()
    def case_init(
        name: str,
        description: str = "",
        case_id: str = "",
        share_wintools: bool | None = None,
        cases_dir: str = "",
    ) -> dict:
        """Create a new case directory with the given name. The case ID
        is auto-generated unless case_id is provided.

        Confirm with the examiner before creating a case — this creates
        a permanent directory with case metadata.

        Args:
            name: Case name.
            description: Optional case description.
            case_id: Custom case ID (default: auto-generated INC-YYYY-MMDDHHMMSS).
                Must match: alphanumeric, hyphens, underscores. Max 64 chars.
            share_wintools: Set case permissions for wintools access.
            cases_dir: Override cases root directory.
        """
        try:
            _validate_str_length(name, "name", _MAX_NAME)
            _validate_str_length(description, "description", _MAX_TEXT, free_text=True)
            _validate_str_length(cases_dir, "cases_dir", _MAX_NAME)
            if case_id:
                _validate_str_length(case_id, "case_id", 64)
                import re

                if not re.match(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{1,63}$", case_id):
                    return {
                        "error": "case_id must be alphanumeric with hyphens/underscores, "
                        "start with letter/digit, 2-64 chars"
                    }
            examiner = resolve_examiner()
            result = _case_init_data(
                name=name,
                examiner=examiner,
                description=description,
                cases_dir=cases_dir or None,
                case_id=case_id or None,
            )
            # The case's identity and host logs, before anything else writes
            ensure_case_uuid(result["case_dir"], naming_version=2)

            # Auto-detect wintools when share_wintools is None
            if share_wintools is None:
                share_wintools = _wintools_configured()
            if share_wintools and _wintools_configured():
                try:
                    perm_warning = _set_case_wintools_permissions(
                        Path(result["case_dir"])
                    )
                    _repoint_samba_share(Path(result["case_dir"]))
                    ok = notify_wintools_case_activated(result["case_id"])
                    result["wintools_shared"] = True
                    if perm_warning:
                        result.setdefault("warnings", []).append(perm_warning)
                    if not ok:
                        result.setdefault("warnings", []).append(
                            "Could not notify wintools-mcp of case activation. "
                            "Windows tools may not have access to this case."
                        )
                except Exception as e:
                    result["wintools_warning"] = (
                        f"Failed to set up wintools sharing: {e}"
                    )

            outcome = audit.record(
                tool="case_init",
                params={"name": name, "description": description},
                result_summary=result,
            )
            outcome.note(result)
            hint = _host_list_hint(Path(result["case_dir"]))
            if hint:
                result["host_list_hint"] = hint
            result["next_steps"] = [
                _CASE_START,
                "Run idx_case_summary for scope overview",
                "Procedures: the vhir skills, else get_procedure (forensic-mcp)",
            ]
            return result
        except (ValueError, OSError, HostLogError) as e:
            return {"error": str(e)}

    # ------------------------------------------------------------------
    # Tool 2: case_activate (CONFIRM)
    # ------------------------------------------------------------------
    @server.tool()
    def case_activate(case_id: str, cases_dir: str = "") -> dict:
        """Switch the active case pointer to the specified case ID.

        Confirm with the examiner before switching cases — this changes
        which case all subsequent operations apply to.

        Args:
            case_id: Case ID to activate.
            cases_dir: Override cases root directory.
        """
        try:
            _validate_str_length(cases_dir, "cases_dir", _MAX_NAME)
            # An older case gets its identity, and a lost one is refused, before
            # the active-case pointer moves (whatever vhir's version does)
            root = Path(
                cases_dir or os.environ.get("VHIR_CASES_DIR", _DEFAULT_CASES_DIR)
            )
            target = root / case_id
            if (
                case_id
                and not {"/", "\\"} & set(case_id)
                and ".." not in case_id
                and (target / "CASE.yaml").is_file()
            ):
                ensure_case_uuid(target)
            result = _case_activate_data(case_id, cases_dir=cases_dir or None)

            # Repoint share and notify wintools
            case_path = Path(result["case_dir"])
            if _wintools_configured():
                try:
                    perm_warning = _set_case_wintools_permissions(case_path)
                    _repoint_samba_share(case_path)
                    ok = notify_wintools_case_activated(case_id)
                    result["wintools_shared"] = True
                    if perm_warning:
                        result.setdefault("warnings", []).append(perm_warning)
                    if not ok:
                        result.setdefault("warnings", []).append(
                            "Could not notify wintools-mcp of case activation. "
                            "Windows tools may not have access to this case."
                        )
                except Exception as e:
                    result["wintools_warning"] = f"Failed to update wintools share: {e}"

            outcome = audit.record(
                tool="case_activate",
                params={"case_id": case_id},
                result_summary=result,
            )
            outcome.note(result)

            import importlib.util

            if importlib.util.find_spec("opensearch_mcp") is not None:
                result["opensearch_hint"] = (
                    "OpenSearch MCP tools are available. Call idx_case_summary "
                    "to see what's indexed; new evidence goes through the "
                    "vhir-start-case inventory and checkpoint."
                )
            result["next_steps"] = [_CASE_START]
            return result
        except (ValueError, OSError, HostLogError) as e:
            return {"error": str(e)}

    # ------------------------------------------------------------------
    # Tool 3: case_list (SAFE)
    # ------------------------------------------------------------------
    @server.tool()
    def case_list() -> dict:
        """List all cases in the cases directory with their status
        (open/closed) and whether each is the active case."""
        _lookup("case_list", case_read=False)  # a reference: the cases there are
        try:
            result = _case_list_data()
            return result
        except (ValueError, OSError) as e:
            return {"error": str(e)}

    # ------------------------------------------------------------------
    # Tool 4: case_status (SAFE)
    # ------------------------------------------------------------------
    @server.tool()
    def case_status(case_id: str = "") -> dict:
        """Get detailed status of a case including finding counts,
        timeline entries, and TODO progress. Defaults to the active
        case if no case_id is provided. The approved counts are of
        approvals that verify; the other counts are by status. `warning`
        names any APPROVED finding or event whose approval doesn't verify,
        UNANCHORED included (treat it as not approved). It reports the host
        list: `host_list` {count, examiner, t} when the case has one,
        `host_list_hint` when it has none, or `host_list_error` when it
        can't be read."""
        from sift_common.host_gate import host_list_status

        named = named_case({"case_id": case_id}, _cases_root())
        if named is None or named.outcome == "case":  # else the no-case log's line
            _lookup("case_status", {"case_id": case_id})
        try:
            case_dir = _resolve_case_dir(case_id)
            result = _case_status_data(case_dir)
            verified = {"finding": 0, "timeline": 0}
            warning = mark_approvals(case_dir, _load_findings(case_dir),
                                     timeline=_load_timeline(case_dir),
                                     verified=verified)  # fmt: skip
            # Approved means approved as recorded, not file status
            result["finding_approved"] = verified["finding"]
            result["timeline_approved"] = verified["timeline"]
            if warning:
                result["warning"] = warning
            result.update(host_list_status(case_dir))
            # Layer 4: platform capabilities detection
            result.update(_build_platform_capabilities())
            return result
        except (ValueError, OSError) as e:
            return {"error": str(e)}

    # ------------------------------------------------------------------
    # Tool 5: evidence_register (CONFIRM)
    # ------------------------------------------------------------------
    @server.tool()
    def evidence_register(path: str, description: str = "") -> dict:
        """Register an evidence file with the active case. Computes
        SHA-256 hash and adds to evidence registry. A large file hashes in
        the background: the call answers {"status": "hashing", "job_id"} and
        the entry is recorded with no hash yet. `evidence_verify` writes the
        hash into the registry once the job has finished (it answers PENDING
        while the job runs: call it again later); `evidence_list` never
        does. A folder (a KAPE collection) registers as one root with a
        manifest of its files; while its large files hash in the background
        it answers the same and registers nothing: call again later.

        You may register original evidence; the entry is marked as registered
        by the AI, and the examiner sees that root when approving a finding.
        Files under extractions/ are never registered as originals. For one
        that no record names: re-make it with run_command from registered
        evidence or a recorded output, or, for a finding only, declare how it
        was made with log_external_action first. An output this case recorded
        is refused too: register the original it came from.
        """
        try:
            _validate_str_length(description, "description", _MAX_TEXT, free_text=True)
            case_dir = _resolve_case_dir()
            examiner = resolve_examiner()
            result = register_evidence_data(
                case_dir=case_dir,
                path=path,
                examiner=examiner,
                description=description,
                registered_via="mcp",  # the AI's: its host names never confirm a machine
                folder_hasher=_folder_hashes,
            )
            outcome = audit.record(
                tool="evidence_register",
                params={"path": path, "description": description},
                result_summary=result,
                case_dir=case_dir,  # the case the evidence was registered in
            )
            outcome.note(result)
            hint = _host_list_hint(Path(case_dir))
            if hint:
                result["host_list_hint"] = hint
            return result
        except (ValueError, FileNotFoundError, OSError) as e:
            return {"error": str(e)}

    # ------------------------------------------------------------------
    # Tool 6: evidence_list (SAFE)
    # ------------------------------------------------------------------
    @server.tool()
    def evidence_list() -> dict:
        """List all registered evidence files in the active case with
        their SHA-256 hashes, registration dates, and descriptions. A file
        with hash_status PENDING has no hash in the registry yet: listing
        never adds it, so call `evidence_verify`, which records the hash
        once the file's job has finished."""
        _lookup("evidence_list")
        try:
            case_dir = _resolve_case_dir()
            result = list_evidence_data(case_dir)
            return result
        except (ValueError, OSError) as e:
            return {"error": str(e)}

    # ------------------------------------------------------------------
    # Tool 7: evidence_verify (SAFE)
    # ------------------------------------------------------------------
    @server.tool()
    def evidence_verify() -> dict:
        """Verify integrity of all registered evidence files by comparing
        current SHA-256 hashes against the registry. Reports OK, MODIFIED,
        MISSING, or ERROR for each file (a folder root's, file by file), or
        PENDING with a job_id while a large file hashes: call again later."""
        _lookup("evidence_verify")
        try:
            case_dir = _resolve_case_dir()
            result = verify_evidence_data(case_dir, folder_hasher=_folder_hashes)
            return result
        except (ValueError, OSError) as e:
            return {"error": str(e)}

    # ------------------------------------------------------------------
    # Tool 8: export_bundle (SAFE)
    # ------------------------------------------------------------------
    @server.tool()
    def export_bundle(since: str = "") -> dict:
        """Export case findings, timeline and IOCs as a JSON bundle for
        collaboration. Optionally filter to items modified since a
        given ISO timestamp. Each APPROVED item carries
        `approval_verification`; `warning` names any that doesn't verify.

        WARNING: Returns full case data which may be large (30,000+ tokens).
        For investigation status, use case_status instead."""
        try:
            case_dir = _resolve_case_dir()
            result = _export_bundle(case_dir, since=since)
            # an exported APPROVED finding, event or IOC carries whether it verifies
            unverified = mark_approvals(
                case_dir,
                result.get("findings", []),
                timeline=result.get("timeline", []),
                iocs=result.get("iocs", []),
            )
            outcome = audit.record(
                tool="export_bundle",
                params={"since": since},
                result_summary={
                    "findings": len(result.get("findings", [])),
                    "timeline": len(result.get("timeline", [])),
                    "iocs": len(result.get("iocs", [])),
                },
            )
            outcome.note(result)
            if unverified:
                result["warning"] = " ".join(
                    filter(None, [result.get("warning"), unverified])
                )
            return result
        except (ValueError, OSError) as e:
            return {"error": str(e)}

    # ------------------------------------------------------------------
    # Tool 9: import_bundle (CONFIRM)
    # ------------------------------------------------------------------
    @server.tool()
    def import_bundle(bundle_path: str) -> dict:
        """Import a case data bundle from a JSON file, merging findings
        and timeline with the active case using last-write-wins, under the
        case lock (a signed decision committed meanwhile is never
        overwritten; APPROVED and REJECTED items are kept; an item recorded
        in this case is never replaced, its incoming copy counted under
        "own"). The bundle's
        signed history isn't added: its keys and heads are returned under
        "ledger", to compare with the other box.

        Confirm with the examiner before importing — this modifies case
        findings and timeline data.
        """
        try:
            case_dir = _resolve_case_dir()
            bundle_file = Path(bundle_path).resolve()
            allowed_parents = [case_dir, Path("/tmp")]
            if not any(bundle_file.is_relative_to(p) for p in allowed_parents):
                return {"error": "Bundle path must be within case directory or /tmp"}
            if not bundle_file.exists():
                return {"error": f"Bundle file not found: {bundle_path}"}
            try:
                bundle_data = json.loads(bundle_file.read_text())
            except RecursionError:  # too deep to decode: refused by name, and audited
                result = _bundle_too_deep()
            else:
                try:
                    result = _import_bundle(case_dir, bundle_data)
                except LedgerError as e:  # the case lock: nothing was merged
                    return {"error": f"{e}. Nothing was merged."}
            outcome = audit.record(
                tool="import_bundle",
                params={"bundle_path": bundle_path},
                result_summary=result,
            )
            outcome.note(result)
            return result
        except (ValueError, FileNotFoundError, OSError, json.JSONDecodeError) as e:
            return {"error": str(e)}

    # ------------------------------------------------------------------
    # Tool 10: audit_summary (SAFE)
    # ------------------------------------------------------------------
    @server.tool()
    def audit_summary() -> dict:
        """Get audit trail statistics for the active case including
        total entries, evidence IDs, and breakdowns by MCP and tool."""
        _lookup("audit_summary")
        try:
            case_dir = _resolve_case_dir()
            result = audit_summary_data(case_dir)
            return result
        except (ValueError, OSError) as e:
            return {"error": str(e)}

    # ------------------------------------------------------------------
    # Tool 11: record_action (SAFE — auto-committed, no approval)
    # ------------------------------------------------------------------
    @server.tool()
    def record_action(
        description: str,
        tool: str = "",
        command: str = "",
        analyst_override: str = "",
    ) -> dict:
        """Log a supplemental action note to the case record.
        Auto-committed, no approval needed. Note: MCP tool calls are
        already captured by the automatic audit trail."""
        try:
            _validate_str_length(description, "description", _MAX_TEXT, free_text=True)
            _validate_str_length(tool, "tool", _MAX_SHORT)
            _validate_str_length(command, "command", _MAX_TEXT, free_text=True)
            _validate_str_length(analyst_override, "analyst_override", _MAX_SHORT)
            case_dir = _resolve_case_dir()
            examiner = analyst_override or resolve_examiner()
            ts = datetime.now(timezone.utc).isoformat()

            # Write to actions.jsonl (adds source field not in CaseManager)
            entry: dict = {
                "ts": ts,
                "description": description,
                "examiner": examiner,
                "source": "mcp",
            }
            if tool:
                entry["tool"] = tool
            if command:
                entry["command"] = command

            try:
                with open(
                    case_dir / "actions.jsonl",
                    "a",
                    encoding="utf-8",
                    opener=open_case_file,
                ) as f:
                    f.write(json.dumps(entry) + "\n")
                    f.flush()
                    os.fsync(f.fileno())
            except OSError as e:
                return {"status": "write_failed", "timestamp": ts, "error": str(e)}

            outcome = audit.record(
                tool="record_action",
                params={"description": description},
                result_summary={"status": "recorded", "timestamp": ts},
            )
            result = {"status": "recorded", "timestamp": ts}
            outcome.note(result)
            return result
        except (ValueError, OSError) as e:
            return {"error": str(e)}

    # ------------------------------------------------------------------
    # Tool 12: log_reasoning (SAFE — audit-only, no approval)
    # ------------------------------------------------------------------
    @server.tool()
    def log_reasoning(text: str, analyst_override: str = "") -> dict:
        """Record analytical reasoning to the audit trail (no approval
        needed). Call when choosing what to examine next, forming a
        hypothesis, revising an interpretation, or ruling something out.
        Unrecorded reasoning is lost during context compaction."""
        _validate_str_length(text, "text", _MAX_TEXT, free_text=True)
        _validate_str_length(analyst_override, "analyst_override", _MAX_SHORT)
        result = {"status": "logged"}
        outcome = audit.record(
            tool="log_reasoning",
            params={"text": text, "analyst_override": analyst_override},
            result_summary=result,
            source="orchestrator",
        )
        if outcome.audit_id is None:
            result["status"] = "not_recorded"
            outcome.note(result)
        return result

    # ------------------------------------------------------------------
    # Tool 13: log_external_action (SAFE — audit-only, no approval)
    # ------------------------------------------------------------------
    @server.tool()
    def log_external_action(
        command: str,
        output_summary: str,
        purpose: str,
        analyst_override: str = "",
        hook_audit_id: str = "",
        input_files: list[str] | None = None,
        output_files: list[str] | None = None,
        supersedes: list[str] | None = None,
    ) -> dict:
        """Record a tool execution performed outside this MCP server
        (e.g., via Bash or another backend). Response includes an audit_id
        field that can be used in record_finding's audit_ids list. Without
        this record, the action has no audit entry and findings cannot
        reference it. Log each REMnux step here too (upload, analysis,
        download), naming the files it read and wrote.

        The entry is recorded as declared: what you report, not checked
        against what ran. Registered evidence named in input_files links by
        its registered path; any other file named is hashed as it is now. A
        folder in output_files is recorded as its files (not those a symlink
        names). A relative path in input_files or output_files resolves against the
        active case folder here; run_command resolves one against its op
        folder, and evidence_register against the case folder. The reply's
        files_warning names each input_files or output_files entry recorded
        without a hash; for a folder it can't record as its files (empty,
        outside the case, a symlink, or over the cap), name each one. When
        the call isn't recorded, its status is not_recorded and its note says
        it can't be cited.

        Args:
            command: The command that was executed.
            output_summary: What the command produced. With no output_files, a
                finding citing this step is checked against this text, so
                include the lines you will quote.
            purpose: Why this command was run.
            analyst_override: Override examiner identity.
            hook_audit_id: If the command was captured by the PostToolUse
                hook, pass its audit_id here to cross-reference. The entry
                stays declared either way.
            input_files: Files the command read (for provenance chain).
            output_files: Files the command produced.
            supersedes: audit_ids of your earlier log_external_action entries
                this one corrects (a file declared from the wrong input, say).
                Each one named that recorded the same file is no longer its
                origin; a run_command entry never is replaced. The file
                stays declared, traced through this entry's input_files.
        """
        _validate_str_length(command, "command", _MAX_TEXT, free_text=True)
        _validate_str_length(
            output_summary, "output_summary", _MAX_TEXT, free_text=True
        )
        _validate_str_length(purpose, "purpose", _MAX_TEXT, free_text=True)
        _validate_str_length(analyst_override, "analyst_override", _MAX_SHORT)
        supersedes = list(supersedes or [])
        if len(supersedes) > 50 or not all(
            isinstance(s, str) and s for s in supersedes
        ):
            raise ValueError("supersedes: up to 50 audit_ids, each a non-empty string")
        for s in supersedes:
            _validate_str_length(s, "supersedes", _MAX_SHORT)

        provenance_warning = ""
        if output_files and not input_files:
            provenance_warning = (
                "output_files provided without input_files — provenance chain "
                "cannot trace to evidence. Add input_files to enable chain resolution."
            )

        # What the AI says it ran is recorded as it says: declared, never
        # upgraded by finding a hook entry (that only shows a command ran,
        # not what it read or wrote). The hook id is a cross-reference only.
        source = "orchestrator_voluntary"
        if hook_audit_id:
            _validate_str_length(hook_audit_id, "hook_audit_id", _MAX_SHORT)

        # The files it names, where they are and their hashes: registered
        # evidence by the registry's hash, unread; others hashed (in the
        # background when large); a folder unhashed
        from sift_common import file_place

        case_dir = _audit_case_dir()
        if case_dir is None or isinstance(case_dir, CaseResolution):
            case_dir = None  # no case to place files in
        else:
            # Absolute once, against this cwd; never through symlinks
            case_dir = case_dir.absolute()

        unopenable: dict[str, str] = {}  # the kernel opens nothing here: why

        def stats(p: str) -> bool:
            try:
                os.stat(p)
            except OSError:
                return False
            return True

        def placed(f: str) -> str:
            """A relative entry where the AI meant it: in the case folder,
            never the server's cwd; with no case, as given; an absolute one
            as given. The kernel decides first: the entry as given is stat'ed,
            and one it refuses for any reason but a missing last name (a
            folder before it that isn't there or can't be searched, a file
            before a `/` or `..`, a symlink loop) names no file: kept as
            declared, never normalized onto another, and the reason kept. A
            `..` is taken as the kernel takes it, after any symlink before
            it, so the path names the file opened; one that lands in the case
            is written under the case folder as given, relative or absolute,
            and an absolute one landing outside stays as given."""
            if case_dir is None:
                return f
            given = os.path.join(case_dir, f)  # nothing normalized
            try:
                os.stat(given)
            except OSError as e:
                missing = isinstance(e, FileNotFoundError) and stats(
                    os.path.dirname(given.rstrip(os.sep))
                )
                if not missing:
                    unopenable[given] = e.strerror or str(e)
                    return given
            absolute, parts = os.path.isabs(f), f.split(os.sep)
            if ".." not in parts:
                return f if absolute else os.path.normpath(given)
            last = len(parts) - parts[::-1].index("..")
            real = os.path.realpath(os.path.join(case_dir, os.sep.join(parts[:last])))
            opened = os.path.normpath(os.path.join(real, *parts[last:]))
            case_real = os.path.realpath(case_dir)
            if os.path.commonpath([opened, case_real]) == case_real:
                rel = os.path.relpath(opened, case_real)
                return os.path.normpath(os.path.join(case_dir, rel))
            return f if absolute else opened

        input_files = [placed(f) for f in input_files or []]
        output_files = [placed(f) for f in output_files or []]
        inputs, registered = [], []
        unhashed: list[str] = []  # nothing links through these
        for f in input_files:
            if f in unopenable:  # never resolved: that would name another file
                rec, reg = {"path": f}, None
            else:
                rec, reg = file_place.input_record(case_dir, f, "log_external_action")
            inputs.append(rec)
            if reg:
                registered.append(reg)
            elif "st_dev" not in rec or "sha256" not in rec:
                unhashed.append(f)
        # A folder in the case is recorded as its files, when it has 1 to
        # FOLDER_FILES of them; any other, unhashed, as before. Each expanded
        # folder is named (`folders`): its members never compete with an
        # earlier record of the same file. A file named twice (a folder and
        # its subfolder, say) is recorded once
        case_real = os.path.realpath(case_dir) if case_dir is not None else ""
        outputs, expanded, why, seen = [], [], {}, set()
        for f in output_files:
            members = []
            if f in unopenable:
                outputs.append({"path": f})
                continue
            if (
                case_real
                and os.path.isdir(f)
                and not os.path.islink(f)
                and os.path.commonpath([os.path.realpath(f), case_real]) == case_real
            ):
                members, why[f] = file_place.folder_files(f)
                expanded += [os.path.realpath(f)] if members else []
            new = [p for p in members or [f] if os.path.realpath(p) not in seen]
            seen.update(map(os.path.realpath, new))
            outputs += file_place.output_records(case_dir, new, "log_external_action")  # fmt: skip
        unhashed += [
            o["path"] for o in outputs if "st_dev" not in o or "sha256" not in o
        ]
        folders = [o["path"] for o in outputs if os.path.isdir(o.get("realpath", ""))]
        files, shas = file_place.listed(inputs, registered)
        fields: dict = {"declared": True}
        if inputs:
            fields["inputs"] = inputs
        if registered:
            fields["input_registered"] = registered
        if outputs:
            fields["outputs"] = outputs
        if supersedes:
            fields["supersedes"] = supersedes
        if expanded:
            fields["folders"] = expanded

        outcome = audit.record(
            tool="log_external_action",
            params={
                "command": command,
                "output_summary": output_summary,
                "purpose": purpose,
                "analyst_override": analyst_override,
                "hook_audit_id": hook_audit_id,
            },
            result_summary={
                "status": "logged",
                "source": source,
                "output_files": output_files,
            },
            source=source,
            input_files=files or None,
            input_sha256s=shas if files else None,
            extra=fields,
            case_dir=case_dir,
        )
        # Nothing recorded: the same keys, in words that don't read as a record
        recorded = outcome.audit_id is not None
        result = {
            "status": "logged" if recorded else "not_recorded",
            "audit_id": outcome.audit_id,
            "source": source,
            "declared": True,
            "note": "declared: recorded as reported, not checked against what ran"
            if recorded
            else "declared: as reported; with no audit_id it can't be cited",
        }
        outcome.note(result)
        if supersedes:
            result["supersedes"] = supersedes  # a server that drops it says nothing
        if provenance_warning:
            result["provenance_warning"] = provenance_warning
        # each with the kernel's reason when it opens nothing there
        unhashed = [
            f"{f} ({unopenable[f]})" if f in unopenable else f for f in unhashed
        ]
        if unhashed and recorded:
            result["files_warning"] = (
                "Recorded without a hash, so nothing can link through them "
                "(missing, misspelled, or not a regular file): "
                + ", ".join(unhashed)
                + "."
                + "".join(
                    f" {d} is a folder"
                    + (
                        f" of {why[d]}: none of its files were recorded."
                        if why.get(d)
                        else ": its files weren't recorded."
                    )
                    + " Name each one in output_files; until then this step "
                    "can't be cited by its output_summary."
                    for d in folders
                )  # fmt: skip
            )
        elif unhashed:
            result["files_warning"] = (
                "Named without a hash (missing, misspelled, or not a regular "
                "file): " + ", ".join(unhashed) + "."
            )
        return result

    # ------------------------------------------------------------------
    # Tool 15: backup_case (CONFIRM)
    # ------------------------------------------------------------------
    @server.tool()
    def backup_case(
        destination: str, purpose: str = "", skip_unreadable: bool = False
    ) -> dict:
        """Back up case data files to a destination directory.

        Creates a timestamped backup of everything in the case directory
        except evidence/, extractions/ and registered evidence (wherever it
        sits): case metadata, findings, timeline, approvals, audit trails and
        reports, but also any unregistered images or copies elsewhere in the
        case (under work/, say), which can be large. Use 'vhir backup --all'
        for full backups.

        Confirm with the examiner before creating a backup.

        Args:
            destination: Directory to create the backup in.
            purpose: Why the backup is being made (audit trail).
            skip_unreadable: Leave out paths that can't be read or followed
                and list them in the manifest, instead of stopping. Only when
                the examiner agrees.
        """
        from vhir_cli.commands.backup import create_backup_data

        try:
            _validate_str_length(destination, "destination", _MAX_NAME)
            _validate_str_length(purpose, "purpose", _MAX_TEXT, free_text=True)
            case_dir = _resolve_case_dir()
            examiner = resolve_examiner()

            result = create_backup_data(
                case_dir=case_dir,
                destination=destination,
                examiner=examiner,
                purpose=purpose,
                # only when asked: an older vhir-cli has no such keyword
                **({"skip_unreadable": True} if skip_unreadable else {}),
            )

            # Strip CLI-only fields from MCP response
            result.pop("symlinks", None)
            result.pop("ledger_note", None)

            # Warn about OpenSearch if available
            try:
                import importlib.util

                if importlib.util.find_spec("opensearch_mcp") is not None:
                    result["opensearch_note"] = (
                        "OpenSearch indices are NOT included in MCP backups. "
                        "Use 'vhir backup --all' from the CLI for a full backup "
                        "including indexed evidence."
                    )
            except Exception:
                pass

            outcome = audit.record(
                tool="backup_case",
                params={
                    "destination": destination,
                    "purpose": purpose,
                    "skip_unreadable": skip_unreadable,
                },
                result_summary=result,
            )
            outcome.note(result)
            return result
        except (ValueError, OSError) as e:
            return {"error": str(e)}

    # ------------------------------------------------------------------
    # Tool 16: open_case_dashboard (SAFE)
    # ------------------------------------------------------------------
    @server.tool()
    def open_case_dashboard() -> dict:
        """Open the Examiner Portal in the examiner's browser.

        Reads gateway config to build the portal URL with an auth
        token. The URL is always returned so it can be displayed as a
        clickable link even if the browser fails to open.
        """
        import webbrowser

        import yaml

        config_path = Path.home() / ".vhir" / "gateway.yaml"
        if not config_path.is_file():
            return {"error": "Gateway config not found (~/.vhir/gateway.yaml)"}

        try:
            config = yaml.safe_load(config_path.read_text()) or {}
        except (yaml.YAMLError, OSError) as e:
            return {"error": f"Cannot read gateway config: {e}"}

        gw = config.get("gateway", {})
        host = gw.get("host", "127.0.0.1")
        port = gw.get("port", 4508)
        tls = gw.get("tls", {})
        scheme = "https" if tls.get("certfile") else "http"

        if host == "0.0.0.0":
            host = "127.0.0.1"
        elif host == "::":  # the gateway listens on "::" for IPv6 only
            host = "::1"

        url = f"{scheme}://{url_host(host)}:{port}/portal/"

        # Append bearer token as URL fragment, matching current examiner
        api_keys = config.get("api_keys", {})
        if isinstance(api_keys, dict) and api_keys:
            examiner = resolve_examiner()
            token = None
            for key, info in api_keys.items():
                if isinstance(info, dict) and info.get("examiner") == examiner:
                    token = key
                    break
            if token is None:
                token = next(iter(api_keys))
            url += f"#token={token}"

        try:
            webbrowser.open(url)
            status = "opened"
        except Exception:
            status = "browser_failed"

        outcome = audit.record(
            tool="open_case_dashboard",
            params={},
            result_summary={"status": status},
        )
        # Strip token from response — LLM should not see the bearer token.
        # The browser already received it via webbrowser.open().
        display_url = url.split("#")[0] if "#" in url else url
        result = {"url": display_url, "status": status}
        outcome.note(result)
        return result

    # ------------------------------------------------------------------
    # Tool 17: prepare_host_list (SAFE — a draft; only the examiner applies a list)
    # ------------------------------------------------------------------
    @server.tool()
    def prepare_host_list(text: str, source: str = "") -> dict:
        """Prepare a host list for the examiner from any inventory they give
        you (a PDF, spreadsheet, email, text or screenshot). Write it as one
        name per line with an optional FQDN, or keep a CSV or TSV export's
        header row. `source` names where it came from.

        It is a draft: it confirms nothing and changes no host. The examiner
        reviews it in the Portal's Hosts tab and uploads it there; a new draft
        replaces the last. Never say a list was uploaded or applied.
        """
        try:
            _validate_str_length(source, "source", _MAX_SHORT)
            out = hp.stage_host_list_draft(_resolve_case_dir(), text, source)
        except (ValueError, OSError, HostLogError) as e:
            return {"error": str(e)}
        skipped = out["skipped"]
        summary = f"draft: {len(out['entries'])} entries, {len(skipped)} skipped"
        result = {
            "entries": out["entries"],
            "skipped": skipped[: hp.SKIPPED_SHOWN],
            "summary": summary,
            "next_step": (
                "Show the examiner these entries and the skipped rows, and point "
                "them to the Hosts tab: the draft waits under Upload a host list "
                "to review, edit and Upload. It confirms nothing until they "
                "upload it."
            ),
        }
        outcome = audit.record(
            tool="prepare_host_list",
            params={"source": source, "bytes": len(text.encode())},
            result_summary=summary,
        )
        outcome.note(result)
        return result

    show_tool_replies(server, exact=("export_bundle",))  # its records are hashed
    every_call_leaves_a_line(server, audit, _cases_root, makes_case=("case_init",))
    return server


def main() -> None:
    """Run the case-mcp server."""
    setup_logging("case-mcp")
    logger.info("Starting case-mcp server")
    server = create_server()
    server.run()
