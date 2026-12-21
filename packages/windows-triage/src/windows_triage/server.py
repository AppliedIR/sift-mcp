"""
Windows Triage MCP Server

A Model Context Protocol (MCP) server for OFFLINE forensic file and indicator
triage. Enables AI assistants to validate files, processes, and persistence
against curated Windows baselines - all running locally without external
API dependencies.

Architecture:
    - known_good.db: Ground truth baselines from clean Windows installations
    - context.db: Risk enrichment (LOLBins, vulnerable drivers, process rules)

For threat intelligence (hash/IOC records), use lookup_ioc (threat intel) separately.

Verdict System:
    - SUSPICIOUS: Anomaly detected (wrong path, spoofing,
                  suspicious parent process, vulnerable driver)
    - EXPECTED_LOLBIN: In baseline but has abuse potential (LOLBin)
    - EXPECTED: In Windows baseline, no red flags
    - UNKNOWN: Not in any database, or a baseline path whose hash matches none
               of its builds (NEUTRAL - may be legitimate software)

Process Tree Validation:
    For cmd.exe, powershell.exe, and pwsh.exe, we use a blacklist approach
    with 80 suspicious parent processes across 12 categories:
    - Microsoft Office (macro malware, OLE exploits)
    - Browsers (drive-by downloads, browser exploits)
    - PDF Readers (malicious PDF exploitation)
    - Java (Log4j, deserialization attacks)
    - Collaboration apps (Teams, Slack, Zoom exploits)
    - Media players (malicious media exploits)
    - Archive tools (malicious archive exploits)
    - Text editors (no legitimate reason to spawn shells)
    - Image viewers (image-based exploits)
    - LOLBins (proxy execution techniques)
    - DCOM abuse (lateral movement via T1021.003)
    - System services (injection targets like lsass.exe, csrss.exe)

Key Design: UNKNOWN is neutral. Most third-party software won't be in our
baseline, and that's OK. Only flag as suspicious if actual indicators present.
"""

from __future__ import annotations

import atexit
import json
import logging
import re
import shlex
import shutil
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any

from mcp.server import Server
from mcp.types import TextContent, Tool
from sift_common.instructions import WINDOWS_TRIAGE as _INSTRUCTIONS

from .analysis import (
    analyze_filename,
    calculate_file_verdict,
    calculate_hash_verdict,
    calculate_process_verdict,
    calculate_service_verdict,
    check_process_name_spoofing,
    detect_hash_algorithm,
    extract_directory,
    extract_filename,
    is_system_path,
    normalize_hash,
    normalize_path,
    parse_service_binary_path,
    validate_hash,
)
from .analysis.paths import path_origin
from .analysis.verdicts import _MASQUERADE_TARGETS, Verdict
from .audit import AuditWriter, resolve_examiner
from .config import Config, ConfigurationError, get_config
from .db import ContextDB, KnownGoodDB, RegistryDB
from .db.schemas import build_rows
from .exceptions import DatabaseError, ValidationError, WindowsTriageError
from .oplog import setup_logging
from .tool_metadata import DEFAULT_METADATA, TOOL_METADATA

logger = logging.getLogger(__name__)


def _is_path(name: str) -> bool:
    """A process name given with its folder (a separator), not just in another case."""
    return "\\" in name or "/" in name


def _has_directory(path: str) -> bool:
    """The input names a folder or drive: a bare name (svchost.exe) says nothing about where the file is."""
    return any(sep in path for sep in ("\\", "/", ":"))


def _path_matches(path: str, expected: list[str], sysnative: bool = False) -> bool:
    """A path is one of the expected paths; a `*` stands for one folder name (not . or ..)."""
    normalized = normalize_path(path, sysnative=sysnative)
    for p in expected:
        pattern = re.escape(normalize_path(p)).replace(r"\*", r"(?!\.\.?\\)[^\\]+")
        if re.fullmatch(pattern, normalized):
            return True
    return False


def _origin_reason(path: str) -> str | None:
    """A shadow-copy or local admin-share path isn't the live path: say so, by its outermost
    prefix as given, and ask for the drive-letter path (never computed from the input)."""
    origin = path_origin(path)
    if origin is None:
        return None
    prefix, kind, inner = origin
    wraps = (
        f", and it wraps a {'shadow copy' if inner == 'shadow' else 'volume'} path"
        if inner
        else ""
    )
    if kind == "shadow":
        return (
            f"The path is inside a shadow copy ({prefix}), not a live system location{wraps};"
            " to judge the file itself, pass its path on the volume's drive letter (e.g. C:\\…)"
        )
    return (
        f"The path is given through the local admin share ({prefix}), not as a local drive path{wraps};"
        " to judge the file itself, pass its drive-letter path"
        + (" (ADMIN$ is %SystemRoot%)" if kind == "admin" else "")
    )


# An 8.3 short folder name (PROGRA~1, MICROS~1.NET, or the hashed form PR3B4F~1)
_SHORT_NAME = re.compile(
    r"(?=[^.]{3,8}(?:\.|$))([^\\.~ ]{1,6})~[0-9]{1,6}(?:\.([^\\. ]{1,3}))?", re.ASCII
)
SHORT_NAME_REASON = (
    "An 8.3 short name can stand for several long paths; pass the long path to check it"
)
HOST_BUILD_REASON = (
    "In a known directory on {count}, newest first: {names}; the os_version given"
    " names no baseline build, so the host's build isn't compared"
)
HOST_BUILD_NAMES, HOST_BUILD_CAP = 3, 320


def _host_build_reason(builds: list[str]) -> str:
    """HOST_BUILD_REASON for these builds (newest first): their count, at most
    HOST_BUILD_NAMES names, and at most HOST_BUILD_CAP characters in all."""
    count = f"{len(builds)} baseline build{'' if len(builds) == 1 else 's'}"
    names = ", ".join(builds[:HOST_BUILD_NAMES])
    if len(builds) > HOST_BUILD_NAMES:
        names += f" and {len(builds) - HOST_BUILD_NAMES} more"
    room = HOST_BUILD_CAP - len(HOST_BUILD_REASON.format(count=count, names=""))
    if len(names) > room:
        names = names[: room - 3] + "..."
    return HOST_BUILD_REASON.format(count=count, names=names)


# Findings about where a file is; every other finding (parent, name, account) is certain
_PATH_FINDINGS = frozenset(
    {"protected_process_wrong_path", "unexpected_path", "unexpected_parent_path"}
)


def _path_only(findings: list[dict]) -> bool:
    """The verdict rests on path findings alone (or on none)."""
    return all(f.get("type") in _PATH_FINDINGS for f in findings)


def _short_caps(verdict_result, findings: list[dict], certain: bool = False) -> None:
    """The verdict stands; an 8.3 path that could be the expected one caps confidence at MEDIUM,
    only when the verdict rests on path findings alone."""
    verdict_result.reasons.append(SHORT_NAME_REASON)
    if verdict_result.confidence == "high" and not certain and _path_only(findings):
        verdict_result.confidence = "medium"


def _short_stands_for(short: re.Match, name: str) -> bool:
    """Could this long folder name have this short name? Only a name that isn't already 8.3 has one;
    it starts as the name does (spaces and dots dropped), or with its first two letters and a hash."""
    if re.fullmatch(r"[^ .]{1,8}(?:\.[^ .]{1,3})?", name):
        return False  # windows, system32: already short
    stem, ext = short[1], short[2]
    squeezed = name.rsplit(".", 1)[0] if ext else name
    squeezed = squeezed.replace(" ", "").replace(".", "")
    hashed = re.fullmatch(r"(..)[0-9a-f]{4}", stem)
    if not squeezed.startswith(hashed[1] if hashed else stem):
        return False
    return not ext or ("." in name and name.rsplit(".", 1)[1].startswith(ext))


def _short_could_be(path: str, expected: list[str], sysnative: bool = False) -> bool:
    """A path with an 8.3 short folder could be one of these paths: each short folder read as
    a long name it can stand for, every other part as _path_matches reads it."""
    parts = normalize_path(path, sysnative=sysnative).split("\\")
    if not any(_SHORT_NAME.fullmatch(p) for p in parts[:-1]):
        return False
    for e in expected:
        want = normalize_path(e).split("\\")
        if len(want) == len(parts) and all(
            (q == "*" and p not in ("", ".", ".."))
            or p == q
            or (
                bool(short := _SHORT_NAME.fullmatch(p))
                and q != "*"
                and _short_stands_for(short, q)
            )
            for p, q in zip(parts, want, strict=True)  # lengths equal: checked above
        ):
            return True
    return False


# Built-in service accounts, by name and by SID, as logs, tools and service settings write them.
_SERVICE_ACCOUNTS = {
    "SYSTEM": "SYSTEM",
    "LOCALSYSTEM": "SYSTEM",
    "LOCAL SYSTEM": "SYSTEM",
    "S-1-5-18": "SYSTEM",
    "LOCAL SERVICE": "LOCAL SERVICE",
    "LOCALSERVICE": "LOCAL SERVICE",
    "S-1-5-19": "LOCAL SERVICE",
    "NETWORK SERVICE": "NETWORK SERVICE",
    "NETWORKSERVICE": "NETWORK SERVICE",
    "S-1-5-20": "NETWORK SERVICE",
}


# Accounts that are never a person's (Microsoft's well-known SIDs): built-in authorities and
# the per-service, app-pool, VM, task, window-manager and font-driver identities, by domain,
# name or SID. S-1-5-21-… is a user's (or a computer's) account.
_NON_HUMAN_DOMAINS = {
    "NT AUTHORITY",
    "NT SERVICE",
    "IIS APPPOOL",
    "NT VIRTUAL MACHINE",
    "NT TASK",
    "WINDOW MANAGER",
    "FONT DRIVER HOST",
}
_NON_HUMAN_NAME = re.compile(
    r"(DWM|UMFD)-[0-9]+|IUSR|ANONYMOUS LOGON|S-1-5-(?!21-)[0-9]+(-[0-9]+)*"
)
_DWM_SESSION = re.compile(r"DWM-[0-9]+")
MACHINE_ACCOUNT_NOT_JUDGED = (
    "Account not judged: a machine account (NAME$) can be SYSTEM or NETWORK SERVICE,"
    " or a user account named with $; pass its SID (alone, e.g. S-1-5-18) as the user to check it"
)


def _account(user: str) -> tuple[str, str]:
    domain, _, name = user.strip().upper().rpartition("\\")
    return domain, name


def _machine(domain: str, name: str) -> bool:
    # CONTOSO\WKS01$, as 4688 writes SYSTEM; not a bare $ or a built-in domain's name
    return len(name) > 1 and name.endswith("$") and domain not in _NON_HUMAN_DOMAINS


def _non_human(domain: str, name: str) -> bool:
    return (
        name in _SERVICE_ACCOUNTS
        or name.endswith("$")
        or domain in _NON_HUMAN_DOMAINS
        or _NON_HUMAN_NAME.fullmatch(name) is not None
    )


def _user_valid(user: str, proc_info: dict) -> tuple[bool | None, str]:
    """Is this account expected for the process? valid_users first, then its user_type.

    None, with the reason: not judged.
    """
    domain, name = _account(user)
    listed = proc_info.get("valid_users") or ()
    for expected in listed:
        e_domain, e_name = _account(expected)
        # DWM-1 is listed without its domain; Windows writes it as Window Manager\DWM-1,
        # and a listed DWM-<n> stands for any session number
        same = e_name == name or bool(
            _DWM_SESSION.fullmatch(e_name) and _DWM_SESSION.fullmatch(name)
        )
        if same and (
            e_domain == domain or (not e_domain and domain == "WINDOW MANAGER")
        ):
            return True, ""
    service = _SERVICE_ACCOUNTS.get(name)
    user_type = proc_info.get("user_type")
    if user_type == "SYSTEM":
        if _machine(domain, name):
            return (
                None,
                MACHINE_ACCOUNT_NOT_JUDGED,
            )  # SYSTEM or NETWORK SERVICE: only its SID tells
        if service is None or domain not in ("", "NT AUTHORITY"):
            return False, ""
        # SYSTEM always; LOCAL/NETWORK SERVICE only where the rule lists no accounts, or lists that one
        return (
            service == "SYSTEM"
            or not listed
            or service in {_SERVICE_ACCOUNTS.get(_account(e)[1]) for e in listed}
        ), ""
    if user_type == "USER":
        # a service, machine or other built-in account under any spelling or domain
        return not _non_human(domain, name), ""
    return True, ""


def _validate_input_length(value: Any, max_length: int, field_name: str) -> None:
    """Validate input length to prevent resource exhaustion.

    Args:
        value: Input value to validate (must be string or None)
        max_length: Maximum allowed length
        field_name: Name of field for error message

    Raises:
        ValidationError: If input exceeds max_length
    """
    if value is not None and isinstance(value, str) and len(value) > max_length:
        raise ValidationError(
            f"{field_name} exceeds maximum length of {max_length} characters"
        )


def _validate_no_null_bytes(value: Any, field_name: str) -> None:
    """Validate input contains no null bytes.

    Args:
        value: Input value to validate
        field_name: Name of field for error message

    Raises:
        ValidationError: If input contains null bytes
    """
    if value is not None and isinstance(value, str) and "\x00" in value:
        raise ValidationError(f"{field_name} contains invalid null bytes")


# Forensic context for suspicious parent processes — explains why the
# parent-child relationship is suspicious, aiding investigator triage.
SUSPICIOUS_PARENT_CONTEXT = {
    "winword.exe": "Office macro execution — Office applications should not spawn command interpreters under normal operation. Check for VBA macros, DDE links, or exploit-based code execution.",
    "excel.exe": "Office macro execution — spreadsheet macros spawning shells indicates malicious macro executing commands.",
    "powerpnt.exe": "Office macro execution — presentation macros spawning shells indicates malicious content.",
    "outlook.exe": "Email client exploitation — Outlook spawning shells suggests embedded exploit or malicious attachment handler.",
    "chrome.exe": "Browser exploitation — browser spawning shells suggests drive-by download, browser exploit, or malicious extension.",
    "firefox.exe": "Browser exploitation — browser spawning shells suggests drive-by download or exploit.",
    "msedge.exe": "Browser exploitation — browser spawning shells suggests drive-by download or exploit.",
    "iexplore.exe": "Browser exploitation — IE spawning shells suggests ActiveX exploit or drive-by download.",
    "acrord32.exe": "PDF exploitation — PDF reader spawning shells suggests malicious PDF with embedded JavaScript or exploit.",
    "foxitreader.exe": "PDF exploitation — PDF reader spawning shells suggests malicious PDF content.",
    "mshta.exe": "HTA abuse — mshta.exe is commonly abused for script execution via .hta files.",
    "wscript.exe": "Script execution — Windows Script Host spawning shells indicates script-based malware.",
    "cscript.exe": "Script execution — Console Script Host spawning shells indicates script-based malware.",
}


_NAMED_PIPE_DEVICE = "\\device\\namedpipe\\"


def _bare_pipe_name(pipe_name: str) -> str:
    """The pipe's name as both pipe tables store it. Sysmon logs a pipe as
    `\\NAME`, and handle listings as `\\Device\\NamedPipe\\NAME`."""
    if pipe_name.lower().startswith(_NAMED_PIPE_DEVICE):
        return pipe_name[len(_NAMED_PIPE_DEVICE) :]
    return pipe_name[1:] if pipe_name.startswith("\\") else pipe_name


# The command the image installs to download the databases and set up the AI
# clients for this server; named where it is on PATH
FETCH_COMMAND = "vhir-fetch-triage-db"


def _check_downloaded(known_good: Path, context: Path) -> None:
    """Raise DatabaseError naming the databases that aren't there, and how to
    download them, before anything opens them: SQLite's own error for a
    missing file ("unable to open database file") names neither."""
    gone = [
        (p, var)
        for p, var in ((known_good, "WT_KNOWN_GOOD_DB"), (context, "WT_CONTEXT_DB"))
        if not p.is_file()
    ]
    if not gone:
        return
    missing = [p for p, _ in gone]
    advice = download_advice(missing, [var for _, var in gone])
    raise DatabaseError(
        f"The Windows triage databases aren't downloaded: no "
        f"{' and '.join(str(p) for p in missing)}. {advice}"
    )


def download_advice(missing: list[Path], settings: list[str]) -> str:
    """How to download the databases ``missing`` names (``settings``: the
    variable that sets each). The downloader writes its own file names into
    one folder: where those are the files missing, in one folder, that is
    all; else the server is pointed at what it wrote, by those variables."""
    folder = missing[0].parent
    run = (
        f"{shlex.quote(sys.executable)} -m windows_triage.scripts.download_databases"
        f" --dest {shlex.quote(str(folder))}"
    )
    # each command alone on its own indented line, as it is to be run
    start = ["Then start it:", "    vhir service start windows-triage-mcp"]
    own = {"known_good.db", "context.db"}
    if all(p.name in own for p in missing) and {p.parent for p in missing} == {folder}:
        if shutil.which(FETCH_COMMAND):  # it asks the gateway to start the server
            lines = [
                "To download them, run:",
                f"    {FETCH_COMMAND}",
                "Without it, run:",
            ]
        else:
            lines = ["To download them, run:"]
        return "\n".join([*lines, f"    {run}", *start])
    # the server's settings are the gateway's: a restart applies them; a
    # backend the examiner stopped stays stopped across it
    return "\n".join(
        [
            "To download them, run:",
            f"    {run}",
            "It writes known_good.db and context.db there: point"
            f" {_point(settings)} in gateway.yaml, then restart the gateway:",
            "    systemctl --user restart vhir-gateway",
            *start,
        ]
    )


def _point(settings: list[str]) -> str:
    """The variables to point at the download: only those of missing files."""
    if len(settings) > 1:
        return f"{' and '.join(settings)} at them"
    name = {"WT_KNOWN_GOOD_DB": "known_good.db", "WT_CONTEXT_DB": "context.db"}
    return f"{settings[0]} at the {name[settings[0]]}"


class WindowsTriageServer:
    """MCP server for forensic triage operations."""

    def __init__(
        self,
        config: Config | None = None,
        known_good_path: Path | None = None,
        context_path: Path | None = None,
        registry_path: Path | None = None,
    ) -> None:
        """Initialize the forensic triage server.

        Args:
            config: Optional Config object. If not provided, loads from environment.
            known_good_path: Override path to known_good.db (for testing)
            context_path: Override path to context.db (for testing)
            registry_path: Override path to known_good_registry.db (for testing)

        Raises:
            ConfigurationError: If configuration is invalid
            DatabaseError: If databases cannot be opened
        """
        self.server = Server("windows-triage", instructions=_INSTRUCTIONS)
        self._start_time = time.time()

        # Load configuration
        self.config = config or get_config()

        # Resolve database paths (explicit paths override config)
        kg_path = known_good_path or self.config.known_good_db
        ctx_path = context_path or self.config.context_db
        reg_path = registry_path or self.config.registry_db

        # Initialize database connections with read-only mode and caching
        # Use read-only=True for production (safer), allow writes for testing
        if self.config.skip_db_validation:
            logger.warning(
                "WT_SKIP_DB_VALIDATION is set — database validation disabled. Not recommended for production."
            )
        # Tests use skip_db_validation=True to both skip file-exists checks
        # and enable writes for populating temporary databases
        read_only = not self.config.skip_db_validation
        cache_size = self.config.cache_size
        if not self.config.skip_db_validation:
            _check_downloaded(kg_path, ctx_path)

        try:
            self.known_good_db = KnownGoodDB(
                kg_path, read_only=read_only, cache_size=cache_size
            )
            self.context_db = ContextDB(
                ctx_path, read_only=read_only, cache_size=cache_size
            )
            # Registry DB is optional - initialize but don't fail if missing
            self.registry_db: RegistryDB | None = None
            if reg_path.exists():
                self.registry_db = RegistryDB(
                    reg_path,
                    read_only=True,  # Always read-only
                    cache_size=cache_size,
                )

            # Startup validation: verify databases are accessible
            if not self.config.skip_db_validation:
                self._validate_databases()

        except DatabaseError:
            raise  # Re-raise our own errors unchanged
        except FileNotFoundError as e:
            raise DatabaseError(f"Database file not found: {e}") from e
        except PermissionError as e:
            raise DatabaseError(f"Permission denied accessing database: {e}") from e
        except Exception as e:
            raise DatabaseError(f"Failed to initialize databases: {e}") from e

        self._audit = AuditWriter("windows-triage-mcp")
        self._register_tools()

    def close_databases(self) -> None:
        """Close all database connections."""
        for db in (self.known_good_db, self.context_db, self.registry_db):
            if db is not None:
                try:
                    db.close()
                except Exception:
                    pass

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
        arguments: dict,
        result: dict,
        audit_id: str | None = None,
        elapsed_ms: float | None = None,
    ) -> dict:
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

    def _validate_databases(self) -> None:
        """Validate that databases are accessible and have expected tables.

        Raises:
            DatabaseError: If validation fails
        """
        import sqlite3

        try:
            # One row of each table: counting the 5.9 GB known_good.db here
            # cost a cold start of seconds; get_db_stats counts.
            self.known_good_db.probe()
            self.context_db.probe()
            logger.info("known_good.db and context.db: readable")

        except sqlite3.OperationalError as e:
            raise DatabaseError(f"SQLite error during validation: {e}") from e
        except sqlite3.DatabaseError as e:
            raise DatabaseError(f"Database corruption or format error: {e}") from e
        except Exception as e:
            raise DatabaseError(f"Database validation failed: {e}") from e

    def _register_tools(self) -> None:
        """Register all MCP tools with the server.

        Registers 13 forensic triage tools:
        - check_file: File baseline validation with LOLBin and hash checking
        - check_process_tree: Parent-child process relationship validation
        - check_service: Windows service baseline validation (requires os_version)
        - check_scheduled_task: Task baseline validation (requires os_version)
        - check_autorun: Registry autorun validation (requires os_version)
        - check_registry: Full registry baseline lookup (requires optional 12GB database)
        - check_hash: Vulnerable driver hash lookup
        - analyze_filename: Filename heuristics (Unicode, double extension, entropy)
        - check_lolbin: LOLBin lookup with abuse functions
        - check_hijackable_dll: DLL hijacking scenario lookup
        - check_pipe: Named pipe analysis for C2 detection
        - get_db_stats: Database statistics
        - get_health: Server health and uptime
        """

        @self.server.list_tools()
        async def list_tools():
            return [
                Tool(
                    name="check_file",
                    description="Check a file path against the Windows baseline database. Returns verdict: EXPECTED, EXPECTED_LOLBIN (a default file that can be abused), SUSPICIOUS, or UNKNOWN (not in database — neutral, not an indicator). Pass os_version for version-specific baselines. Pass a hash to compare it with the baseline's hashes for this path. check_hash looks up vulnerable drivers only.",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "path": {
                                "type": "string",
                                "description": "Windows file path (with or without drive letter, e.g. C:\\Windows\\System32\\svchost.exe or \\Windows\\System32\\svchost.exe)",
                            },
                            "hash": {
                                "type": "string",
                                "description": "Optional file hash (MD5/SHA1/SHA256). It is compared with every build's hash for this path. A hash none of them matches reads UNKNOWN, and the reasons say so.",
                            },
                            "os_version": {
                                "type": "string",
                                "description": "Optional OS filter (e.g., 'Windows 10')",
                            },
                        },
                        "required": ["path"],
                    },
                ),
                Tool(
                    name="check_process_tree",
                    description="Validate a process parent-child relationship against the Windows process tree baseline. Returns verdict: EXPECTED, SUSPICIOUS (unexpected parent for this child), or UNKNOWN. Example: svchost.exe should have services.exe as parent — any other parent is SUSPICIOUS. Pass path and user for more precise matching.",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "process_name": {
                                "type": "string",
                                "description": "Process name (e.g., 'svchost.exe')",
                            },
                            "parent_name": {
                                "type": "string",
                                "description": "Parent process name",
                            },
                            "path": {
                                "type": "string",
                                "description": "Optional executable path",
                            },
                            "user": {
                                "type": "string",
                                "description": "Optional user context",
                            },
                        },
                        "required": ["process_name", "parent_name"],
                    },
                ),
                Tool(
                    name="check_service",
                    description="Check a Windows service against the baseline. Returns verdict: EXPECTED, SUSPICIOUS, or UNKNOWN. EXPECTED needs binary_path: the service name and its executable must both be defaults (arguments, ServiceDll and account aren't compared); without binary_path the answer is UNKNOWN. os_version is optional: without it every Windows build is compared. For persistence via registry autoruns, use check_autorun instead.",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "service_name": {
                                "type": "string",
                                "description": "Service name (e.g., 'BITS', 'Spooler')",
                            },
                            "binary_path": {
                                "type": "string",
                                "description": "Service binary path - strongly recommended for hijacking detection",
                            },
                            "os_version": {
                                "type": "string",
                                "description": "Optional OS version (e.g., 'W11_22H2', 'Server2022') to compare against one build; by default every build is compared.",
                            },
                        },
                        "required": ["service_name"],
                    },
                ),
                Tool(
                    name="check_scheduled_task",
                    description="Check a scheduled task against the Windows baseline by its path. Returns verdict: EXPECTED, SUSPICIOUS, or UNKNOWN. It matches the task path only: the action isn't in the baseline and isn't checked. OS version is REQUIRED — scheduled tasks vary between Windows versions. Use the full task path (e.g., '\\\\Microsoft\\\\Windows\\\\UpdateOrchestrator\\\\Schedule Scan').",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "task_path": {
                                "type": "string",
                                "description": "Task path (e.g., '\\Microsoft\\Windows\\UpdateOrchestrator\\Schedule Scan')",
                            },
                            "os_version": {
                                "type": "string",
                                "description": "Target OS version (e.g., 'W11_22H2', 'W10_21H2'). REQUIRED for accurate results.",
                            },
                        },
                        "required": ["task_path", "os_version"],
                    },
                ),
                Tool(
                    name="check_autorun",
                    description="Check a registry autorun/persistence entry against the baseline by key and value name. Returns verdict: EXPECTED, SUSPICIOUS, or UNKNOWN. The value data (what it runs) isn't compared. OS version is REQUIRED. Covers Run/RunOnce keys and other persistence locations. For general registry key lookups, use check_registry instead.",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "key_path": {
                                "type": "string",
                                "description": "Registry key path (e.g., 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run')",
                            },
                            "value_name": {
                                "type": "string",
                                "description": "Registry value name",
                            },
                            "os_version": {
                                "type": "string",
                                "description": "Target OS version (e.g., 'W11_22H2', 'W10_21H2'). REQUIRED for accurate results.",
                            },
                        },
                        "required": ["key_path", "os_version"],
                    },
                ),
                Tool(
                    name="check_registry",
                    description="Check a registry key or value against the full registry baseline (requires known_good_registry.db, 12GB). Returns verdict: EXPECTED, SUSPICIOUS, or UNKNOWN. For autorun/persistence checks specifically, use check_autorun instead — it's faster and doesn't require the large DB.",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "key_path": {
                                "type": "string",
                                "description": "Registry key path (e.g., 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion')",
                            },
                            "value_name": {
                                "type": "string",
                                "description": "Optional: specific value name to check",
                            },
                            "hive": {
                                "type": "string",
                                "description": "Optional: registry hive (SYSTEM, SOFTWARE, NTUSER, DEFAULT)",
                            },
                            "os_version": {
                                "type": "string",
                                "description": "Optional: filter by OS version",
                            },
                        },
                        "required": ["key_path"],
                    },
                ),
                Tool(
                    name="check_hash",
                    description="Check a file hash (MD5/SHA1/SHA256) against the LOLDrivers vulnerable driver database. Returns verdict: SUSPICIOUS (known vulnerable driver) or UNKNOWN (not in LOLDrivers database). For broader threat intel (malware hashes, IOCs), use lookup_ioc (threat intel) instead. For filename-based analysis, use check_file.",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "hash": {
                                "type": "string",
                                "description": "File hash (MD5/SHA1/SHA256)",
                            }
                        },
                        "required": ["hash"],
                    },
                ),
                Tool(
                    name="analyze_filename",
                    description="Analyze a filename for deception techniques: Unicode homoglyph evasion, typosquatting of system binaries, double extensions (e.g., doc.exe), and known attacker tools. Returns a list of detected suspicious characteristics with severity. Does not check file content — for path-based baseline checks use check_file.",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "filename": {
                                "type": "string",
                                "description": "Filename to analyze",
                            }
                        },
                        "required": ["filename"],
                    },
                ),
                Tool(
                    name="check_lolbin",
                    description="Check if a binary is a known LOLBin (Living Off The Land Binary) that attackers abuse for execution, download, or persistence. Returns abuse techniques and MITRE ATT&CK mappings if known. A LOLBin match is not inherently malicious — check the execution context (parent process, command line arguments).",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "filename": {
                                "type": "string",
                                "description": "Filename to check (e.g., 'certutil.exe')",
                            }
                        },
                        "required": ["filename"],
                    },
                ),
                Tool(
                    name="check_hijackable_dll",
                    description="Check if a DLL name is known to be vulnerable to DLL search-order hijacking. Returns the legitimate owner application and hijack context if vulnerable. Finding a hijackable DLL in an unexpected location is a persistence indicator.",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "dll_name": {
                                "type": "string",
                                "description": "DLL filename (e.g., 'version.dll')",
                            }
                        },
                        "required": ["dll_name"],
                    },
                ),
                Tool(
                    name="check_pipe",
                    description="Check a named pipe against known Windows pipes and known C2 framework pipes. Matches by name only; the process serving the pipe isn't checked. Returns verdict: EXPECTED (standard Windows pipe), SUSPICIOUS (matches known C2 pipe patterns from Cobalt Strike, Metasploit, etc.), or UNKNOWN. Named pipes are a common C2 communication channel.",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "pipe_name": {
                                "type": "string",
                                "description": "Named pipe name",
                            }
                        },
                        "required": ["pipe_name"],
                    },
                ),
                Tool(
                    name="get_db_stats",
                    description="Get statistics for all loaded baseline databases: record counts, OS versions available, and db_version (the installed build: each source's sync commit or time). Use to verify which databases are loaded and their coverage before running checks.",
                    inputSchema={"type": "object", "properties": {}},
                ),
                Tool(
                    name="get_health",
                    description="Get server health: uptime, database connectivity, db_version (the installed build), cache hit rates, and memory usage. Use to diagnose slow responses or verify the server is operational.",
                    inputSchema={"type": "object", "properties": {}},
                ),
            ]

        @self.server.call_tool()
        async def call_tool(name: str, arguments: dict):
            audit_id = self._audit._next_audit_id()
            start = time.monotonic()
            try:
                # Input validation: check lengths and content
                if name == "check_file":
                    _validate_input_length(
                        arguments.get("path"), self.config.max_path_length, "path"
                    )
                    _validate_input_length(
                        arguments.get("hash"), self.config.max_hash_length, "hash"
                    )
                    _validate_no_null_bytes(arguments.get("path"), "path")
                    _validate_no_null_bytes(arguments.get("hash"), "hash")
                    result = await self._check_file(
                        arguments["path"],
                        arguments.get("hash"),
                        arguments.get("os_version"),
                    )
                elif name == "check_process_tree":
                    _validate_input_length(
                        arguments.get("process_name"),
                        self.config.max_path_length,
                        "process_name",
                    )
                    _validate_input_length(
                        arguments.get("parent_name"),
                        self.config.max_path_length,
                        "parent_name",
                    )
                    _validate_input_length(
                        arguments.get("path"), self.config.max_path_length, "path"
                    )
                    _validate_no_null_bytes(
                        arguments.get("process_name"), "process_name"
                    )
                    _validate_no_null_bytes(arguments.get("parent_name"), "parent_name")
                    result = await self._check_process_tree(
                        arguments["process_name"],
                        arguments["parent_name"],
                        arguments.get("path"),
                        arguments.get("user"),
                    )
                elif name == "check_service":
                    _validate_input_length(
                        arguments.get("service_name"),
                        self.config.max_service_name_length,
                        "service_name",
                    )
                    _validate_input_length(
                        arguments.get("binary_path"),
                        self.config.max_path_length,
                        "binary_path",
                    )
                    _validate_no_null_bytes(
                        arguments.get("service_name"), "service_name"
                    )
                    result = await self._check_service(
                        arguments["service_name"],
                        arguments.get("binary_path"),
                        arguments.get("os_version"),
                    )
                elif name == "check_scheduled_task":
                    _validate_input_length(
                        arguments.get("task_path"),
                        self.config.max_task_path_length,
                        "task_path",
                    )
                    _validate_no_null_bytes(arguments.get("task_path"), "task_path")
                    result = await self._check_scheduled_task(
                        arguments["task_path"], arguments.get("os_version")
                    )
                elif name == "check_autorun":
                    _validate_input_length(
                        arguments.get("key_path"),
                        self.config.max_key_path_length,
                        "key_path",
                    )
                    _validate_no_null_bytes(arguments.get("key_path"), "key_path")
                    result = await self._check_autorun(
                        arguments["key_path"],
                        arguments.get("value_name"),
                        arguments.get("os_version"),
                    )
                elif name == "check_registry":
                    _validate_input_length(
                        arguments.get("key_path"),
                        self.config.max_key_path_length,
                        "key_path",
                    )
                    _validate_input_length(
                        arguments.get("value_name"),
                        self.config.max_service_name_length,
                        "value_name",
                    )
                    _validate_input_length(arguments.get("hive"), 20, "hive")
                    _validate_input_length(
                        arguments.get("os_version"),
                        self.config.max_service_name_length,
                        "os_version",
                    )
                    _validate_no_null_bytes(arguments.get("key_path"), "key_path")
                    _validate_no_null_bytes(arguments.get("value_name"), "value_name")
                    _validate_no_null_bytes(arguments.get("hive"), "hive")
                    _validate_no_null_bytes(arguments.get("os_version"), "os_version")
                    result = await self._check_registry(
                        arguments["key_path"],
                        arguments.get("value_name"),
                        arguments.get("hive"),
                        arguments.get("os_version"),
                    )
                elif name == "check_hash":
                    _validate_input_length(
                        arguments.get("hash"), self.config.max_hash_length, "hash"
                    )
                    _validate_no_null_bytes(arguments.get("hash"), "hash")
                    result = await self._check_hash(arguments["hash"])
                elif name == "analyze_filename":
                    _validate_input_length(
                        arguments.get("filename"),
                        self.config.max_path_length,
                        "filename",
                    )
                    _validate_no_null_bytes(arguments.get("filename"), "filename")
                    result = await self._analyze_filename(arguments["filename"])
                elif name == "check_lolbin":
                    _validate_input_length(
                        arguments.get("filename"),
                        self.config.max_path_length,
                        "filename",
                    )
                    _validate_no_null_bytes(arguments.get("filename"), "filename")
                    result = await self._check_lolbin(arguments["filename"])
                elif name == "check_hijackable_dll":
                    _validate_input_length(
                        arguments.get("dll_name"),
                        self.config.max_path_length,
                        "dll_name",
                    )
                    _validate_no_null_bytes(arguments.get("dll_name"), "dll_name")
                    result = await self._check_hijackable_dll(arguments["dll_name"])
                elif name == "check_pipe":
                    _validate_input_length(
                        arguments.get("pipe_name"),
                        self.config.max_pipe_name_length,
                        "pipe_name",
                    )
                    _validate_no_null_bytes(arguments.get("pipe_name"), "pipe_name")
                    result = await self._check_pipe(arguments["pipe_name"])
                elif name == "get_db_stats":
                    result = await self._get_db_stats()
                elif name == "get_health":
                    result = await self._get_health()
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

            except ValidationError as e:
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
            except DatabaseError as e:
                elapsed_ms = (time.monotonic() - start) * 1000
                logger.error(f"Tool {name} database error: {e}")
                error_result = {
                    "error": "database_error",
                    "message": "A database error occurred. Check server logs.",
                }
                error_result = self._wrap_response(
                    name,
                    arguments,
                    error_result,
                    audit_id=audit_id,
                    elapsed_ms=elapsed_ms,
                )
                return [TextContent(type="text", text=json.dumps(error_result))]
            except WindowsTriageError as e:
                elapsed_ms = (time.monotonic() - start) * 1000
                logger.error(f"Tool {name} error: {e}")
                error_result = {"error": "server_error", "message": str(e)}
                error_result = self._wrap_response(
                    name,
                    arguments,
                    error_result,
                    audit_id=audit_id,
                    elapsed_ms=elapsed_ms,
                )
                return [TextContent(type="text", text=json.dumps(error_result))]
            except Exception:
                elapsed_ms = (time.monotonic() - start) * 1000
                logger.exception(f"Tool {name} internal error")
                error_result = {
                    "error": "internal_error",
                    "message": "An unexpected error occurred. Check server logs.",
                }
                error_result = self._wrap_response(
                    name,
                    arguments,
                    error_result,
                    audit_id=audit_id,
                    elapsed_ms=elapsed_ms,
                )
                return [TextContent(type="text", text=json.dumps(error_result))]

    # ========== TOOL IMPLEMENTATIONS ==========

    async def _check_file(
        self, path: str, hash_value: str | None = None, os_version: str | None = None
    ) -> dict[str, Any]:
        """Check file path/name against baseline."""
        # Defense in depth: validate even if call_tool already validated
        _validate_input_length(path, self.config.max_path_length, "path")
        _validate_input_length(hash_value, self.config.max_hash_length, "hash")

        # A file path can come from a 32-bit view, where Sysnative names System32:
        # check_file alone reads it so, and says so below
        normalized_path = normalize_path(path, sysnative=True)
        filename = extract_filename(path)
        sys_path = is_system_path(path, sysnative=True)

        # An os_version that names no baseline build filters nothing: the path is
        # read on every build, as the known directories are
        no_build = bool(os_version) and not self.known_good_db.names_a_build(os_version)

        # Check baseline (returns list)
        baseline_matches = self.known_good_db.lookup_by_normalized_path(
            normalized_path, None if no_build else os_version
        )
        path_in_baseline = len(baseline_matches) > 0

        # Check if filename exists anywhere in baseline
        filename_matches = self.known_good_db.lookup_by_filename(filename)
        filename_in_baseline = len(filename_matches) > 0

        # Check if this directory is a known location for this filename
        dir_path = extract_directory(path, sysnative=True)
        no_directory = not _has_directory(path)
        dir_known = (
            self.known_good_db.is_directory_known_for_file(
                filename, dir_path, os_version
            )
            if filename_in_baseline and not path_in_baseline and dir_path
            else False
        )
        component_unverified = (
            filename_in_baseline
            and not path_in_baseline
            and self.known_good_db.winsxs_component_unverified(
                filename, dir_path, os_version
            )
        )

        # Check for LOLBin
        lolbin_info = self.context_db.check_lolbin(filename)

        # Analyze filename for suspicious patterns
        filename_analysis = analyze_filename(filename)
        findings = list(filename_analysis.get("findings", []))

        # Check for process name spoofing
        protected_names = self.context_db.get_protected_process_names()
        spoofing = check_process_name_spoofing(filename, protected_names)
        findings.extend(spoofing)

        # Check for known malicious tool patterns
        tool_match = self.context_db.check_suspicious_filename(filename)
        if tool_match:
            findings.append(
                {
                    "type": "known_tool",
                    "tool_name": tool_match.get("tool_name"),
                    "category": tool_match.get("category"),
                    "severity": tool_match.get("risk_level", "critical"),
                    "description": f"Known tool: {tool_match.get('tool_name', 'unknown')}",
                }
            )

        # Check if filename is a protected process name
        is_protected = filename.lower() in [p.lower() for p in protected_names]

        # For protected processes, check if path matches their specific valid_paths
        # (not just generic is_system_path)
        protected_path_valid = True  # Default to True for non-protected processes
        proc_info = self.context_db.get_expected_process(filename)
        # An 8.3 short folder that could be a default place (a protected name's valid_paths only,
        # as check_process_tree reads it): the verdict stands, confidence is capped
        short_name = (
            not no_directory
            and not path_in_baseline
            and _short_could_be(
                path,
                ((proc_info or {}).get("valid_paths") or [])
                + (
                    []
                    if is_protected
                    else [m["path_normalized"] for m in filename_matches]
                ),
                sysnative=True,
            )
        )
        # valid_paths judge a path neither in the baseline nor an own-component folder
        if (
            is_protected
            and not no_directory
            and not path_in_baseline
            and not component_unverified
        ):
            if proc_info and proc_info.get("valid_paths"):
                valid_paths = proc_info["valid_paths"]
                protected_path_valid = _path_matches(path, valid_paths, sysnative=True)

                if not protected_path_valid:
                    findings.append(
                        {
                            "type": "protected_process_wrong_path",
                            "severity": "critical",
                            "description": f"Protected process {filename} in unexpected path",
                            "expected_paths": valid_paths,
                            "actual_path": normalized_path,
                        }
                    )

        # Hash checks (optional) - local baseline validation only
        hash_compared, hash_note, unmatched = False, None, False
        if hash_value and not validate_hash(hash_value):
            return {"error": "Invalid hash format", "verdict": "ERROR"}
        if hash_value:
            hash_normalized = normalize_hash(hash_value)
            algorithm = detect_hash_algorithm(hash_normalized)

            # Compare with the path's baseline hashes
            # Hashes are compared against the path's baseline on every build; os_version narrows the path match only
            hash_matches = self.known_good_db.lookup_by_normalized_path(normalized_path)
            baseline_hashes = []
            for entry in hash_matches if algorithm else ():
                baseline_hashes.extend(h.lower() for h in entry.get(algorithm, ()))
            hash_compared = bool(baseline_hashes)
            if not hash_compared:
                hash_note = f"Hash not compared: the baseline has no {(algorithm or 'hash').upper()} for this path"
            elif hash_normalized.lower() in baseline_hashes:
                hash_note = "Hash matches a baseline build of this file"
            else:
                # The baseline holds a hash set per path, not per build: no match is not a finding
                unmatched = True
                hash_note = (
                    f"Hash matches none of the {len(set(baseline_hashes))} {algorithm.upper()} values the"
                    " baseline holds for this path. A patch level the baseline lacks often causes this."
                    " Changed content can also cause it. Check the file's signature."
                )

        # Calculate verdict using the proper verdict function
        # Note: For threat intel, use lookup_ioc (threat intel) separately
        verdict_result = calculate_file_verdict(
            path_in_baseline=path_in_baseline,
            # A bare name can't be in the wrong place: only its name is judged
            filename_in_baseline=filename_in_baseline and not no_directory,
            is_system_path=sys_path,
            filename_findings=findings,
            lolbin_info=lolbin_info,
            is_protected_process=is_protected,
            directory_known_for_file=dir_known,
            dir_normalized=dir_path,
            filename=filename,
            component_folder_unverified=bool(component_unverified),
        )
        if unmatched and str(verdict_result.verdict).startswith("EXPECTED"):
            verdict_result.verdict, verdict_result.confidence = Verdict.UNKNOWN, "low"
        if no_directory and str(verdict_result.verdict) == "UNKNOWN":
            verdict_result.reasons = ["No directory given: path not checked"]

        if hash_note:
            verdict_result.reasons.append(hash_note)
        elif not hash_value and str(verdict_result.verdict).startswith("EXPECTED"):
            verdict_result.reasons.append(
                "No hash supplied: path match only, content not checked"
            )
        if short_name:
            _short_caps(verdict_result, findings)
        # A shadow copy or an admin share is not the live path: judged as given, and said so
        origin = _origin_reason(path)
        if origin:
            verdict_result.reasons.append(origin)
        if normalize_path(path) != normalized_path:
            verdict_result.reasons.append(
                "Sysnative is a WOW64 path alias, read as System32; a folder of that"
                " name on a disk image isn't Windows's own"
            )
            # A baseline match read through the alias is at most medium confidence
            expected = str(verdict_result.verdict).startswith("EXPECTED")
            if expected and verdict_result.confidence == "high":
                verdict_result.confidence = "medium"
        # An os_version that names no baseline build filters nothing: a match is at
        # most medium confidence, and says which baseline builds it came from
        if no_build and str(verdict_result.verdict).startswith("EXPECTED"):
            if verdict_result.confidence == "high":
                verdict_result.confidence = "medium"
            builds = self.known_good_db.builds_with_file_in(filename, dir_path)
            verdict_result.reasons.append(_host_build_reason(builds))
        result = {
            "verdict": str(verdict_result.verdict),
            "reasons": verdict_result.reasons,
            "confidence": verdict_result.confidence,
            "hash_compared": hash_compared,
            "path_in_baseline": path_in_baseline,
            "filename_in_baseline": filename_in_baseline,
            "is_system_path": sys_path,
        }

        if findings:
            result["findings"] = findings

        if lolbin_info:
            result["is_lolbin"] = True
            result["lolbin_functions"] = lolbin_info.get("functions", [])

        return result

    async def _check_process_tree(
        self,
        process_name: str,
        parent_name: str,
        path: str | None = None,
        user: str | None = None,
    ) -> dict[str, Any]:
        """
        Validate process parent-child relationship.

        Uses three complementary approaches:
        1. Never-spawns (never_spawns_children): For injection targets like
           lsass.exe, dwm.exe, audiodg.exe - if these spawn ANY child process,
           it's critical and indicates process injection.
        2. Blacklist (suspicious_parents): For shells (cmd, powershell, pwsh),
           flags known-bad parents like Office apps, browsers, DCOM objects.
           80 suspicious parents total across 12 categories.
        3. Whitelist (valid_parents): For system processes like svchost.exe,
           flags if parent is NOT in the expected list.

        Args:
            process_name: Child process name (e.g., 'cmd.exe')
            parent_name: Parent process name (e.g., 'winword.exe')
            path: Optional executable path for validation
            user: Optional user context (SYSTEM vs user)

        Returns:
            Dict with verdict, findings, and confidence level.
            Finding types: 'injection_detected' (critical), 'suspicious_parent'
            (critical), or 'unexpected_parent' (high).
        """
        # Defense in depth: validate inputs
        _validate_input_length(
            process_name, self.config.max_path_length, "process_name"
        )
        _validate_input_length(parent_name, self.config.max_path_length, "parent_name")
        _validate_input_length(path, self.config.max_path_length, "path")
        _validate_input_length(user, self.config.max_service_name_length, "user")

        # Rules are keyed on file names; a full path given for either is still
        # checked against that process's expected paths.
        raw_process, raw_parent = process_name, parent_name
        process_name = extract_filename(process_name) or process_name
        parent_name = extract_filename(parent_name) or parent_name
        if not path and _is_path(raw_process):
            path = raw_process
        findings = []

        # Analyze process name for suspicious patterns (double extensions, entropy, etc.)
        filename_analysis = analyze_filename(process_name)
        findings.extend(filename_analysis.get("findings", []))

        # Check for process name spoofing (Unicode evasion, typosquatting)
        protected_names = self.context_db.get_protected_process_names()
        spoofing = check_process_name_spoofing(process_name, protected_names)
        findings.extend(spoofing)

        # Check if PARENT is a process that should NEVER spawn children (injection detection)
        parent_info = self.context_db.get_expected_process(parent_name)
        parent_path_valid = None
        # short_name: an 8.3 folder that could be the expected path;
        # certain: a path finding about a path without one (the cap can't apply)
        short_name = certain = False
        if _is_path(raw_parent) and parent_info and parent_info.get("valid_paths"):
            parent_path_valid = _path_matches(raw_parent, parent_info["valid_paths"])
            if not parent_path_valid:
                short_name = _short_could_be(raw_parent, parent_info["valid_paths"])
                certain = not short_name
                findings.append(
                    {
                        "type": "unexpected_parent_path",
                        "severity": "high",
                        "expected": parent_info["valid_paths"],
                        "actual": raw_parent,
                        "description": f"Parent {parent_name} is not at an expected path",
                    }
                )
        if parent_info and parent_info.get("never_spawns_children"):
            findings.append(
                {
                    "type": "injection_detected",
                    "severity": "critical",
                    "parent": parent_name,
                    "child": process_name,
                    "description": f"CRITICAL: {parent_name} should NEVER spawn child processes. "
                    f"This indicates process injection (e.g., credential theft, implant).",
                }
            )

        # Get expected process info
        proc_info = self.context_db.get_expected_process(process_name)

        if not proc_info:
            # Process not in expectations database
            verdict_result = calculate_process_verdict(
                process_known=False,
                parent_valid=True,
                path_valid=None,
                user_valid=None,
                findings=findings,
            )
            if short_name:
                _short_caps(verdict_result, findings)

            return {
                "verdict": str(verdict_result.verdict),
                "reasons": verdict_result.reasons,
                "confidence": verdict_result.confidence,
                "in_expectations_db": False,
                "findings": findings,
            }

        # Check for suspicious parents (blacklist approach)
        suspicious_parents = proc_info.get("suspicious_parents", [])
        parent_is_suspicious = False
        if suspicious_parents:
            parent_is_suspicious = parent_name.lower() in [
                p.lower() for p in suspicious_parents
            ]
            if parent_is_suspicious:
                desc = f"Suspicious parent process: {parent_name} spawning {process_name} is a common attack pattern"
                context = SUSPICIOUS_PARENT_CONTEXT.get(parent_name.lower(), "")
                if context:
                    desc += f". {context}"
                findings.append(
                    {
                        "type": "suspicious_parent",
                        "severity": "critical",
                        "parent": parent_name,
                        "description": desc,
                    }
                )

        # Validate parent against whitelist (if defined)
        valid_parents = proc_info.get("valid_parents") or []
        parent_valid = None  # not checked: no allow-list for this process
        if valid_parents:
            parent_valid = parent_name.lower() in [p.lower() for p in valid_parents]
            if not parent_valid:
                findings.append(
                    {
                        "type": "unexpected_parent",
                        "severity": "high",
                        "expected": valid_parents,
                        "actual": parent_name,
                        "description": f"Unexpected parent: expected {valid_parents}, got {parent_name}",
                    }
                )

        # Validate path if provided
        path_valid = None
        if path and _has_directory(path):  # a bare name doesn't say where the file is
            valid_paths = proc_info.get("valid_paths", [])
            if valid_paths:
                path_valid = _path_matches(path, valid_paths)
                if not path_valid:
                    short = _short_could_be(path, valid_paths)
                    short_name, certain = short_name or short, certain or not short
                    findings.append(
                        {
                            "type": "unexpected_path",
                            "severity": "high",
                            "expected": valid_paths,
                            "actual": path,
                            "description": "Unexpected executable path",
                        }
                    )

        # Validate user if provided
        user_valid, not_judged = None, ""
        if user:
            user_type = proc_info.get("user_type")
            user_valid, not_judged = _user_valid(user, proc_info)

            if user_valid is False:
                findings.append(
                    {
                        "type": "unexpected_user",
                        "severity": "medium",
                        "expected_type": user_type,
                        "actual": user,
                        "description": f"Unexpected user context: expected {user_type}",
                    }
                )

        # Calculate verdict
        verdict_result = calculate_process_verdict(
            process_known=True,
            parent_valid=False
            if parent_is_suspicious or parent_path_valid is False
            else parent_valid,
            path_valid=path_valid,
            user_valid=user_valid,
            findings=findings,
        )
        if not_judged:
            verdict_result.reasons.append(not_judged)
            if str(verdict_result.verdict) == "EXPECTED":
                verdict_result.confidence = "medium"  # the account wasn't checked
        if short_name:
            _short_caps(verdict_result, findings, certain)
        if not_judged and short_name and not certain and _path_only(findings):
            verdict_result.confidence = "low"  # nothing checked supports the verdict

        result = {
            "verdict": str(verdict_result.verdict),
            "reasons": verdict_result.reasons,
            "confidence": verdict_result.confidence,
            "in_expectations_db": True,
            "findings": findings,
        }

        if valid_parents:
            result["expected_parents"] = valid_parents
        if suspicious_parents:
            result["suspicious_parents"] = suspicious_parents
        if user:
            result["user_context"] = {
                "user": user,
                "expected_type": proc_info.get("user_type", "ANY"),
                "user_valid": user_valid,
            }

        return result

    async def _check_service(
        self,
        service_name: str,
        binary_path: str | None = None,
        os_version: str | None = None,
    ) -> dict[str, Any]:
        """Check if a service exists in the baseline."""
        # Defense in depth: validate inputs
        _validate_input_length(
            service_name, self.config.max_service_name_length, "service_name"
        )
        _validate_input_length(binary_path, self.config.max_path_length, "binary_path")
        _validate_input_length(
            os_version, self.config.max_service_name_length, "os_version"
        )

        # Lookup returns list (every build when os_version is not given)
        baseline_matches = self.known_good_db.lookup_service(service_name, os_version)
        in_baseline = len(baseline_matches) > 0

        # Analyze binary path if provided
        binary_findings = []
        binary_path_matches = None

        not_compared = "no binary_path supplied"
        base = ""
        if binary_path and in_baseline:
            baseline_binary = baseline_matches[0].get("binary_path_pattern")
            given, base = (
                parse_service_binary_path(binary_path),
                parse_service_binary_path(baseline_binary or ""),
            )
            if not base:
                not_compared = "the baseline has no executable for this service"
            elif given.startswith(("\\driver\\", "\\filesystem\\")):
                not_compared = "the value given is a driver object, not a file"
            elif given == base or (
                extract_filename(given) == extract_filename(base)
                and self.known_good_db.normalized_path_exists(given)
            ):
                binary_path_matches = True
            elif extract_filename(given) == extract_filename(base):
                if extract_filename(given) in _MASQUERADE_TARGETS:
                    binary_path_matches = False  # a default name moved out: masquerade
                else:
                    not_compared = "the executable has the default file name but is not at a default Windows path"
            elif given.endswith(".sys") and self.known_good_db.normalized_path_exists(
                given
            ):
                not_compared = "the executable is a default Windows driver file, not the one the baseline stores for this service"
            else:
                binary_path_matches = False

            # Analyze binary filename
            binary_filename = extract_filename(binary_path)
            analysis = analyze_filename(binary_filename)
            binary_findings = analysis.get("findings", [])

        # Calculate verdict
        verdict_result = calculate_service_verdict(
            service_in_baseline=in_baseline,
            binary_path_matches=binary_path_matches,
            binary_findings=binary_findings,
            not_compared=not_compared,
            baseline_executable=base if binary_path and in_baseline else "",
        )

        result = {
            "verdict": str(verdict_result.verdict),
            "reasons": verdict_result.reasons,
            "confidence": verdict_result.confidence,
            "in_baseline": in_baseline,
        }

        if in_baseline:
            result["baseline_info"] = {
                "display_name": baseline_matches[0].get("display_name"),
                "os_versions": baseline_matches[0].get("os_versions", []),
            }

        return result

    async def _check_scheduled_task(
        self, task_path: str, os_version: str | None = None
    ) -> dict[str, Any]:
        """Check if a scheduled task exists in baseline."""
        # Defense in depth: validate inputs
        _validate_input_length(task_path, self.config.max_task_path_length, "task_path")
        _validate_input_length(
            os_version, self.config.max_service_name_length, "os_version"
        )

        # OS version is required for accurate results
        if not os_version:
            return {
                "error": "os_version is required",
                "message": "Scheduled task baselines vary between Windows versions. Legacy tasks may not exist on modern Windows. Please provide the target OS version (e.g., W11_22H2, W10_21H2).",
                "verdict": None,
                "lookup_performed": False,
            }

        # Lookup returns list
        baseline_matches = self.known_good_db.lookup_task(task_path, os_version)
        in_baseline = len(baseline_matches) > 0

        if in_baseline:
            return {
                "verdict": "EXPECTED",
                "reasons": [
                    "Task path is a default Windows task; its action (command and arguments) is not in the baseline and was not checked"
                ],
                "confidence": "high",
                "in_baseline": True,
                "task_name": baseline_matches[0].get("task_name"),
                "os_versions": baseline_matches[0].get("os_versions", []),
            }

        # Check for suspicious locations
        findings = []
        task_lower = task_path.lower()
        if any(
            x in task_lower
            for x in ["\\temp\\", "\\tmp\\", "\\appdata\\", "\\public\\"]
        ):
            findings.append(
                {
                    "type": "suspicious_location",
                    "severity": "high",
                    "description": "Task in user-writable location",
                }
            )

        if findings:
            return {
                "verdict": "SUSPICIOUS",
                "reasons": ["Task in suspicious location"],
                "confidence": "medium",
                "in_baseline": False,
                "findings": findings,
            }

        return {
            "verdict": "UNKNOWN",
            "reasons": ["Task not in baseline (neutral - may be third-party software)"],
            "confidence": "low",
            "in_baseline": False,
        }

    async def _check_autorun(
        self,
        key_path: str,
        value_name: str | None = None,
        os_version: str | None = None,
    ) -> dict[str, Any]:
        """Check if an autorun entry exists in baseline."""
        # Defense in depth: validate inputs
        _validate_input_length(key_path, self.config.max_key_path_length, "key_path")
        _validate_input_length(
            value_name, self.config.max_service_name_length, "value_name"
        )
        _validate_input_length(
            os_version, self.config.max_service_name_length, "os_version"
        )

        # OS version is required for accurate results
        if not os_version:
            return {
                "error": "os_version is required",
                "message": "Autorun baselines vary between Windows versions. Please provide the target OS version (e.g., W11_22H2, W10_21H2).",
                "verdict": None,
                "lookup_performed": False,
            }

        # Lookup returns list
        baseline_matches = self.known_good_db.lookup_autorun(key_path, value_name)

        # Apply OS version filter
        baseline_matches = [
            m
            for m in baseline_matches
            if any(os_version.lower() in ov.lower() for ov in m.get("os_versions", []))
        ]

        in_baseline = len(baseline_matches) > 0

        if in_baseline:
            return {
                "verdict": "EXPECTED",
                "reasons": [
                    (
                        "Key and value name match a default Windows autorun; the value data (what it runs) was not compared"
                        if value_name
                        else "Key path matches a default Windows autorun key; no value was checked"
                    )
                ],
                "confidence": "high",
                "in_baseline": True,
                "hive": baseline_matches[0].get("hive"),
                "os_versions": baseline_matches[0].get("os_versions", []),
            }

        # Check for high-risk persistence locations
        findings = []
        key_lower = key_path.lower()
        high_risk = ["currentversion\\run", "currentversion\\runonce", "winlogon"]
        if any(k in key_lower for k in high_risk):
            findings.append(
                {
                    "type": "high_risk_location",
                    "severity": "medium",
                    "description": "Common persistence registry location",
                }
            )

        if findings:
            return {
                "verdict": "SUSPICIOUS",
                "reasons": ["High-risk persistence location, not in baseline"],
                "confidence": "medium",
                "in_baseline": False,
                "findings": findings,
            }

        return {
            "verdict": "UNKNOWN",
            "reasons": [
                "Autorun not in baseline (neutral - may be legitimate software)"
            ],
            "confidence": "low",
            "in_baseline": False,
        }

    async def _check_registry(
        self,
        key_path: str,
        value_name: str | None = None,
        hive: str | None = None,
        os_version: str | None = None,
    ) -> dict[str, Any]:
        """Check registry key/value against full registry baseline.

        Requires the optional known_good_registry.db (12GB).
        For persistence checks (Run keys, etc.), use check_autorun instead.
        """
        # Check if registry database is available
        if self.registry_db is None or not self.registry_db.is_available():
            return {
                "error": "Registry database not available",
                "message": "The optional known_good_registry.db is not installed. See SETUP.md for installation instructions.",
                "verdict": None,
                "lookup_performed": False,
            }

        # Defense in depth: validate inputs
        _validate_input_length(key_path, self.config.max_key_path_length, "key_path")

        # Perform lookup
        if value_name:
            # Looking for specific value
            matches = self.registry_db.lookup_value(
                key_path, value_name, hive, os_version
            )
        else:
            # Looking for key (any values)
            matches = self.registry_db.lookup_key(key_path, hive, os_version)

        in_baseline = len(matches) > 0

        if in_baseline:
            # Collect unique OS versions and value info
            all_os_versions = set()
            values_found = []
            for m in matches:
                all_os_versions.update(m.get("os_versions", []))
                if m.get("value_name"):
                    values_found.append(
                        {
                            "name": m["value_name"],
                            "type": m.get("value_type"),
                            "hive": m.get("hive"),
                        }
                    )

            result = {
                "verdict": "EXPECTED",
                "reasons": ["Registry entry found in Windows baseline"],
                "confidence": "high",
                "in_baseline": True,
                "os_versions": sorted(list(all_os_versions))[
                    :10
                ],  # Limit for readability
                "os_version_count": len(all_os_versions),
                "match_count": len(matches),
            }

            if values_found:
                result["values"] = values_found[:10]  # Limit for readability
                result["value_count"] = len(values_found)

            return result

        return {
            "verdict": "UNKNOWN",
            "reasons": [
                "Registry entry not in baseline (neutral - may be legitimate software)"
            ],
            "confidence": "low",
            "in_baseline": False,
        }

    async def _check_hash(self, hash_value: str) -> dict[str, Any]:
        """Check hash against vulnerable driver database (offline only).

        For threat intelligence lookups, use lookup_ioc (threat intel) separately.
        """
        # Defense in depth: validate inputs
        _validate_input_length(hash_value, self.config.max_hash_length, "hash")

        if not validate_hash(hash_value):
            return {"error": "Invalid hash format", "verdict": "ERROR"}

        hash_normalized = normalize_hash(hash_value)
        algorithm = detect_hash_algorithm(hash_normalized)

        # Check vulnerable drivers (local database)
        driver_info = None
        is_vulnerable = False
        if algorithm:
            driver_info = self.context_db.check_vulnerable_driver(
                hash_normalized, algorithm
            )
            is_vulnerable = driver_info is not None

        # Calculate verdict
        verdict_result = calculate_hash_verdict(
            is_vulnerable_driver=is_vulnerable, driver_info=driver_info
        )

        result = {
            "verdict": str(verdict_result.verdict),
            "reasons": verdict_result.reasons,
            "confidence": verdict_result.confidence,
            "hash": hash_normalized,
            "algorithm": algorithm,
        }

        if driver_info:
            result["vulnerable_driver"] = driver_info

        return result

    async def _analyze_filename(self, filename: str) -> dict[str, Any]:
        """Analyze a filename for suspicious characteristics."""
        # Defense in depth: validate inputs
        _validate_input_length(filename, self.config.max_path_length, "filename")

        analysis = analyze_filename(filename)

        # Check against known tool patterns
        tool_match = self.context_db.check_suspicious_filename(filename)
        if tool_match:
            analysis["known_tool_match"] = {
                "tool_name": tool_match.get("tool_name"),
                "category": tool_match.get("category"),
                "risk_level": tool_match.get("risk_level"),
            }
            analysis["is_suspicious"] = True

        # Check for process spoofing
        protected_names = self.context_db.get_protected_process_names()
        spoofing = check_process_name_spoofing(filename, protected_names)
        if spoofing:
            analysis["findings"].extend(spoofing)
            analysis["is_suspicious"] = True

        return analysis

    async def _check_lolbin(self, filename: str) -> dict[str, Any]:
        """Check if a filename is a known LOLBin."""
        # Defense in depth: validate inputs
        _validate_input_length(filename, self.config.max_path_length, "filename")

        lolbin_info = self.context_db.check_lolbin(filename)

        if lolbin_info:
            return {
                "is_lolbin": True,
                "name": lolbin_info.get("name"),
                "description": lolbin_info.get("description"),
                "functions": lolbin_info.get("functions", []),
                "mitre_techniques": lolbin_info.get("mitre_techniques", []),
                "detection": lolbin_info.get("detection"),
            }

        return {"is_lolbin": False}

    async def _check_hijackable_dll(self, dll_name: str) -> dict[str, Any]:
        """Check if a DLL is vulnerable to hijacking attacks."""
        # Defense in depth: validate inputs
        _validate_input_length(dll_name, self.config.max_path_length, "dll_name")

        scenarios = self.context_db.check_hijackable_dll(dll_name)

        if not scenarios:
            return {"is_hijackable": False, "verdict": "UNKNOWN"}

        # Group by hijack type
        by_type = {}
        for scenario in scenarios:
            hijack_type = scenario.get("hijack_type", "unknown")
            if hijack_type not in by_type:
                by_type[hijack_type] = []
            by_type[hijack_type].append(
                {
                    "vulnerable_exe": scenario.get("vulnerable_exe"),
                    "vulnerable_exe_path": scenario.get("vulnerable_exe_path"),
                }
            )

        return {
            "is_hijackable": True,
            "verdict": "EXPECTED_LOLBIN",
            "total_scenarios": len(scenarios),
            "hijack_types": list(by_type.keys()),
            "scenarios_by_type": by_type,
            "mitre_technique": "T1574.001",
        }

    async def _check_pipe(self, pipe_name: str) -> dict[str, Any]:
        """Check if a named pipe is suspicious or known Windows pipe."""
        # Defense in depth: validate inputs
        _validate_input_length(pipe_name, self.config.max_pipe_name_length, "pipe_name")
        pipe_name = _bare_pipe_name(pipe_name)

        # Check for suspicious C2 pipes
        suspicious = self.context_db.check_suspicious_pipe(pipe_name)
        if suspicious:
            return {
                "verdict": "SUSPICIOUS",
                "is_suspicious": True,
                "tool_name": suspicious.get("tool_name"),
                "malware_family": suspicious.get("malware_family"),
                "description": suspicious.get("description"),
            }

        # Check if it's a known Windows pipe
        windows_pipe = self.context_db.check_windows_pipe(pipe_name)
        if windows_pipe:
            return {
                "verdict": "EXPECTED",
                "reasons": [
                    "Name matches a default Windows pipe; the process serving it was not checked"
                ],
                "is_windows_pipe": True,
                "protocol": windows_pipe.get("protocol"),
                "service_name": windows_pipe.get("service_name"),
            }

        return {
            "verdict": "UNKNOWN",
            "is_suspicious": False,
            "is_windows_pipe": False,
        }

    def _db_version(self) -> str:
        """The installed DB build, from the sources rows each build writes."""
        parts = []
        dbs = [("known_good.db", self.known_good_db), ("context.db", self.context_db)]
        if self.registry_db is not None and self.registry_db.is_available():
            dbs.append(("known_good_registry.db", self.registry_db))
        for label, db in dbs:
            try:
                rows = build_rows(db.connect())
            except sqlite3.Error:
                rows = []
            built = [
                f"{name} commit {commit}" if commit else f"{name} synced {synced}"
                for name, commit, synced, _ in rows
                if commit or synced
            ]
            parts.append(f"{label}: {', '.join(built) or 'no build recorded'}")
        return "; ".join(parts)

    async def _get_db_stats(self) -> dict[str, Any]:
        """Get database statistics."""
        known_good_stats = self.known_good_db.get_stats()
        context_stats = self.context_db.get_stats()

        result = {
            "db_version": self._db_version(),
            "known_good_db": known_good_stats,
            "context_db": context_stats,
            "note": "For threat intelligence, use lookup_ioc (threat intel) separately",
        }

        # Add registry stats if available
        if self.registry_db and self.registry_db.is_available():
            result["registry_db"] = self.registry_db.get_stats()
        else:
            result["registry_db"] = {
                "available": False,
                "note": "Optional 12GB database not installed",
            }

        return result

    async def _get_health(self) -> dict[str, Any]:
        """Get server health status.

        Returns comprehensive health information including:
        - Server uptime
        - Database connectivity status
        - Cache statistics
        - Configuration summary
        """
        uptime_seconds = time.time() - self._start_time

        # Check database connectivity
        db_status = {"known_good": "unknown", "context": "unknown"}
        try:
            self.known_good_db.probe()
            db_status["known_good"] = "healthy"
        except Exception as e:
            logger.error(f"known_good health check failed: {e}")
            db_status["known_good"] = f"error: {type(e).__name__}"

        try:
            self.context_db.probe()
            db_status["context"] = "healthy"
        except Exception as e:
            logger.error(f"context health check failed: {e}")
            db_status["context"] = f"error: {type(e).__name__}"

        # Get cache statistics
        cache_stats = {
            "known_good_db": self.known_good_db.get_cache_stats(),
            "context_db": self.context_db.get_cache_stats(),
        }

        return {
            "status": "healthy"
            if all(v == "healthy" for v in db_status.values())
            else "degraded",
            "uptime_seconds": round(uptime_seconds, 2),
            "databases": db_status,
            "db_version": self._db_version(),
            "cache": cache_stats,
            "config": {
                "cache_size": self.config.cache_size,
                "log_level": self.config.log_level,
            },
        }

    async def run(self) -> None:
        """Run the MCP server using stdio transport.

        Starts the server and begins accepting MCP protocol messages over
        stdin/stdout. This method blocks until the server is stopped.

        The server handles tool calls from MCP clients, routing them to the
        appropriate handler methods registered during initialization.

        Raises:
            Exception: If the server encounters an unrecoverable error.
        """
        from mcp.server.stdio import stdio_server

        async with stdio_server() as (read_stream, write_stream):
            await self.server.run(
                read_stream, write_stream, self.server.create_initialization_options()
            )


def main() -> None:
    """Entry point for the forensic triage MCP server.

    Initializes configuration from environment variables, sets up logging,
    creates the server instance, and runs the async event loop.

    Configuration is loaded via get_config() which reads WT_* environment
    variables. See config.py for available settings.

    Exit codes:
        0: Normal shutdown
        1: Configuration error (invalid WT_* variables)
        1: Database error (missing or invalid database files)
        1: Unexpected server error

    Environment Variables:
        WT_DATA_DIR: Base directory for databases (default: ./data)
        WT_KNOWN_GOOD_DB: Path to baseline database
        WT_CONTEXT_DB: Path to context database
        WT_LOG_LEVEL: Logging level (DEBUG, INFO, WARNING, ERROR, CRITICAL)
        WT_CACHE_SIZE: LRU cache size for lookups (default: 10000)
    """
    import asyncio

    # Load configuration from environment
    try:
        config = get_config()
    except ConfigurationError as e:
        logging.error(f"Configuration error: {e}")
        raise SystemExit(1) from e

    # Configure logging
    log_level = getattr(logging, config.log_level.upper(), logging.INFO)
    setup_logging("windows-triage-mcp", level=log_level)

    logger.info("Starting windows-triage-mcp server")
    logger.info(f"  cache_size: {config.cache_size}")
    logger.info(f"  known_good_db: {config.known_good_db}")
    logger.info(f"  context_db: {config.context_db}")

    try:
        server = WindowsTriageServer(config=config)
        atexit.register(server.close_databases)
        asyncio.run(server.run())
    except DatabaseError as e:
        logger.error(f"Database error: {e}")
        raise SystemExit(1) from e
    except Exception as e:
        logger.exception(f"Server failed: {e}")
        raise SystemExit(1) from e


if __name__ == "__main__":
    main()
