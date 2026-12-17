"""MCP server for SIFT workstation forensic tool execution."""

from __future__ import annotations

import functools
import logging
import os
import stat
import time

from mcp.server.fastmcp import FastMCP
from sift_common import offload, show_tool_replies
from sift_common.audit import AuditOutcome
from sift_common.instructions import SIFT_MCP as _INSTRUCTIONS
from sift_common.oplog import log_lookup

from sift_mcp.audit import AuditWriter
from sift_mcp.exceptions import (
    ExecutionTimeoutError,
    NotStartedError,
    OutputShapeError,
    SiftError,
)
from sift_mcp.response import build_response
from sift_mcp.runs import POLL_CAP, PREPARING, Runs, Start, front_wait, run_end

logger = logging.getLogger(__name__)

# The least time a caseless run launches with (s): less is not a run's time,
# so it never launches and says nothing ran. Kept small: a call's stop can be
# under 1 s away when its run is ready, and that run still runs.
MIN_RUN = 0.25


class _NotLaunched(Exception):
    """A caseless run's command never launched: its preparation ran past its
    stop, or left it less than MIN_RUN, or its call answered first."""


# Event IDs that indicate Security log context
_SECURITY_EVENT_IDS = frozenset(
    {"4624", "4625", "4634", "4648", "4672", "4688", "4720", "4732"}
)

# Filename keywords → artifact context for FK filtering
# Note: "operational" is NOT included — it's a generic channel suffix
# (TaskScheduler%4Operational, TerminalServices%4Operational, etc.)
_FILENAME_ARTIFACT_MAP = {
    "security": "event_logs_security",
    "system": "event_logs_system",
    "sysmon": "event_logs_sysmon",
    "powershell": "event_logs_powershell",
}


def _detect_artifact_context(command: list[str]) -> str | None:
    """Detect artifact context from command for FK advisory filtering.

    Returns an artifact name (e.g., "event_logs_security") to filter
    FK advisories, or None for no filtering (include all).
    """
    for i, token in enumerate(command):
        # Match --inc 4624, --inc 4624,4625, or --inc=4624
        value = None
        if token.startswith("--inc="):
            value = token.split("=", 1)[1]
        elif token == "--inc" and i + 1 < len(command):
            value = command[i + 1]
        if value:
            ids = set(value.replace(",", " ").split())
            if ids & _SECURITY_EVENT_IDS:
                return "event_logs_security"

    for token in command:
        if token.startswith("-"):
            continue
        basename = token.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
        for keyword, artifact in _FILENAME_ARTIFACT_MAP.items():
            if keyword in basename:
                return artifact

    return None


def _share_readable(folder: str) -> list[dict]:
    """Give the group read to what a run wrote in its own folder, and search
    to its folders, so the share can read it: tools write some outputs 0600 or
    inside 0700 folders (a dump through mkstemp, an archive's restored modes).
    Never other users, never through a link, and only what this user owns.
    A file with another name (a hard link, which may be outside the folder)
    shares its mode with it: it is left as written and returned, to be named
    in the run's record."""
    uid = os.geteuid()
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    not_shared: list[dict] = []
    for root, dirs, files in os.walk(folder):  # never into a linked folder
        names = [root] if root == folder else []
        names += [os.path.join(root, n) for n in dirs + files]
        for path in names:
            try:
                fd = os.open(path, flags)
            except OSError:  # a link, or what can't be opened
                continue
            try:
                st = os.fstat(fd)
                if st.st_uid != uid:
                    continue
                if stat.S_ISDIR(st.st_mode):
                    add = 0o050
                elif stat.S_ISREG(st.st_mode):
                    add = 0o040
                else:
                    continue
                if st.st_mode & add == add:
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_nlink > 1:
                    not_shared.append(
                        {"path": path, "reason": "a hard link: its mode is left"}
                    )
                    continue
                os.fchmod(fd, stat.S_IMODE(st.st_mode) | add)
            except OSError:
                pass
            finally:
                os.close(fd)
    return not_shared


def _under(path: str, folder: str) -> bool:
    real, top = os.path.realpath(path), os.path.realpath(folder)
    return real == top or real.startswith(top + os.sep)


def create_server() -> FastMCP:
    """Create and configure the sift MCP server with core tools."""
    server = FastMCP("sift-mcp", instructions=_INSTRUCTIONS)
    audit = AuditWriter(mcp_name="sift-mcp")
    # runs, and the version probes check_tools starts, one at a time
    runs = Runs()

    def not_started_line(
        params, run_id, res, waited, reason="waited", holder=None
    ) -> dict:
        """The one line a run_command that did not start writes (none with no
        case), and what its reply says of it: the line's id or why none.
        ``holder``: the run it waited on, when that isn't the lock's holder
        now (a run that holds the lock itself); none is left out."""
        holder = runs.holder if holder is None else holder
        line = audit.record(
            tool="run_command",
            params=params,
            result_summary={
                "not_started": True,
                "waited_s": waited,
                **({"holder": holder} if holder else {}),
                **({"reason": reason} if reason != "waited" else {}),
            },
            audit_id=run_id,
            case_dir=res,
        )
        said = {"audit_id": line.audit_id} if line.audit_id else {}
        return line.note(said, ran=False)

    def not_run(params, run_id, res, waited, reason="waited", holder=None):
        """A caseless run_command that did not start: its line, and the error
        its call answers with."""
        said = not_started_line(params, run_id, res, waited, reason, holder)
        text = runs.not_started("run_command", waited, reason, caseless=True)
        return runs.error(text + "".join(f" {k}: {v}." for k, v in said.items()))

    # --- Discovery ---

    @server.tool()
    @offload
    def list_available_tools(category: str = "") -> dict:
        """List forensic tools available on this SIFT workstation, with availability status."""
        from sift_mcp.tools.discovery import list_available_tools as _list

        log_lookup("sift-mcp", "list_available_tools", {"category": category})

        tools = _list(category=category or None)
        return {"tools": tools, "count": len(tools)}

    @server.tool()
    @offload
    def get_tool_help(tool_name: str, subcommand: str = "") -> dict:
        """The installed tool's version, its own help, and the tested recipes
        for that version, with caveats. Call it before building the tool's
        command line.

        Args:
            tool_name: The catalog tool (e.g., "hayabusa", "fls", "plaso").
            subcommand: A subcommand whose help to show (e.g., "csv-timeline").
        """
        from sift_mcp.tools.discovery import get_tool_help as _help

        result = _help(tool_name, subcommand)
        # what was asked and what was found; the help text itself isn't logged
        summary = {
            k: result[k]
            for k in (
                "name",
                "installed_version",
                "resolved_path",
                "version_output",
                "help_exit_code",
                "help_cut",
                "error",
            )  # fmt: skip
            if k in result
        }
        if "help" in result:
            summary["help_bytes"] = len(result["help"].encode())
        params = {
            "tool_name": tool_name,
            **({"subcommand": subcommand} if subcommand else {}),
        }
        outcome = audit.record(
            tool="get_tool_help", params=params, result_summary=summary
        )
        outcome.note(result)
        return result

    @server.tool()
    async def check_tools(tool_names: list[str] | None = None) -> dict:
        """Check which tools are installed and available on this system."""
        from sift_mcp.tools.discovery import check_tools as _check

        def check():
            # a list isn't a scalar argument: logged with none
            log_lookup("sift-mcp", "check_tools", {"tool_names": tool_names})
            return _check(tool_names=tool_names)

        ran, result = await runs.bounded("check_tools", check)
        if ran:
            return result
        log_lookup(
            "sift-mcp",
            "check_tools",
            {"not_started": True, "waited_s": int(result), "holder": runs.holder},
        )
        return runs.error(runs.not_started("check_tools", int(result)))

    @server.tool()
    @offload
    def suggest_tools(artifact_type: str, question: str = "") -> dict:
        """Suggest tools for analyzing a specific artifact type. Uses forensic-knowledge."""
        from sift_mcp.tools.discovery import suggest_tools as _suggest

        result = _suggest(artifact_type, question)
        outcome = audit.record(
            tool="suggest_tools",
            params={"artifact_type": artifact_type},
            result_summary=result,
        )
        outcome.note(result)
        return result

    # --- Generic Execution ---

    @server.tool()
    async def run_command(
        command: list[str],
        purpose: str,
        timeout: int = 0,
        save_output: bool = False,
        input_files: list[str] | None = None,
        preview_lines: int = 0,
        skip_enrichment: bool = False,
    ) -> dict:
        """Execute a forensic tool on this SIFT workstation.

        Most SIFT-installed tools can be executed including curl, wget, dd,
        fdisk, and python3. An accident guard on the program name refuses
        some programs (its refusal names the program). Names are checked as
        the command or behind sudo, timeout, nice, nohup, stdbuf or time;
        behind those, the program's own option and awk checks run too, and
        options refused for every program (-e) still are, so its own
        allowances (grep -e) are lost. Input paths are resolved through links
        and checked against the protected folders, flag=value values
        included; output paths are held to the case folder (with no case,
        to /tmp or the working folder). Tools in the forensic
        catalog get enriched responses with caveats and corroboration
        suggestions.
        In a case the command runs in its own empty folder,
        extractions/<audit_id>/, so a relative path means a path there.
        Give parallel runs distinct output folders: files new in a folder two
        runs share are recorded as both runs' outputs, and trace as ambiguous.
        rm, shred, unlink and truncate on a path, tee onto one, mv from or
        onto one, cp, install, ln and rsync onto one, rsync --delete into one
        or --remove-source-files from one, zip changing an archive at one, and
        git clean in one are refused when that path resolves to case records,
        audit/, evidence files or a folder that holds them.
        A run still going when this call's wait ends returns {state: running,
        run_id} (or {state: queued, run_id}); collect its result with
        get_sift_run(run_id). Don't start the command again.

        Args:
            command: Command as list of strings (e.g., ["AmcacheParser", "-f", "Amcache.hve", "--csv", "/tmp/out"]).
            purpose: Why this command is being run (audit trail).
            timeout: Override timeout in seconds (0 = default).
            save_output: Save stdout/stderr to files with SHA-256 hashes.
            input_files: Other files the command reads that its arguments
                don't name (a list file, a config). Recorded as declared: what
                you say it read. The files and folders the command names are
                found from the command itself.
            preview_lines: Max lines in inline preview for large outputs
                (0 = default ~10KB budget, max 200). Useful when you need
                more context from a grep or timeline query.
            skip_enrichment: Skip FK caveats/advisories/corroboration on
                repeat calls to the same tool (already in context from
                first call).
        """
        received = time.monotonic()
        # One case per call, resolved as it arrives: the run's id is minted
        # in it, and the run's output and entry are kept in it, whatever case
        # is active when it starts or ends
        res = audit.resolve()
        case_dir = res.path if res.outcome == "case" else ""
        op_id = audit._next_audit_id() if case_dir or res.audit_dir else None
        params = {"command": command, "purpose": purpose}

        body = functools.partial(  # body(run_id, end, gate): the run itself
            run_body, command, purpose, timeout, save_output, input_files,
            preview_lines, skip_enrichment, res,
        )  # fmt: skip

        if not case_dir:  # it answers in this call, or not at all
            bound = front_wait()
            if timeout > bound:
                return runs.error(
                    f"sift-mcp did not run this: timeout {timeout} s is above "
                    f"{bound} s, the longest a caseless run can answer in. "
                    "Activate a case to run longer; long runs are collected "
                    "with get_sift_run."
                )

            answer_by = received + bound  # the whole call, its run's work included
            # the run holding the lock as it comes: the one it waits on, if any
            gate = Start(runs.holder if runs.lock.locked() else "")

            def capped():  # stopped a reserve before its call must answer
                return body(op_id, run_end(answer_by), gate)

            ran, result = await runs.bounded(
                op_id or "a caseless run", capped, until=answer_by
            )
            if ran and result is None:  # not ready by then: it can't be kept
                said = runs.late("run_command", bound, gate.replied(), op_id)
                return runs.error(said)
            if ran:
                return result
            return not_run(params, op_id, res, int(result))
        if runs.full():
            said = not_started_line(params, op_id, res, 0, "queue full")
            text = runs.not_started("run_command", 0, "queue full")
            return {"success": False, "state": "failed", "error": text, **said}

        # the end entry of a body that raised before its command ran, so it
        # didn't run (one that raises after it is ended finished by run_body)
        def failed(job, error) -> bool:  # whether its entry was written
            outcome = audit.record(
                tool="run_command",
                params=params,
                result_summary={"error": error},
                audit_id=job.run_id,
                case_dir=res,
            )
            return outcome.kind == "recorded"

        job = runs.add(op_id, case_dir)
        runs.start(job, lambda job: body(job.run_id), failed)
        return await runs.answer(job, received)

    @server.tool()
    async def get_sift_run(run_id: str, wait: int = int(POLL_CAP)) -> dict:
        """Collect a run_command run that answered with state queued or
        running: its state, or once it ends, run_command's reply with its
        state. Each call waits up to ``wait`` s for it to end: by default the
        most it may, at most 60 s, less when the server's call time limit is
        shorter.

        Args:
            run_id: The run_id the run_command reply gave.
            wait: Seconds to wait for the run to end before answering.
        """
        res = audit.resolve()
        case = res.path if res.outcome == "case" else ""
        # a poll writes no case line (the run's own line is run_command's): a
        # lookup line names the case, once per poll
        log_lookup("sift-mcp", "get_sift_run", {"run_id": run_id, "wait": wait},
                   lambda: case or None, case_read=True)  # fmt: skip
        return await runs.poll(run_id, case, wait)

    def run_body(
        command: list[str],
        purpose: str,
        timeout: int,
        save_output: bool,
        input_files: list[str] | None,
        preview_lines: int,
        skip_enrichment: bool,
        res,
        op_id: str | None,
        end: float | None = None,
        gate: Start | None = None,
    ) -> dict:
        """run_command's run, in a worker thread under the server's lock, in
        the case ``res`` resolved at receipt, with ``op_id`` minted there.
        ``end``: the time.monotonic() it is stopped by, for a run that must
        answer in its call; past it before the start, nothing runs. ``gate``:
        its Start, for a run whose call may answer before it starts."""
        from sift_mcp.catalog import get_tool_def
        from sift_mcp.config import get_config
        from sift_mcp.tools.generic import run_command as _run
        from sift_mcp.tools.generic import within_budget

        start = time.monotonic()
        case_dir = res.path if res.outcome == "case" else ""

        # The inputs are what the command names: each existing file or folder
        # it passes (bare, or as a --flag=value), never an output flag's value
        # and never the caller's list in their place
        from sift_mcp import command_files
        from sift_mcp.security import get_output_flags, validate_input_path

        binary = command[0].split("/")[-1] if command else ""
        td = get_tool_def(binary)

        # Each input with where it is and its hash, with no size cap. A
        # registered file links to the registry by its path and isn't read; any
        # other is hashed in the call up to the inline limit, else in the
        # background (`pending:<job>` until its hash_complete entry); a folder
        # isn't, but an eligible one records its digest (file_place.folder_record).
        # Provenance must never block forensic work
        from sift_common import file_place
        from sift_common.audit import mkdir_in_case

        # In a case the run works in its own folder, named by its audit id and
        # created empty first: what it writes there is its output, not the
        # gateway's. Without a case, or with it gone, it keeps the process's folder
        op_dir = None
        if case_dir and op_id:
            try:
                op_dir = str(mkdir_in_case(case_dir, "extractions", op_id))
            except OSError as e:
                logger.warning("run_command: no op folder in %s: %s", case_dir, e)
        # A relative path in the command is resolved in the run's own folder
        bad: list[str] = []  # the file: URIs it reads that name no file
        # read as the checks read it: dotnet <Tool>.dll as Tool, with Tool's
        # output flags (its .dll is the program, not an input). Named limit: a
        # wrapped run (timeout 5 strings f) is recorded as the wrapper's run
        from sift_mcp.tools.generic import command_as_checked

        checked = command_as_checked(command, op_dir)
        checked_flags = get_output_flags(checked[0].split("/")[-1] if checked else "")
        parsed = command_files.inputs(checked, checked_flags, op_dir, bad)
        # The script python runs stays an input, marked as the program with a
        # copy kept in the run's folder: one with no origin of its own grades
        # by its text there. One that can't be copied isn't marked
        script = command_files.program(command, op_dir)
        real = os.path.realpath(script) if script and op_dir else ""
        kept: dict = {}
        # A run that names no existing input is "none", catalog tool or not:
        # its entry says so and its reply warns (_NO_INPUT_CMDS aside), so a
        # read the parse missed shows at the run, not as a broken chain later
        detection_method = "parsed" if parsed else "none"
        inputs: list[dict] = []
        registered: list[dict] = []
        for fpath in parsed:
            rec, reg = file_place.input_record(case_dir, fpath, "run_command", True)
            inputs.append(rec)
            if reg:
                registered.append(reg)  # {path, sha256}: the registry's
        listed_files, listed_shas = file_place.listed(inputs, registered)
        # A file the caller lists that the command doesn't name: recorded as
        # declared (the AI says the run read it), never as a parsed input
        named = {os.path.realpath(p) for p in parsed}
        missing: list[str] = []
        for f in input_files or []:
            path = command_files.absolute(f, op_dir)
            if os.path.realpath(path) in named:
                continue
            named.add(os.path.realpath(path))
            rec, _ = file_place.input_record(case_dir, path, "run_command", True)
            if "st_dev" not in rec:
                missing.append(f)
            inputs.append({**rec, "found": "declared"})

        # Where the run says it writes outside its own folder (an output
        # flag's value), as it stands before the run: what is new or changed
        # there afterwards is the run's output too
        flagged = [
            w
            for w in command_files.named(checked, checked_flags, op_dir)[1]
            if not (op_dir and _under(w, op_dir))
        ]
        # taken once the command has passed its checks, just before it runs:
        # a refused command (an output of /, say) is never walked or copied
        before: dict = {}
        params = {"command": command, "purpose": purpose}

        def launch(limit: int | float | None) -> int | float | None:
            """Its last work before its command (the look at where it says it
            writes, and the copy of the program it runs), then the time limit
            it launches with: a caseless run's is what is left of its call
            now. One left less than MIN_RUN before its stop, or whose call has
            answered, never launches, and copies nothing."""
            before.update(command_files.files_at(flagged))
            left = None if end is None else end - time.monotonic()
            if left is not None and (
                left < MIN_RUN or (gate is not None and not gate.begin())
            ):
                raise _NotLaunched
            k = real and file_place.keep_program(script, op_dir, validate_input_path)
            if k:  # the file opened for the copy is checked as any input
                kept.update(k)
                for rec in inputs[: len(parsed)]:
                    if os.path.realpath(rec["path"]) == real:
                        rec["program"] = kept
            if left is None:
                return limit
            return min(limit or get_config().default_timeout, left)

        # A mount tool's run: the mounts there are before it, to see what it
        # mounts. An umount's: the mount it removes, read before it runs
        from sift_mcp import mounts

        pre_mounts = mounts.mounted() if mounts.is_mount(command) else None
        # An acquisition tool's run (also behind sudo): its outputs are
        # acquired evidence
        tool_name = mounts.tool_of(command)[0]
        acquired = tool_name if (t := get_tool_def(tool_name)) and t.acquisition else ""
        unmounting = mounts.umount_record(command, op_dir)
        if unmounting:
            # A background hash reading under the mount holds it busy: stop
            # those first, so the unmount isn't refused for this server's sake
            from sift_common import file_identity

            file_identity.stop_jobs_under(unmounting["realpath"])

        # The catalog tool's version and the path that runs, asked now of the
        # binary the command names, which is what runs (never cached: an
        # update shows on the next run)
        from sift_mcp import tool_version

        probed = tool_version.probe(td, binary) if td else {}
        version_keys = {
            "tool_version": probed.get("installed_version"),
            "resolved_path": probed.get("resolved_path"),
        }
        version_summary = {k: v for k, v in version_keys.items() if v}

        # its own timeout, else its catalog tool's (what get_tool_help shows)
        limit = timeout or (td.timeout_seconds if td else None) or None

        def not_launched() -> dict:
            """A caseless run's reply when its command never launched."""
            waited = int(time.monotonic() - start)
            held = gate.held_by if gate is not None else ""
            return not_run(params, op_id, res, waited, PREPARING, held)

        # its checks and inputs took the call's time: it never starts. Its
        # limit, and whether its call has answered, are read at its launch
        if end is not None and end - time.monotonic() < MIN_RUN:
            return not_launched()
        # Once its command has run, the run ran: whatever fails afterwards, it
        # ends finished with its exit code (stopped, if its limit stopped it),
        # and its reply names what failed as a warning
        ran: dict | None = None  # its exec result, once its command has run
        printed: str | None = None  # its stdout as it ran, before any shaping
        ended: AuditOutcome | None = None  # its end entry's, once written or tried
        checked: dict | None = None  # its saved output, checked once for its entry

        def recorded(**entry) -> AuditOutcome:
            """Its end entry; a write that raises may or may not have left it."""
            try:
                return audit.record(**entry)
            except Exception as err:
                logger.error("run_command end entry: %s: %s", type(err).__name__, err)
                return AuditOutcome("write_failed", detail=type(err).__name__)

        def has_run(result: dict) -> None:
            nonlocal ran, printed
            ran, printed = result, result.get("stdout")

        def saved_output(result: dict) -> dict:
            """What a run that ran saved: the file and the hash of the bytes the
            tool wrote. A saved file gone, unreadable or no longer a regular
            file by now is named as such, never given as its output. It is
            checked as opened, never by its path: opened without following a
            link or waiting on a writer, so one that isn't a regular file is
            never read and never blocks the run."""
            out = {
                "output_file": result.get("output_file", ""),
                "output_sha256": result.get("output_sha256", ""),
                "output_sha256_scope": result.get("output_sha256_scope", ""),
                "stdout_bytes": result.get("stdout_total_bytes", 0),
            }
            if out["output_file"]:
                flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
                try:
                    fd = os.open(out["output_file"], flags)
                    try:
                        if not stat.S_ISREG(os.fstat(fd).st_mode):
                            raise OSError("not a regular file")
                    finally:
                        os.close(fd)
                except OSError as err:
                    out["output_file_error"] = (
                        f"its saved output {out['output_file']} can't be read: "
                        f"{err.strerror or err}"
                    )
                    out["output_file"] = ""
            return out

        def end_entry(
            result: dict, out: dict, summary: dict, elapsed: float, extra: dict
        ) -> AuditOutcome:
            """The end entry of a run that ran, however it ended: its exit
            code, what it saved (``saved_output``) and what it read, with ``summary``
            and ``extra``."""
            return recorded(
                tool="run_command",
                audit_id=op_id,
                case_dir=res,
                params=params,
                result_summary={
                    "exit_code": result["exit_code"],
                    **out,
                    **summary,
                    **version_summary,
                },
                elapsed_ms=elapsed * 1000,
                input_files=listed_files or None,
                input_sha256s=listed_shas if listed_files else None,
                input_detection_method=detection_method,
                extra={
                    **({"inputs": inputs} if inputs else {}),
                    **extra,
                    **({"input_registered": registered} if registered else {}),
                }
                or None,
            )

        made: dict = {}  # what a run that ran wrote, listed once

        def files_made(result: dict) -> dict:
            """What a run that ran wrote, listed once, however it then ended:
            its ``outputs`` (every file in its own folder but the saved stdout,
            recorded as output_file, and the program's copy, and every file
            new or changed under an output flag's value), ``unlisted`` (why
            they couldn't be listed) and ``not_shared`` (what its folder's
            sharing left: a hard-linked file). A sharing failure is raised once
            the rest is listed, on the first call only, so the run's reply says
            it ran, then that failure (ran_then); a later call returns the list."""
            if made:
                return made
            made.update(outputs=[], unlisted="", not_shared=[])
            failed: Exception | None = None
            try:
                made["not_shared"] = (_share_readable(op_dir) or []) if op_dir else []
            except Exception as err:  # raised below, once its outputs are listed
                failed = err
            try:
                saved = os.path.realpath(result.get("output_file") or "")
                own = {saved, os.path.realpath(kept["copy"]) if kept else saved}
                listed = [
                    p
                    for p in (command_files.files_at([op_dir]) if op_dir else {})
                    if os.path.realpath(p) not in own
                ]
                # each file once, however its folder was spelled (a/./b, a/b)
                seen = {os.path.realpath(p) for p in listed}
                for p, key in command_files.files_at(flagged).items():
                    real = os.path.realpath(p)
                    if before.get(p) != key and real not in seen:
                        seen.add(real)
                        listed.append(p)
                made["outputs"] = file_place.output_records(
                    case_dir, listed, "run_command"
                )
            except Exception as err:  # it ran: recorded with its exit code regardless
                made["unlisted"] = (
                    f"it ran (exit {result['exit_code']}); its outputs couldn't be "
                    f"listed: {err}"
                )
            if failed is not None:
                raise failed
            return made

        def says_saved(response: dict, out: dict, result: dict) -> None:
            """Its reply's saved output, as its end entry records it. A hash or
            size the run didn't give is None in ``full_output_*``."""
            response["output_sha256"] = out["output_sha256"]
            response["output_sha256_scope"] = out["output_sha256_scope"]
            if out["output_file"]:
                response["full_output_path"] = out["output_file"]
                response["full_output_sha256"] = result.get("output_sha256")
                response["full_output_bytes"] = result.get("stdout_total_bytes")
            if "output_file_error" in out:
                response["output_file_error"] = out["output_file_error"]

        def ran_then(err: Exception) -> dict:
            """The reply of a run that raised after its command ran: finished
            with its exit code, or stopped if its limit stopped it, and what
            failed as a warning, never as its outcome. Output that couldn't be
            shaped replies raw, cut to the byte budget."""
            code = ran["exit_code"]
            stopped = ran.get("stopped") or ("timeout" if timed_out else None)
            unshaped = isinstance(err, OutputShapeError)
            if unshaped:
                said = warning = f"it ran (exit {code}); {err}"
            else:
                said = f"it ran (exit {code}); then an unexpected {type(err).__name__}"
                warning = f"{said}: {err}"
            cause = err.__cause__ if unshaped else err
            logger.error(
                "run_command after its run: %s: %s", type(cause).__name__, cause
            )
            # the one check its entry records, never a second one
            out = checked if checked is not None else saved_output(ran)
            # a kept file that failed to sync or close may not hold what was hashed
            unverified = ran.get("file_unverified")
            write_error = ran.get("write_error")
            # what it wrote, shared and recorded as a finished run's (once). Its
            # reply already says what failed: a sharing failure here (its first
            # listing) is logged, and what was listed is recorded
            try:
                wrote = files_made(ran)
            except Exception as late:
                logger.error("run_command share: %s: %s", type(late).__name__, late)
                wrote = made
            outputs, unlisted = wrote["outputs"], wrote["unlisted"]
            not_shared = wrote["not_shared"]
            outcome = ended or end_entry(  # never a second end entry
                ran,
                out,
                {
                    "warning": warning,
                    **({"write_error": write_error} if write_error else {}),
                    **({"file_unverified": True} if unverified else {}),
                    **({"stopped": stopped} if stopped else {}),
                    **({"error": timed_out} if timed_out else {}),
                    **({"outputs_error": unlisted} if unlisted else {}),
                },
                time.monotonic() - start,
                {
                    **({"outputs": outputs} if outputs else {}),
                    **({"not_shared": not_shared} if not_shared else {}),
                },
            )
            # what it printed, on every reply here, if unshaped or its reply
            # names no saved file to read; cut to the byte budget, it says so,
            # with the bytes the tool wrote as its end entry counts them (never
            # its text re-encoded)
            data: dict | None = None
            if unshaped or not out["output_file"]:
                data = {"stdout": within_budget(printed)}
                # A named limit: the flag compares with what the run kept, not
                # with what it wrote. With SIFT_MAX_OUTPUT set below the byte
                # budget, a reply whose saved file is gone gives only the kept
                # head, which fits the budget, so it has no truncated flag
                # though the tool wrote more (its end entry's stdout_bytes).
                if data["stdout"] != (printed or ""):
                    total = out["stdout_bytes"]
                    data.update(truncated=True, stdout_total_bytes=total)
            try:
                response = build_response(
                    tool_name="run_command",
                    success=not stopped,
                    data=data,
                    audit_id=outcome.audit_id,
                    exit_code=code,
                    error=timed_out or None,
                    stopped=stopped,
                )
            except Exception as late:  # its entry is written: it still ends here
                logger.error(
                    "run_command late reply: %s: %s", type(late).__name__, late
                )
                response = {
                    "success": not stopped,
                    "tool": "run_command",
                    "data": data,
                    "data_provenance": "tool_output_may_contain_untrusted_evidence",
                    "audit_id": outcome.audit_id,
                    "metadata": {"exit_code": code},
                    **({"error": timed_out} if timed_out else {}),
                    **({"stopped": stopped} if stopped else {}),
                }
            says_saved(response, out, ran)
            # no sha256 of the file is claimed for one unreadable by now
            # (says_saved), unverified on disk, or whose write failed
            if unverified or write_error:
                response.pop("full_output_sha256", None)
            if unverified:
                response["file_unverified"] = True
            if write_error:
                response["write_error"] = write_error
            response["warning"] = said
            if timed_out:
                response["timed_out"] = True
            response["outputs"] = outputs  # what it wrote, however it ended
            if unlisted:
                response["outputs_error"] = unlisted
            if not_shared:
                response["not_shared"] = not_shared
            return outcome.note(response)

        # a run stopped at its timeout: its partial output and files are kept
        # and recorded as a finished run's are, with the timeout's text
        timed_out = ""
        try:
            try:
                exec_result = _run(
                    command,
                    purpose=purpose,
                    timeout=limit,
                    save_output=save_output,
                    preview_lines=min(max(preview_lines, 0), 200),
                    op_id=(lambda: op_id) if op_id else None,
                    case_dir=case_dir,
                    cwd=op_dir,
                    before_run=launch,
                    has_run=has_run,
                )
            except _NotLaunched:
                return not_launched()
            except ExecutionTimeoutError as e:
                if e.result is None:
                    raise
                exec_result, timed_out = e.result, str(e)
                if e.shape_error is not None:  # stopped at its timeout, unshaped
                    raise e.shape_error  # noqa: B904 (its cause is the shaping's)
            ran = exec_result
            elapsed = time.monotonic() - start

            # FK tool name for knowledge enrichment (td already resolved above)
            fk_name = td.knowledge_name if td else binary

            # Detect artifact context for FK advisory filtering
            artifact_hint = _detect_artifact_context(command)

            # Use parsed preview for large output, raw result for small
            if exec_result.get("_parsed"):
                resp_data = exec_result["_parsed"]
                resp_format = exec_result["_output_format"]
                # The preview's own flag means "shorter than the output"; the
                # output itself may have been cut at the limit too
                if exec_result.get("truncated"):
                    resp_data["truncated"] = True
            else:
                resp_data = exec_result
                resp_format = exec_result.get("_output_format", "text")

            # its outputs, each hashed, and what wasn't shared (a hard-linked
            # file), named in its record
            wrote = files_made(exec_result)
            outputs, unlisted = wrote["outputs"], wrote["unlisted"]
            not_shared = wrote["not_shared"]
            # a mount is recorded only when the mount tool succeeded (exit 0)
            ok = exec_result["exit_code"] == 0
            # the run completed unless this server stopped it; its exit code is
            # reported, not judged
            stopped = exec_result.get("stopped")
            # a kept file that failed to sync or close may not hold what was hashed
            unverified = exec_result.get("file_unverified")
            covers = (
                "its sha256 is unverified: the file may not hold the bytes it covers"
                if unverified
                else "its sha256 covers those bytes"
            )
            stop_error = timed_out or (
                f"{binary} was stopped by sift-mcp at its output limit "
                f"({exec_result.get('output_limit')} bytes): the exit code is the "
                "stop's, not the tool's"
                if stopped == "output limit"
                else exec_result.get("kill_cause")  # a kill this server didn't send
            )
            if stopped == "disk floor":  # a kept output, cut where it stopped
                stop_error = (
                    f"{binary} was stopped by sift-mcp: free space on its output's "
                    f"filesystem fell below the floor ({exec_result.get('disk_floor')}"
                    " bytes); the kept output is a prefix, and the exit code is the "
                    "stop's"
                )
            elif stopped == "saved limit":
                stop_error = (
                    f"{binary} was stopped by sift-mcp at its saved-output cap: "
                    f"{exec_result.get('stdout_total_bytes')} bytes were kept, the cap "
                    f"is {exec_result.get('saved_limit')} bytes (raise it with "
                    f"SIFT_MAX_SAVED); the kept output is a prefix, {covers}, and the "
                    "exit code is the stop's"
                )
            elif stopped == "write error":
                stop_error = (
                    f"{binary} was stopped by sift-mcp: its output couldn't be "
                    f"written ({exec_result.get('write_error')}); the kept output is "
                    "a prefix, and the exit code is the stop's"
                )
            # its kept output was cut, but the tool ended on its own
            cut = exec_result.get("cut_reason")
            write_error = exec_result.get("write_error")
            if not stopped and cut in ("saved limit", "disk floor", "write error"):
                why = {
                    "saved limit": "at the saved-output cap: "
                    f"{exec_result.get('stdout_total_bytes')} bytes were kept, the "
                    f"cap is {exec_result.get('saved_limit')} bytes (raise it with "
                    "SIFT_MAX_SAVED)",
                    "disk floor": "when free space on its filesystem fell below the "
                    f"floor ({exec_result.get('disk_floor')} bytes)",
                    "write error": f"because it couldn't be written ({write_error})",
                }[cut]
                cut_text = (
                    f"{binary}'s kept output was cut {why}; the kept output is a "
                    f"prefix, {covers}, and {binary} ended on its own: the exit "
                    "code is the tool's"
                )
                stop_error = "; ".join(x for x in (cut_text, stop_error) if x)
            elif unverified and not cut:  # every byte written, only the sync failed
                synced = (
                    f"every byte {binary} wrote was written to its file, but the "
                    f"write to disk wasn't confirmed ({write_error}): output_sha256 "
                    "is the hash of the full stream, not of the file on disk, which "
                    "is unverified"
                )
                if not stopped:
                    synced += (
                        f"; {binary} ended on its own: the exit code is the tool's"
                    )
                stop_error = "; ".join(x for x in (stop_error, synced) if x)
            # a write failure is always named, however the run ended
            if write_error and write_error not in (stop_error or ""):
                stop_error = "; ".join(
                    x for x in (stop_error, f"its file failed: {write_error}") if x
                )
            if unverified and cut and covers not in (stop_error or ""):
                stop_error = "; ".join(x for x in (stop_error, covers) if x)
            # Recorded whatever the exit code: a run that failed part way
            # (one partition mounted, another not; one layer unmounted, one
            # busy) still changed the mounts, and the trace must see it
            mount = None
            if pre_mounts is not None:
                mount = mounts.mount_record(
                    command, pre_mounts, inputs, registered, op_dir
                )
                if mount and not ok and not mount["points"]:
                    mount = None  # failed and mounted nothing
            unmounting = mounts.umount_done(unmounting, ok)

            # Written first, to the call's case, with the id its output's
            # folder is named by; the response carries that id
            out = checked = saved_output(exec_result)
            if "output_file_error" in out and resp_data is exec_result:
                # named only as output_file_error, never as its output
                resp_data = {k: v for k, v in exec_result.items() if k != "output_file"}
            outcome = ended = end_entry(
                exec_result,
                out,
                {
                    "stdout_head": (exec_result.get("stdout") or "")[:500],
                    **(
                        {"held_bytes": exec_result["held_bytes"]}
                        if "held_bytes" in exec_result
                        else {}
                    ),
                    **({"truncated": True} if exec_result.get("truncated") else {}),
                    **(
                        {"recovery_keys_hidden": exec_result["recovery_keys_hidden"]}
                        if exec_result.get("recovery_keys_hidden")
                        else {}
                    ),
                    **({"cut_reason": cut} if cut else {}),
                    **({"write_error": write_error} if write_error else {}),
                    **({"file_unverified": True} if unverified else {}),
                    **({"stopped": stopped} if stopped else {}),
                    **({"error": timed_out} if timed_out else {}),
                    **({"outputs_error": unlisted} if unlisted else {}),
                },
                elapsed,
                {
                    **({"outputs": outputs} if outputs else {}),
                    **({"mount": mount} if mount else {}),
                    **(
                        {"acquisition": True, "acquisition_tool": acquired}
                        if acquired
                        else {}
                    ),
                    **({"umount": unmounting} if unmounting else {}),
                    **({"undecodable": bad} if bad else {}),
                    **({"not_shared": not_shared} if not_shared else {}),
                },
            )
            response = build_response(
                tool_name="run_command",
                success=not stopped,
                data=resp_data,
                audit_id=outcome.audit_id,
                output_format=resp_format,
                elapsed_seconds=elapsed,
                exit_code=exec_result["exit_code"],
                command=command,
                fk_tool_name=fk_name,
                output_files=[out["output_file"]] if out["output_file"] else None,
                extractions=exec_result.get("extractions"),
                skip_enrichment=skip_enrichment,
                artifact_context=artifact_hint,
                error=stop_error,
                stopped=stopped,
                **version_keys,
            )

            says_saved(response, out, exec_result)
            # its output held bytes shown as \udcxx: said once (data holds it)
            if exec_result.get("note") and resp_data is not exec_result:
                response["note"] = exec_result["note"]
            # no sha256 of the file is claimed for one unreadable by now
            # (says_saved), unverified on disk, or whose write failed
            if unverified or write_error:
                response.pop("full_output_sha256", None)
            if unverified:
                response["file_unverified"] = True
            if "held_bytes" in exec_result:  # the head in "data", of a longer file
                response["held_bytes"] = exec_result["held_bytes"]
            if cut:  # why the kept output is a prefix
                response["cut_reason"] = cut
            if write_error:
                response["write_error"] = write_error
            if timed_out:
                response["timed_out"] = True
            response["outputs"] = outputs  # what it wrote (by its timeout), as data
            if unlisted:
                response["outputs_error"] = unlisted
            if not_shared:
                response["not_shared"] = not_shared

            outcome.note(response)
            _NO_INPUT_CMDS = {
                "echo",
                "date",
                "hostname",
                "whoami",
                "uname",
                "uptime",
                "pwd",
                "env",
                "id",
                "df",
                "free",
                "mount",
                "lsblk",
                "lscpu",
                "ps",
                "top",
                "w",
                "who",
                "last",
                "dmesg",
                "printenv",
            }
            if missing:
                response["input_files_warning"] = (
                    "input_files named files that don't exist: "
                    + ", ".join(missing)
                    + ". They are recorded as declared, as given."
                )
            elif detection_method == "none" and binary not in _NO_INPUT_CMDS:
                response["input_files_warning"] = (
                    "The command names no existing file or folder, so the run "
                    "records no inputs."
                )
            return response

        except SiftError as e:
            if ran is not None:
                return ran_then(e)
            elapsed = time.monotonic() - start
            # a timeout: this server stopped the run at its deadline
            stopped = "timeout" if isinstance(e, ExecutionTimeoutError) else None
            outcome = audit.record(
                tool="run_command",
                params={"command": command, "purpose": purpose},
                result_summary={
                    "error": str(e),
                    **({"stopped": stopped} if stopped else {}),
                    **version_summary,
                },
                elapsed_ms=elapsed * 1000,
                audit_id=op_id,
                case_dir=res,
            )
            response = build_response(
                tool_name="run_command",
                success=False,
                data=None,
                audit_id=outcome.audit_id,
                error=str(e),
                stopped=stopped,
                **version_keys,
            )
            outcome.note(response, ran=not isinstance(e, NotStartedError))
            return response
        except (ValueError, OSError, RuntimeError) as e:
            if ran is not None:
                return ran_then(e)
            elapsed = time.monotonic() - start
            logger.warning("run_command unexpected error: %s: %s", type(e).__name__, e)
            outcome = audit.record(
                tool="run_command",
                params={"command": command, "purpose": purpose},
                result_summary={"error": str(e)},
                elapsed_ms=elapsed * 1000,
                audit_id=op_id,
                case_dir=res,
            )
            response = build_response(
                tool_name="run_command",
                success=False,
                data=None,
                audit_id=outcome.audit_id,
                error=str(e),
            )
            outcome.note(response)
            return response
        except Exception as e:
            if ran is not None:
                return ran_then(e)
            elapsed = time.monotonic() - start
            logger.error("run_command catch-all error: %s: %s", type(e).__name__, e)
            outcome = audit.record(
                tool="run_command",
                params={"command": command, "purpose": purpose},
                result_summary={"error": f"{type(e).__name__}: {e}"},
                elapsed_ms=elapsed * 1000,
                audit_id=op_id,
                case_dir=res,
            )
            response = build_response(
                tool_name="run_command",
                success=False,
                data=None,
                audit_id=outcome.audit_id,
                error=f"Unexpected error: {type(e).__name__}",
            )
            outcome.note(response)
            return response

    show_tool_replies(server)
    return server
