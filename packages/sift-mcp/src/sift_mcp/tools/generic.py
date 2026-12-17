"""Generic run_command: execution of forensic tools behind an accident guard on the program name."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from forensic_knowledge import loader

from sift_mcp.catalog import get_tool_def
from sift_mcp.config import get_config
from sift_mcp.environment import find_binary
from sift_mcp.exceptions import (
    DeniedBinaryError,
    ExecutionError,
    ExecutionTimeoutError,
    OutputShapeError,
)
from sift_mcp.executor import execute, shows_replaced
from sift_mcp.security import (
    attached_input,
    attached_output,
    attached_paths,
    get_comma_output_flags,
    get_input_flags,
    get_no_value_options,
    get_output_flags,
    get_preference_flags,
    get_text_flags,
    is_denied,
    is_output_flag,
    option_value,
    preference_path,
    sanitize_extra_args,
    split_wrappers,
    text_value,
    validate_case_data_targets,
    validate_input_path,
    validate_named_file,
    validate_no_secret_on_command_line,
    validate_output_path,
    validate_rm_targets,
    value_may_follow,
)

# Tools that legitimately use /dev/ paths as device specifiers
_DEV_PATH_TOOLS = {
    "mount",
    "umount",
    "mmls",
    "fls",
    "icat",
    "img_stat",
    "blkid",
    "fdisk",
    "losetup",
    "fsstat",
    "ifind",
    "istat",
    "mmcat",
    "sigfind",
    "tsk_recover",
    "sorter",
    "dd",
    "dc3dd",
    "ewfacquire",
    "ewfmount",
    "vshadowinfo",
    "vshadowmount",
}


_EZ_TOOLS_DIR = Path("/opt/zimmermantools")


def _runs_only_on_windows(fk_name: str) -> bool:
    """Whether the knowledge base's platform list for the tool has no Linux
    (no row, or one that won't load: not known, so no)."""
    try:
        platforms = (loader.get_tool(fk_name) or {}).get("platform")
    except Exception:
        return False
    return isinstance(platforms, list) and bool(platforms) and "linux" not in platforms


def _ez_launcher(binary: str, resolved: str) -> list[str]:
    """`dotnet <Tool>.dll` for an EZ tool whose .dll is installed, else the tool."""
    dotnet = shutil.which("dotnet")
    dlls = [_EZ_TOOLS_DIR / f"{binary}.dll"]
    try:  # its own folder, whatever its case (SIFT has EvtxeCmd/EvtxECmd.dll)
        dlls += [d / f"{binary}.dll" for d in sorted(_EZ_TOOLS_DIR.iterdir())
                 if d.is_dir() and d.name.lower() == binary.lower()]  # fmt: skip
    except OSError:
        pass
    for dll in dlls:
        if dotnet and dll.is_file():
            return [dotnet, str(dll)]
    return [resolved]


def _ez_tool_for_dotnet(command: list[str], at: int, cwd: str | None) -> list[str]:
    """``command`` with ``dotnet <Tool>.dll`` (dotnet at ``at``) as ``Tool``, for
    the checks: dotnet starts only an EZ tool's .dll in the Zimmerman tools
    folder, there or in the tool's own folder, as _ez_launcher finds it. The
    .dll is judged by its real path, resolved against the run's folder."""
    dll = command[at + 1] if len(command) > at + 1 else ""
    real = Path(cwd or "", dll).resolve() if dll.lower().endswith(".dll") else None
    root = _EZ_TOOLS_DIR.resolve()
    if real and real.is_file():
        tool, folder = real.stem, real.parent
        mapped = folder == root or (
            folder.parent == root and folder.name.lower() == tool.lower()
        )
        td = get_tool_def(tool) if mapped else None
        if td and td.category == "zimmerman":
            # as the catalog's program, whatever case or alias the .dll is named by
            return [*command[:at], td.binary, *command[at + 2 :]]
    raise DeniedBinaryError(
        f"dotnet runs only an EZ tool's .dll in {_EZ_TOOLS_DIR}, judged as that"
        f" tool: '{dll}' is not one."
    )


def command_as_checked(command: list[str], cwd: str | None) -> list[str]:
    """``command`` as run_command's checks read it: dotnet <Tool>.dll (bare or
    behind a wrapper) as Tool; any other, or one the checks refuse, as given.
    The run's record reads its files from this, so they are the tool's."""
    _, inner = split_wrappers(command)
    if inner and inner[0].split("/")[-1] == "dotnet":
        try:
            return _ez_tool_for_dotnet(command, len(command) - len(inner), cwd)
        except DeniedBinaryError:
            pass
    return command


def _path_segments(
    command: list[str], layers: list[tuple[str, list[str]]], inner: list[str]
) -> list[tuple[list[str], frozenset, str]]:
    """The words after the program name, in order, each with the output flags
    it is read with and the program they are: a wrapper's own words with that
    wrapper's, outermost first, then the tool's with the tool's (no exemption
    carries inward)."""
    if not layers:
        owners = [(command[0].split("/")[-1], command[1:])]
    else:  # command[0] isn't read
        owners = [(layers[0][0], layers[0][1][1:]), *layers[1:]]
        if inner:
            owners.append((inner[0].split("/")[-1], inner))
    return [(words, get_output_flags(name), name) for name, words in owners]


# For a tool with no input options listed, the longest one-dash word whose
# tails are read (8 KiB), and the most tails checked in a word and in a call.
# These checks run under the runs lock (server run_body), so while they run no
# other run starts; these bounds are what bound them
_ATTACHED_WORD_MAX = 8192
_ATTACHED_TAILS_PER_WORD = 64
_ATTACHED_TAILS_PER_CALL = 1024


def _read_forms(value: str) -> list[str]:
    """An option's value after "=", read as a file: as written (the tool
    opens a "~" in the working folder) and, from "~", as expanded too, as an
    attached one is (grep --file=~/x)."""
    return [value, os.path.expanduser(value)] if value[:1] == "~" else [value]


def _check_attached_reads(
    arg: str, owner: str, binary: str, cwd: str | None, budget: list[int]
) -> None:
    """Check the input paths attached to options in a one-dash word, before
    any attached output is looked for, as the spaced ones are: for a tool
    with input options listed, its option's value (grep -fsub/x is sub/x);
    else each part from "/", "~" or "../" (tshark -r/x), one at a time. A
    word whose input's value holds an output letter (sed -fout/p reads out/p)
    is checked so first, then as an output too (over-hold only). A
    "~" is checked as the
    tool opens it (the working folder's "~") and as expanded. Each "/" tail
    is checked, so one inside a longer path (tshark -r/mnt/img/etc/x) holds
    on its tail (/etc/x), and the refusal says to pass it apart. ``budget``: [the tails the call may still check], spent
    here; a word past it, or past 64 tails of its own, is refused."""
    input_flags = get_input_flags(owner)
    if input_flags:
        one = attached_input(arg, input_flags)
        paths = iter([one] if one else [])
    else:
        # A word with many tails ("../" thousands of times) costs a check per
        # tail: one over 8 KiB is refused unread. Named limit: that is any
        # option word that long for such a tool (one-dash, with "=" or not, or
        # two-dash with no "="), a path in it or not. So a long filter with no
        # path is refused too where it isn't read as text: attached in a
        # cluster (tshark -qY<filter>) or after an option that may take a
        # value (it fails closed). One read as text (-Y<filter>), or given as
        # its own word, isn't limited
        if len(os.fsencode(arg)) > _ATTACHED_WORD_MAX:
            raise ValueError(
                f"Refused (not a tool failure): argument {arg[:32]!r}... is"
                f" too long to check (over {_ATTACHED_WORD_MAX} bytes). Pass"
                " a path as a separate word after its option."
            )
        paths = attached_paths(arg)
    for n, path in enumerate(paths, 1):
        if not input_flags:
            budget[0] -= 1
            if n > _ATTACHED_TAILS_PER_WORD or budget[0] < 0:
                raise ValueError(
                    f"Refused (not a tool failure): argument {arg[:32]!r}... has"
                    " too many path parts to check (at most"
                    f" {_ATTACHED_TAILS_PER_WORD} a word and"
                    f" {_ATTACHED_TAILS_PER_CALL} a command). Pass a path as a"
                    " separate word after its option."
                )
        if path.startswith("/dev/") and binary in _DEV_PATH_TOOLS:
            continue
        forms = [path, os.path.expanduser(path)] if path[:1] == "~" else [path]
        for form in forms:
            try:
                validate_input_path(form, base=cwd)
            except ValueError as e:
                if input_flags:
                    raise
                raise ValueError(
                    f"{e} If {arg!r} holds a path, pass the path as a"
                    " separate word after its option, where it is"
                    " checked as given."
                ) from e


def run_command(
    command: list[str],
    *,
    purpose: str = "",
    timeout: int | None = None,
    save_output: bool = False,
    save_dir: str | None = None,
    cwd: str | None = None,
    preview_lines: int = 0,
    op_id=None,
    case_dir: str | None = None,
    before_run=None,
    has_run=None,
) -> dict:
    """Execute a command behind an accident guard on the program name: a few
    programs are refused by name, and what an allowed program does isn't limited.

    Args:
        command: Command as list of strings.
        purpose: Reason for running (audit trail).
        timeout: Override timeout.
        save_output: Save stdout/stderr to files.
        save_dir: Directory for saved output.
        cwd: Working directory.
        before_run: Called with ``timeout`` once the command has passed every
            check, just before it launches; it returns the timeout the command
            runs under. If it raises, the command never launches.
        has_run: Called with the run's result once its command has run (on a
            timeout, with what it wrote by then), before its output is shaped.

    Raises:
        DeniedBinaryError: The guard refuses the program's name.
        ExecutionError: Binary not found on system.
        OutputShapeError: The command ran, but its output couldn't be shaped.
    """
    if not command:
        raise ValueError("Empty command")

    binary = command[0].split("/")[-1]  # Strip path prefix
    # past sudo, timeout, nice, nohup, stdbuf and time, each with its own words
    layers, inner = split_wrappers(command)
    target = inner[0].split("/")[-1] if inner else binary
    program, run = binary, command  # what is resolved and run
    # dotnet starts only an EZ tool's .dll: the checks read the command as
    # that tool's (dotnet MFTECmd.dll -f x as MFTECmd -f x); it runs as given
    if target == "dotnet":
        command = _ez_tool_for_dotnet(command, len(command) - len(inner), cwd)
        binary = command[0].split("/")[-1]
        layers, inner = split_wrappers(command)
        target = inner[0].split("/")[-1] if inner else binary
    shape_as = binary  # its output is read as the tool's (dotnet MFTECmd.dll's)

    # The accident guard: refuses a few programs by name, behind a wrapper too
    denied = next((b for b in (binary, target) if is_denied(b)), None)
    if denied:
        behind = f", run behind '{binary}'," if denied != binary else ""
        raise DeniedBinaryError(
            f"Binary '{denied}'{behind} is blocked by run_command's accident guard "
            "on the program name. The guard checks the name only; it doesn't limit "
            "what an allowed program does."
        )

    # The checks read the case the run was queued under; a run with no case
    # answers in its own call, so they read the case active now (None)
    case = case_dir or None

    # rm-specific: allow execution but protect evidence directories. Read past
    # its wrappers, at any depth (nice timeout 5 rm ...), as the guard is
    if target == "rm":
        validate_rm_targets(inner[1:], base=cwd, case_dir=case)
    validate_case_data_targets(command, base=cwd, case_dir=case)
    validate_no_secret_on_command_line(command)

    # Validate any arguments that look like file paths, each with the output
    # flags of the wrapper or tool whose word it is
    prev_was_output_flag = False  # across layers: a layer's name is its first word
    tails_left = [_ATTACHED_TAILS_PER_CALL]  # attached tails this call may check
    prev_was_preference = False
    for args, output_flags, owner in _path_segments(command, layers, inner):
        preference_flags = get_preference_flags(owner)
        text_flags = get_text_flags(owner)
        no_value = get_no_value_options(owner) if text_flags else frozenset()
        comma_flags = get_comma_output_flags(owner)
        prev_was_text = prev_was_comma_output = False
        prev: str | None = None
        for arg in args:
            before, prev = prev, arg
            # A filter option's value (tshark -Y<filter>, -Y <filter>) is text,
            # never a path: it isn't read as one. A word that may be another
            # option's value (tshark -r -Y..., -o -Y...) is read as that value
            if prev_was_text:
                prev_was_text = False
                continue
            if text_flags and not (
                prev_was_preference
                or prev_was_output_flag
                or prev_was_comma_output
                or value_may_follow(before, text_flags, no_value)
            ):
                if text_value(arg, text_flags) is not None:
                    # only the bare option, a whole word, takes the next word;
                    # with "=" (--display-filter=, empty or not) it doesn't
                    prev_was_text = arg in text_flags
                    continue
            # An option whose value is "<name>,<folder>" (tshark --export-objects
            # http,<folder>) writes into the folder: held as an output. The
            # word is also checked as below
            if comma_flags:
                listed = arg if prev_was_comma_output else None
                prev_was_comma_output = False
                if listed is None and arg.startswith("--"):
                    name, eq, rest = arg.partition("=")
                    if is_output_flag(name, comma_flags, owner):
                        listed = rest if eq else None
                        prev_was_comma_output = not eq
                if listed is not None:
                    folder = listed.partition(",")[2]
                    if not folder:  # where it writes is unknown: fail closed
                        raise ValueError(
                            f"Refused (not a tool failure): {listed!r} names no "
                            "folder: the option takes <name>,<folder>, the folder "
                            "it writes into. To change your call: give a folder "
                            "in the case after the comma."
                        )
                    validate_output_path(folder, base=cwd, case_dir=case)
            # A name:value preference that names a file (tshark -o
            # tls.debug_file:x) writes there; the word is also checked as below.
            # Named limit: one read (tls.keylog_file) is held as an output too,
            # so it must be in the case (with none, in /tmp or the working folder)
            pref = arg if prev_was_preference else None
            prev_was_preference = False
            if preference_flags and pref is None:
                pref = option_value(arg, preference_flags)
                prev_was_preference = pref == ""
            if pref and (path := preference_path(pref)) is not None:
                validate_output_path(path, base=cwd, case_dir=case)
            # An output option's value, whatever it starts with (sort -o -dest,
            # tshark --temp-dir -x, -o --), is held as an output where it lands,
            # as ./-dest is; "-" alone is the standard stream. The word is also
            # checked below as the option it may be (over-hold only)
            if prev_was_output_flag and arg.startswith("-") and arg != "-":
                validate_output_path(arg, base=cwd, case_dir=case)
            # Check flag=value arguments for path values. A one-dash word's
            # attached input, then its attached output, is read first, before
            # the "=" (sed -f<path>=x; sort -uo<path>=x; tshark -r/etc/name=value)
            if "=" in arg and arg.startswith("-"):
                if not arg.startswith("--"):
                    # the input first: an output letter can sit inside an
                    # input's value (sed -fout/p reads out/p)
                    _check_attached_reads(arg, owner, binary, cwd, tails_left)
                    attached = attached_output(arg, output_flags, owner)
                    if attached:
                        validate_output_path(attached, base=cwd, case_dir=case)
                flag_part = arg.split("=", 1)[0]
                value = arg.split("=", 1)[1]
                if value and (
                    value.startswith("/") or value.startswith("..") or "/" in value
                ):
                    if value.startswith("/dev/") and binary in _DEV_PATH_TOOLS:
                        pass  # Device path for disk forensics
                    elif is_output_flag(flag_part, output_flags, owner):
                        validate_output_path(value, base=cwd, case_dir=case)
                    else:
                        for form in _read_forms(value):
                            validate_input_path(form, base=cwd)
                elif value and is_output_flag(flag_part, output_flags, owner):
                    validate_output_path(value, base=cwd, case_dir=case)
                elif value:  # a bare name, resolved against the working folder
                    for form in _read_forms(value):
                        validate_input_path(form, base=cwd)
                # the word may itself be an option's value, a file so named
                # (grep -f -link=x): checked whole, as a bare name is
                validate_named_file(arg, base=cwd)
                prev_was_output_flag = False
                continue
            if arg.startswith("-") and "=" not in arg:
                if is_output_flag(arg, output_flags, owner):
                    validate_named_file(arg, base=cwd)  # a file so named, as above
                    prev_was_output_flag = True
                    continue
                # an attached input (grep -f<path>) first, as above
                _check_attached_reads(arg, owner, binary, cwd, tails_left)
                attached = attached_output(arg, output_flags, owner)
                if attached:  # -o<path>, nmap's -oN<path>, a cluster's -uo<path>
                    validate_output_path(attached, base=cwd, case_dir=case)
                # a file so named, as above; "--" too, as an option may take it
                # as its value (grep -f --, tar -C --). Named over-hold: a "--"
                # that ends the options is checked so, refused only when a file
                # so named in the working folder leads to a protected path
                if arg != "-":
                    validate_named_file(arg, base=cwd)
                prev_was_output_flag = attached == ""  # -ro: the next word
                continue
            if arg.startswith("/") or arg.startswith("..") or "/" in arg:
                if arg.startswith("/dev/") and binary in _DEV_PATH_TOOLS:
                    pass  # Device path for disk forensics
                elif prev_was_output_flag:
                    validate_output_path(arg, base=cwd, case_dir=case)
                else:
                    validate_input_path(arg, base=cwd)
            elif arg and prev_was_output_flag:
                # an output named bare (-o .bashrc): where it lands is the working
                # folder. Limits: with a case but no op folder (cwd None) it lands
                # in the process's folder, outside the case, and is refused; with
                # no case a bare symlink out of the folder is held to where it points
                validate_output_path(arg, base=cwd, case_dir=case)
            elif arg:
                # a bare name (.ssh, .claude.json), resolved against the working folder
                validate_input_path(arg, base=cwd)
            prev_was_output_flag = False

    # Resolve binary via find_binary to prevent absolute path bypass
    resolved = find_binary(program)
    if not resolved:
        msg = f"Binary '{program}' not found on this system."
        td = get_tool_def(program)
        if td and _runs_only_on_windows(td.knowledge_name):
            msg += f" {program} runs only on Windows: run it through wintools-mcp."
        elif td and td.category == "zimmerman":  # setup-sift.sh installs these
            msg += (
                " Eric Zimmerman's tools aren't installed on this SIFT; re-run"
                " setup-sift.sh to install them into /opt/zimmermantools."
            )
        raise ExecutionError(msg)
    command = [resolved] + command[1:]

    # Sanitize the args of the tool a wrapper starts as that tool's, then the
    # args after the binary (a wrapper's: its pass doesn't know the tool's
    # own allowances, so timeout 5 grep -e is refused). The tool's args start
    # after every wrapper's own words: the same split the path check reads
    if layers and inner:
        sanitize_extra_args(inner[1:], tool_name=target)
    sanitize_extra_args(
        command[1:],
        tool_name=binary,
        inner_tool=target,
        inner_from=sum(len(words) for _, words in layers),
    )
    # SIFT's EZ-tool wrappers expand their arguments unquoted (a path with a
    # space splits): run the tool's .dll with dotnet directly when it is there
    command = _ez_launcher(program, resolved) + run[1:]

    if before_run is not None:  # the command passed every check: about to run
        timeout = before_run(timeout)

    try:
        exec_result = execute(
            command,
            timeout=timeout,
            cwd=cwd,
            save_output=save_output,
            save_dir=save_dir,
            op_id=op_id,
            case_dir=case_dir,
            name=program,
        )
    except ExecutionTimeoutError as e:
        # what it wrote by then replies within the budget, as a finished run's;
        # a shaping failure rides with the timeout, which stays the reason
        if e.result is not None:
            if has_run is not None:
                has_run(e.result)
            try:
                _shaped(e.result, shape_as, preview_lines)
            except OutputShapeError as shape_error:
                e.shape_error = shape_error
        raise
    if has_run is not None:
        has_run(exec_result)
    return _shaped(exec_result, shape_as, preview_lines)


def within_budget(text: str | None) -> str:
    """``text`` cut to the response byte budget, never mid-character."""
    raw = (text or "").encode("utf-8")[: get_config().response_byte_budget]
    return raw.decode("utf-8", errors="ignore")


def _shaped(exec_result: dict, binary: str, preview_lines: int) -> dict:
    """_shape, or an OutputShapeError carrying the run's result, its raw
    output cut to the byte budget, if shaping raises: the command ran."""
    try:
        return _shape(exec_result, binary, preview_lines)
    except Exception as err:
        exec_result["stdout"] = within_budget(exec_result.get("stdout"))
        raise OutputShapeError(err, exec_result) from err


def _shape(exec_result: dict, binary: str, preview_lines: int) -> dict:
    """Parse output based on catalog format when it exceeds the byte budget."""
    # the executor's facts behind its note, for this parse only: never sent
    replaced = exec_result.pop("_replaced", None)
    cfg = get_config()
    stdout = exec_result.get("stdout", "")
    stdout_bytes = exec_result.get("stdout_total_bytes", len(stdout.encode("utf-8")))

    td = get_tool_def(binary)
    output_format = td.output_format if td else "text"

    # Small output — return as-is (no parsing overhead)
    if stdout_bytes <= cfg.response_byte_budget:
        exec_result["_output_format"] = output_format
        return exec_result

    # Large output — parse with byte budget
    from sift_common.parsers import csv_parser, json_parser, text_parser

    # If preview_lines requested, scale budget up (assume ~200 bytes/line)
    budget = (
        max(cfg.response_byte_budget, preview_lines * 200)
        if preview_lines
        else cfg.response_byte_budget
    )
    ml = preview_lines or 50000
    # the head of a longer kept file: its last line may be cut, so only whole
    # lines are parsed, and the totals count the head, not the file
    head_only = "held_bytes" in exec_result
    left_out = 0  # raw bytes of the head's last line, cut at its end
    whole = not head_only or "\n" in stdout  # the last record is known whole
    if head_only and "\n" in stdout:
        end = stdout.rindex("\n") + 1
        left_out = exec_result.get("held_tail_bytes", 0)
        # the note speaks of the reply: not of a byte only the left-out line held
        # (the executor's rule, on the whole lines kept, and its word on stderr)
        if replaced and not (
            replaced["stderr"] or shows_replaced(replaced["stdout_at"], end)
        ):
            exec_result.pop("note", None)
        stdout = stdout[:end]
        # an odd count of quotes: the last line end is inside a quoted field
        whole = output_format != "csv" or stdout.count('"') % 2 == 0

    if output_format == "csv":
        csv_kwargs = {"byte_budget": budget}
        if preview_lines:
            csv_kwargs["max_rows"] = ml
        parsed = csv_parser.parse_csv(stdout, **csv_kwargs)
        exec_result["_parsed"] = parsed
        exec_result["_output_format"] = "parsed_csv"
    elif output_format == "json":
        json_kwargs = {"byte_budget": budget}
        if preview_lines:
            json_kwargs["max_entries"] = ml
        parsed = json_parser.parse_json(stdout, **json_kwargs)
        if parsed.get("parse_error"):
            parsed = json_parser.parse_jsonl(stdout, **json_kwargs)
        exec_result["_parsed"] = parsed
        exec_result["_output_format"] = "parsed_json"
    else:
        parsed = text_parser.parse_text(stdout, byte_budget=budget, max_lines=ml)
        exec_result["_parsed"] = parsed
        exec_result["_output_format"] = "parsed_text"
    if head_only:
        parsed["totals_scope"] = "head"
    notes: list[str] = []
    if left_out:
        notes.append(
            f"the head's last line was cut at the head's end: its {left_out}"
            " bytes were left out of the parsed rows"
        )
        parsed["head_cut_bytes"] = left_out
    if not whole:
        notes.append(
            "the head may end inside a record: the last record may be incomplete"
        )
    if notes:
        parsed["head_cut_note"] = "; ".join(notes)

    # Replace raw stdout with None — full output is on disk if saved
    exec_result["stdout"] = None

    return exec_result
