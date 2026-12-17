"""Security utilities — argument sanitization, binary validation, path validation."""

from __future__ import annotations

import os
import re
import unicodedata
from collections.abc import Iterator
from pathlib import Path

from sift_common import SYSTEM_DIRS

from sift_mcp.catalog import load_security_policy
from sift_mcp.config import resolve_case_dir


def _at(path: str, base: str | None) -> str:
    """A relative path as the run sees it: resolved in its working folder
    (``base``), else in this process's."""
    return os.path.join(base, path) if base and not os.path.isabs(path) else path


def _case(case_dir: str | None) -> str:
    """The case a check reads: the one the run was queued under ("" for
    none), or, with none pinned (None), the case active now."""
    if case_dir is None:
        case_dir = resolve_case_dir()
    return case_dir


def _get_policy() -> dict:
    """Lazy-load security policy from YAML catalog."""
    return load_security_policy()


# awk can execute arbitrary commands via language syntax (not flags).
# Scan program text for dangerous constructs.
_AWK_DANGEROUS_RE = re.compile(
    r"system\s*\(|getline|\".*\||\|.*\"|>\s*\"|>>\s*\"", re.IGNORECASE
)

# Tools whose positional args are program text and need content scanning
_PROGRAM_TEXT_TOOLS = {"awk", "gawk", "mawk", "nawk"}

# exiftool's tag write: -[GROUP:...]TAG then an assignment (=, +=, -=, ^=, <,
# +<, -<); group 1 is the tag's name
# dashes besides Unicode's Pd category: the minus sign, and the small and
# fullwidth hyphen-minus (named, though Pd holds them too)
_OTHER_DASHES = frozenset("−﹣－")


def _leading_char(arg: str) -> str:
    """The first character of the bytes ``arg`` is run as (os.fsencode,
    surrogateescape), read as UTF-8: "" when they start with no whole UTF-8
    character. surrogateescape maps only bytes of 0x80 and above, so the
    ASCII option checks already see the true bytes; only a leading non-ASCII
    character needs reading this way. A word fsencode can't encode is read
    as given."""
    try:
        data = os.fsencode(arg)
    except UnicodeEncodeError:
        return arg[:1]
    for n in range(1, 5):
        try:
            return data[:n].decode("utf-8")
        except UnicodeDecodeError:
            continue
    return ""


_TAG_WRITE = re.compile(r"-+(?:[^:=<]*:)*([^:=<]*?)[-+^]?[=<]")


def _option_names(args: list[str], spec: dict) -> list[tuple[str, str]]:
    """The (option, arg) pairs a getopt-style tool reads from ``args``:
    -xzf is -x -z -f, a value letter ends its cluster, -- ends the options.
    With minus_operator (unzip) a dash is its minus: "--qo" is a cluster."""
    return [(name, arg) for name, arg, _ in _option_words(args, spec)]


def _option_words(args: list[str], spec: dict) -> list[tuple[str, str, str | None]]:
    """_option_names with each value's option: a short value letter's (the
    rest of its cluster, or the word it takes, "" when there is none), and a
    long option's after its "="; None for the others. A long option the spec
    lists in long_args, spelled in full with no "=", takes the next word as its
    value, whatever it looks like (sed --expression -i: "-i" is the script)."""
    takes = set(spec.get("arg_letters", ""))
    attached = set(spec.get("attached_letters", ""))
    long_args = set(spec.get("long_args", ()))
    minus = bool(spec.get("minus_operator"))
    names: list[tuple[str, str, str | None]] = []
    skip = 0  # words still owed to value letters

    def owed(k: int) -> str:
        return args[k] if k < len(args) else ""

    for i, arg in enumerate(args):
        if skip:
            skip -= 1
            continue
        if arg == "--":
            break
        if arg.startswith("--") and not minus:
            name, eq, value = arg.partition("=")
            if not eq and name in long_args:  # --file a.tar: the next word
                skip = 1
                names.append((name, arg, owed(i + 1)))
            else:
                names.append((name, arg, value if eq else None))
        elif i == 0 and spec.get("old_style") and arg and not arg.startswith("-"):
            for c in arg:  # tar xf a.tar: each value letter takes the next word
                skip += c in takes
                names.append(("-" + c, arg, owed(i + skip) if c in takes else None))
        elif arg.startswith("-") and len(arg) > 1:
            for j, c in enumerate(arg[1:], 2):
                if minus and c == "-":
                    continue
                if c in attached:
                    names.append(("-" + c, arg, arg[j:]))
                    break
                if c in takes:
                    skip = int(j == len(arg))  # last letter: the next word is its value
                    names.append(("-" + c, arg, arg[j:] if not skip else owed(i + 1)))
                    break
                names.append(("-" + c, arg, None))
    return names


def _blocked_as(name: str, blocked: set[str], spec: dict) -> str | None:
    """The blocked option ``name`` stands for: itself, or, for a long option,
    one it abbreviates (getopt_long takes --extr as --extract). A long option
    the tool has of that exact name (spec's long_options) is that option."""
    if name in blocked:
        return name
    if not name.startswith("--") or len(name) < 3:
        return None
    if name in spec.get("long_options", ()):
        return None
    return next((b for b in sorted(blocked) if b.startswith(name)), None)


def _names_a_host(value: str) -> bool:
    """Whether an archive name is host:file, as tar reads it: a ":" before
    any "/" (u@h:/x.tar is on h; d/a:b.tar is a local file)."""
    colon = value.find(":")
    return colon >= 0 and "/" not in value[:colon]


def _abbreviates_long_arg(name: str, arg: str, spec: dict) -> str | None:
    """The long option that takes a value (spec's long_args) that ``name``,
    given with no "=", abbreviates (sed --expr for --expression); None when it
    is one in full, a long option the spec names (long_options), or none."""
    long_args = spec.get("long_args", ())
    if not name.startswith("--") or len(name) < 3 or "=" in arg:
        return None
    if name in long_args or name in spec.get("long_options", ()):
        return None
    return next((a for a in sorted(long_args) if a.startswith(name)), None)


def _dangerous_as(
    flag: str, policy: dict, tool_name: str, own: frozenset
) -> str | None:
    """The option refused for every program that ``flag`` abbreviates: for any
    program a long one (getopt_long takes --scrip as --script), and for a
    program that takes any prefix of a one-dash option name (pwsh) a one-dash
    one. A program's own option of that exact name (``own``) is that option."""
    if flag in own:
        return None
    if flag.startswith("--"):
        if len(flag) < 3:
            return None
        names = [d for d in policy["dangerous_flags"] if d.startswith("--")]
    elif tool_name in policy.get("prefix_option_tools", ()) and len(flag) > 1:
        names = [d for d in policy["dangerous_flags"] if d[1:2] != "-"]
    else:
        return None
    return next((d for d in sorted(names) if d.startswith(flag)), None)


def _as_long_option(flag: str, tool_name: str) -> str:
    """``flag`` as a getopt_long_only program (nmap, gawk) reads it: -script
    is --script. A one-letter flag (a short option), a two-dash one and other
    programs' flags are returned as given."""
    if (
        len(flag) > 2
        and flag[0] == "-"
        and flag[1] != "-"
        and tool_name in _get_policy().get("long_only_tools", ())
    ):
        return "-" + flag
    return flag


# The dashes a pwsh-style program reads before a parameter name: hyphen, en
# dash, em dash and horizontal bar
_PREFIX_DASHES = "-–—―"


def _prefix_tool_name(arg: str) -> str:
    """The parameter a pwsh-style program reads from ``arg``: one or two
    leading dashes of any kind as one hyphen, any case, and a bound ":value"
    or "=value" dropped (--EncodedCommand:AA is -encodedcommand)."""
    name = re.split("[:=]", arg.lower(), maxsplit=1)[0]
    if not name or name[0] not in _PREFIX_DASHES:
        return arg.lower().split("=")[0]
    if name[1:2] and name[1] in _PREFIX_DASHES:
        name = name[1:]
    return "-" + name[1:]


def sanitize_extra_args(
    extra_args: list[str],
    tool_name: str = "",
    inner_tool: str = "",
    inner_from: int = 0,
) -> list[str]:
    """Validate extra_args to block dangerous flags.

    ``inner_tool``: the tool a wrapper (``tool_name``) starts; its args are
    ``extra_args[inner_from:]``, and its own long options there are its own.

    Raises ValueError if a dangerous flag or pattern is detected.

    run_command adds no shell between the request and the program
    (shell=False); shell syntax in an argument is passed to the program as
    written.
    """
    if not extra_args:
        return []

    policy = _get_policy()
    tool_allowed = policy["tool_allowed_flags"].get(tool_name, set())
    tool_blocked = policy["tool_blocked_flags"].get(tool_name, set())
    spec = policy.get("tool_short_options", {}).get(tool_name)
    own_long = policy.get("tool_long_options", {})
    own = own_long.get(tool_name, frozenset())
    inner_own = own | own_long.get(inner_tool, frozenset())
    minus = bool(spec and spec.get("minus_operator"))  # unzip: --x is its minus
    # pwsh-style: also the name as the program reads it (--Ec:AA is -ec)
    respelled = tool_name in policy.get("prefix_option_tools", ())
    dangerous_long = sorted(d for d in policy["dangerous_flags"] if d[:2] == "--")
    case_kept = policy.get("tool_case_kept_flags", {}).get(tool_name, frozenset())

    sanitized = []
    for i, arg in enumerate(extra_args):
        if not isinstance(arg, str):
            raise ValueError(f"Non-string argument in extra_args: {type(arg).__name__}")
        # a Unicode dash is an option dash to some programs (exiftool reads
        # U+2212 as "-"), so no check here would see the option it starts.
        # Judged on the bytes the program gets, so a dash carried as lone
        # surrogates (surrogateescape) is one too
        first = _leading_char(arg)
        if (
            first
            and first != "-"
            and (unicodedata.category(first) == "Pd" or first in _OTHER_DASHES)
        ):
            raise ValueError(
                f"Blocked dangerous argument {arg!r} for {tool_name}: arguments "
                "can't start with a non-ASCII dash"
            )
        # an option read with its case kept (ssh -E) isn't the lowercased one
        # refused for every program (-e)
        if arg.split("=")[0] in case_kept:
            sanitized.append(arg)
            continue
        spellings = [arg.lower().split("=")[0]]
        if respelled and (name := _prefix_tool_name(arg)) != spellings[0]:
            spellings.append(name)
        mine = inner_own if inner_tool and i >= inner_from else own
        for flag in spellings:
            if spec is None and flag in tool_blocked:
                raise ValueError(f"Blocked dangerous flag '{arg}' for {tool_name}")
            if flag in policy["dangerous_flags"] and flag not in tool_allowed:
                raise ValueError(
                    f"Blocked dangerous flag '{arg}' in extra_args for {tool_name}"
                )
            hit = None if minus else _dangerous_as(flag, policy, tool_name, mine)
            if hit and hit not in tool_allowed:
                raise ValueError(
                    f"Blocked dangerous flag '{flag}' (in '{arg}', short for "
                    f"'{hit}') for {tool_name}"
                )
        # getopt_long_only: -scrip is --script (case as given)
        name = arg.split("=")[0]
        if (long := _as_long_option(name, tool_name)) != name:
            hit = next((d for d in dangerous_long if d.startswith(long)), None)
            if hit and hit not in tool_allowed:
                raise ValueError(
                    f"Blocked dangerous flag '{name}' (in '{arg}', short for "
                    f"'{hit}') for {tool_name}"
                )
        sanitized.append(arg)

    if spec is not None:
        # a tool with a list of the options it may take (tar's list mode):
        # any other, however spelled, is refused
        only = spec.get("allowed_options")
        listed = set(only) if only is not None else None
        for name, arg in _option_names(sanitized, spec):
            # an abbreviation of a long option that takes a value, spaced: whether
            # the next word is its value is getopt's prefix match, so it is refused
            hit = _abbreviates_long_arg(name, arg, spec)
            if hit:
                raise ValueError(
                    f"Blocked dangerous flag '{name}' (in '{arg}', short for "
                    f"'{hit}') for {tool_name}: it takes a value, so spell the "
                    "option in full"
                )
            if listed is not None and name not in listed:
                raise ValueError(
                    f"Blocked dangerous flag '{name}' (in '{arg}', not one of "
                    f"{tool_name}'s allowed options) for {tool_name}"
                )
            hit = _blocked_as(name, tool_blocked, spec)
            if hit == name:
                raise ValueError(
                    f"Blocked dangerous flag '{name}' (in '{arg}') for {tool_name}"
                )
            if hit:
                raise ValueError(
                    f"Blocked dangerous flag '{name}' (in '{arg}', short for "
                    f"'{hit}') for {tool_name}"
                )
        # an archive named host:file (a ":" before any "/") is read from that
        # host over rsh or ssh (tar -f h:x), unless the local option is given
        # as an option (not as another option's value)
        hosted = spec.get("host_archive")
        given = {n for n, _ in _option_names(sanitized, spec)}
        if hosted and hosted["local"] not in given:
            for name, arg, value in _option_words(sanitized, spec):
                if name in hosted["options"] and value and _names_a_host(value):
                    raise ValueError(
                        f"Blocked: {tool_name} reads an archive named host:file "
                        f"('{value}', in '{arg}') from that host over rsh or ssh. "
                        f"To read a local file of that name, add {hosted['local']}"
                    )
        # an option whose value names a setting (ssh -o Port=22): only one of a
        # fixed set, by its first word (leading "=", white space and quotes
        # dropped, ended by "=" or white space, any case), and never one that
        # starts a local program named anywhere in it (ProxyCommand)
        held = policy.get("tool_held_option_values", {}).get(tool_name, {})
        allowed = policy.get("tool_allowed_option_values", {}).get(tool_name, {})
        for name, arg, value in _option_words(sanitized, spec):
            if name not in held and name not in allowed:
                continue
            text = (value or "").strip().lstrip("=").strip()
            setting = re.split(r"[\s=]", text, maxsplit=1)[0].strip("\"'").lower()
            plain = re.sub(r"[\"'\s]", "", text).lower()
            if any(h in plain for h in held.get(name, ())):
                raise ValueError(
                    f"Blocked dangerous option '{text}' (in '{arg}') for "
                    f"{tool_name}: it starts a local program"
                )
            if name in allowed and setting not in allowed[name]:
                raise ValueError(
                    f"Blocked dangerous option '{setting}' (in '{arg}') for "
                    f"{tool_name}: its settings are limited to a fixed set"
                )

    # a tag written that moves the file (exiftool -FileName=x, -Directory<Date):
    # its name, any case and hyphens dropped, after any group (-System:)
    held_tags = policy.get("tool_held_tags", {}).get(tool_name, ())
    for arg in sanitized if held_tags else ():
        if (m := _TAG_WRITE.match(arg)) and m[1].replace("-", "").lower() in held_tags:
            raise ValueError(
                f"Blocked dangerous tag write '{arg}' for {tool_name}: it moves the "
                "file"
            )
    # a tool run read-only (exiftool): any option word that writes or copies
    # a value (=, <, >), whatever the tag, and however it is spaced, or whose
    # name ends in one of its copy options (-addTagsFromFile). A value word
    # that starts with "-" and holds = < or > is refused too (-sep '->')
    # an option a folding tool reads however it is spelled (exiftool -W+!),
    # refused outright: -w and -W write beside each source file
    folded = policy.get("tool_folded_blocked_flags", {}).get(tool_name, ())
    for arg in sanitized if folded else ():
        if arg.startswith("-") and re.sub(r"[\d+!]+$", "", arg.lower()) in folded:
            raise ValueError(
                f"Blocked dangerous flag '{arg}' for {tool_name}: it writes beside "
                "each source file"
            )
    read_only = policy.get("read_only_tools", {})
    if tool_name in read_only:
        ends = policy.get("tool_blocked_suffixes", {}).get(tool_name, ())
        for arg in sanitized:
            write = arg.startswith("-") and any(c in arg for c in "=<>")
            copy = arg.startswith("-") and arg.lower().endswith(tuple(ends))
            if write or copy or arg in read_only[tool_name]:
                raise ValueError(
                    f"Blocked dangerous tag write '{arg}' for {tool_name}: it runs "
                    "read-only"
                )

    # a subcommand that starts the program named after it (ip netns exec), or an
    # option that reads a file of commands (ip -batch): its words in a row
    # anywhere, each in full or abbreviated as the tool takes it, case kept
    for words in policy.get("tool_held_subcommands", {}).get(tool_name, ()):
        for i in range(len(sanitized) - len(words) + 1):
            row = sanitized[i : i + len(words)]
            if all(
                len(w) >= len(least) and name.startswith(w)
                for w, (least, name) in zip(row, words, strict=True)
            ):
                raise ValueError(
                    f"Blocked dangerous '{' '.join(n for _, n in words)}' (in "
                    f"'{' '.join(row)}') for {tool_name}: it can start a program"
                )

    # Scan awk program text for dangerous constructs (system(), getline, pipes):
    # every word, as any may be program text the tool runs (-e<text>, -e
    # -1{...}, --source=<text>), however it starts; so an option's value that
    # holds one (-vOFS='"|"') is refused too, as its spaced form always was
    if tool_name in _PROGRAM_TEXT_TOOLS:
        for arg in sanitized:
            if _AWK_DANGEROUS_RE.search(arg):
                raise ValueError(
                    f"Blocked dangerous awk construct in program text for {tool_name}: "
                    f"system(), getline, and pipe operators are not allowed"
                )

    return sanitized


# Directories where rm is blocked (evidence storage, case data)
def _get_protected_dirs() -> tuple[str, ...]:
    """Resolve protected directories at runtime from env/defaults."""
    cases_dir = os.environ.get("VHIR_CASES_DIR", str(Path.home() / "cases"))
    return (
        str(Path(cases_dir).resolve()),
        "/cases",
        "/evidence",
    )


def is_denied(binary_name: str) -> bool:
    """Check if a binary is on the hard denylist."""
    return binary_name.lower() in _get_policy()["denied_binaries"]


def validate_rm_targets(
    args: list[str], base: str | None = None, case_dir: str | None = None
) -> None:
    """Block rm from targeting evidence storage directories.

    rm is allowed for general cleanup but blocked inside evidence
    storage locations. Also blocks rm -rf / patterns.
    """
    _RM_GUIDANCE = (
        " File deletion in case/evidence directories requires human action "
        "outside the AI session (forensic integrity control). "
        "Exit Claude Code, run the rm command directly, then return."
    )
    # its files: every word after "--", "-" alone, and any word not an option
    path_args, ended = [], False
    for a in args:
        if ended or a == "-" or not a.startswith("-"):
            path_args.append(a)
        elif a == "--":
            ended = True
    case_dir = _case(case_dir)
    for arg in path_args:
        resolved = str(Path(_at(arg, base)).resolve())
        if resolved == "/":
            raise ValueError("Blocked: rm targeting filesystem root")
        for protected in _get_protected_dirs():
            if (
                resolved == protected
                or resolved.startswith(protected + "/")
                or protected.startswith(resolved.rstrip("/") + "/")
            ):
                raise ValueError(
                    f"Blocked: rm in protected directory '{protected}'." + _RM_GUIDANCE
                )
        if case_dir:
            case_resolved = str(Path(case_dir).resolve())
            if (
                resolved == case_resolved
                or resolved.startswith(case_resolved + "/")
                or case_resolved.startswith(resolved.rstrip("/") + "/")
            ):
                raise ValueError("Blocked: rm in case directory." + _RM_GUIDANCE)


# Case records, as protected by the Bash case-data guard hook
# (claude-code/shared/hooks/case-data-guard.sh). Keep the two lists the same.
_CASE_RECORDS = frozenset(
    {
        "findings.json",
        "timeline.json",
        "approvals.jsonl",
        "iocs.json",
        "evidence.json",
        "evidence-verified.json",
        "evidence.json.lock",
        "todos.json",
        "CASE.yaml",
        "actions.jsonl",
        "pending-reviews.json",
        "host-observations.jsonl",
        "host-decisions.jsonl",
        "host-ops.json",
        "host-dictionary.yaml",
    }
)
_WRAPPERS = frozenset({"sudo", "nice", "nohup", "time", "timeout", "stdbuf"})
# A wrapper's options that take the next argument as their value
_VALUE_OPTS = {
    "sudo": frozenset(
        {
            "-u",
            "-g",
            "-C",
            "-h",
            "-p",
            "-U",
            "-r",
            "-t",
            "-D",
            "-R",
            "-T",
            "--user",
            "--group",
            "--close-from",
            "--host",
            "--prompt",
            "--other-user",
            "--role",
            "--type",
            "--chdir",
            "--chroot",
            "--command-timeout",
        }
    ),
    "timeout": frozenset({"-s", "-k", "--signal", "--kill-after"}),
    "nice": frozenset({"-n", "--adjustment"}),
    "stdbuf": frozenset({"-i", "-o", "-e", "--input", "--output", "--error"}),
    "time": frozenset({"-o", "-f", "--output", "--format"}),
}


def _takes_next(opt: str, takes_value: frozenset[str]) -> bool:
    """Whether a wrapper option takes the next argument as its value: a value
    option, a long one that abbreviates one (getopt_long takes --us as --user;
    a prefix of more than one too, and --us=root takes none), or a short
    cluster (-Eu) whose first value letter is its last."""
    if opt in takes_value:
        return True
    if opt.startswith("--"):
        # Named limit: a no-value long option whose full name is a prefix of a
        # value option would be read as taking a value; none of the wrappers
        # has one, so what this reads is what the wrapper runs
        return (
            len(opt) > 2
            and "=" not in opt
            and any(v.startswith(opt) for v in takes_value if v[:2] == "--")
        )
    if not opt.startswith("-"):
        return False
    for i, letter in enumerate(opt[1:], 2):
        if "-" + letter in takes_value:
            return i == len(opt)  # -uroot: the value is attached
    return False


def split_wrappers(
    command: list[str],
) -> tuple[list[tuple[str, list[str]]], list[str]]:
    """Each wrapper the command starts with (sudo, timeout, nice, nohup,
    stdbuf, time), outermost first, with its own words: its name, its options,
    their values and timeout's duration; and the command past them."""
    cmd = list(command)
    layers: list[tuple[str, list[str]]] = []
    while cmd and (wrapper := os.path.basename(cmd[0])) in _WRAPPERS:
        words = [cmd.pop(0)]
        takes_value = _VALUE_OPTS.get(wrapper, frozenset())
        while cmd and (cmd[0].startswith("-") or "=" in cmd[0]):
            opt = cmd.pop(0)
            words.append(opt)
            if opt == "--":
                break
            if _takes_next(opt, takes_value) and cmd:
                words.append(cmd.pop(0))  # its value: sudo -u root, timeout -s KILL
        if wrapper == "timeout" and cmd:
            words.append(cmd.pop(0))  # the duration
        layers.append((wrapper, words))
    return layers, cmd


def unwrap(command: list[str]) -> list[str]:
    """The command past its wrappers (sudo, timeout, nice, nohup, stdbuf,
    time), their options and their option values."""
    return split_wrappers(command)[1]


def _case_data_roots(case_dir: str) -> list[tuple[str, list[str]]]:
    """The rm guard's roots, each with the leading parts a path under it gets."""
    roots = [(_get_protected_dirs()[0], [])]
    if case_dir:  # the run's case, also when it is outside the cases dir
        real = os.path.realpath(case_dir)
        roots.append((real, [os.path.basename(real)]))
    return roots


def _harms_case_data(path: str, roots, new_ok: bool = False) -> bool:
    """Whether deleting or overwriting path harms protected case data."""
    real = os.path.realpath(path)
    return any(_harms_under(real, root, lead, new_ok) for root, lead in roots)


def _harms_under(real: str, root: str, lead: list[str], new_ok: bool) -> bool:
    if real == "/" or root.startswith(real.rstrip("/") + "/"):
        return True  # an ancestor of a protected root
    if real != root and not real.startswith(root + "/"):
        return False
    parts = lead + [x for x in real[len(root) :].split("/") if x]
    if not parts:  # the cases root
        return True
    if len(parts) == 1:  # a case root, while it holds anything
        return os.path.isdir(real) and bool(os.listdir(real))
    top = parts[1]
    if top == "audit" or (top in _CASE_RECORDS and len(parts) == 2):
        return True
    if top == "evidence":
        if len(parts) == 2:  # evidence/ itself, while it holds anything
            return os.path.isdir(real) and bool(os.listdir(real))
        return os.path.lexists(real) or not new_ok
    return False


# --- rsync, zip and git clean ------------------------------------------------
# The same function (public names) is in claude-code/shared/hooks/case-data-guard.sh;
# a test holds the two to the same verdicts.
_RSYNC_VALUE = {
    "--rsh",
    "--filter",
    "--exclude",
    "--include",
    "--exclude-from",
    "--include-from",
    "--files-from",
    "--backup-dir",
    "--suffix",
    "--log-file",
    "--log-file-format",
    "--partial-dir",
    "--temp-dir",
    "--compare-dest",
    "--copy-dest",
    "--link-dest",
    "--chmod",
    "--chown",
    "--usermap",
    "--groupmap",
    "--rsync-path",
    "--password-file",
    "--out-format",
    "--max-size",
    "--min-size",
    "--bwlimit",
    "--timeout",
    "--contimeout",
    "--port",
    "--sockopts",
    "--iconv",
    "--remote-option",
    "--modify-window",
    "--block-size",
    "--max-delete",
    "--checksum-choice",
    "--compress-choice",
    "--compress-level",
    "--skip-compress",
    "--info",
    "--debug",
    "--stop-after",
    "--stop-at",
    "--outbuf",
    "--max-alloc",
    "--write-batch",
    "--only-write-batch",
    "--read-batch",
    "--address",
    "--protocol",
    "--copy-as",
    "--early-input",
    "--zc",
    "--zl",
}
_ZIP_VALUE = {
    "-b",
    "-n",
    "-t",
    "-tt",
    "-P",
    "-O",
    "-Z",
    "-s",
    "-sp",
    "--temp-path",
    "--suffixes",
    "--from-date",
    "--before-date",
    "--password",
    "--output-file",
    "--compression-method",
    "--split-size",
    "--logfile-path",
}
_GIT_VALUE = {
    "-C",
    "-c",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--super-prefix",
    "--config-env",
}


def _more_targets(name, words, isdir):
    """(path, new_ok, what) for each path rsync, zip or git clean would delete
    (new_ok False) or overwrite (new_ok True): rsync's destination with any
    --del* option, each source with --remove-source-files, and what it copies
    onto; the archive zip changes (or its -O file) and, with -m, its sources;
    the folder git clean runs in, or its pathspecs (unless -n). A word with a
    colon before any slash, or rsync://, is a remote rsync path, not checked."""
    out = []
    if name == "rsync":
        pos, opts, it, dd = [], set(), iter(words), False
        for a in it:
            if dd or a == "-" or not a.startswith("-"):
                pos.append(a)
            elif a == "--":
                dd = True
            elif a.startswith("--"):
                k = a.split("=", 1)[0]
                opts.add(k)
                if "=" not in a and k in _RSYNC_VALUE:
                    next(it, None)
            else:
                for i, c in enumerate(a[1:]):
                    # takes a value: the rest of the word, or the next one
                    if c in "efTMB":
                        if i == len(a) - 2:
                            next(it, None)
                        break
        local = [
            p for p in pos if not (p.startswith("rsync://") or re.match(r"[^/]*:", p))
        ]
        if len(pos) >= 2 and pos[-1] in local:
            *srcs, dst = pos
            if any(o.startswith("--del") for o in opts):
                out.append((dst, False, "rsync --delete in"))
            into = isdir(dst)
            for s in srcs:  # src/ copies its contents into dst itself
                base_name = "" if s.endswith("/") else os.path.basename(s)
                out.append(
                    (os.path.join(dst, base_name) if into else dst, True, "rsync onto")
                )
        if "--remove-source-files" in opts:
            out += [
                (s, False, "rsync --remove-source-files on")
                for s in local[:-1]
                if len(pos) >= 2
            ]
    elif name == "zip":
        pos, it, move, other = [], iter(words), False, None
        for a in it:
            if a in _ZIP_VALUE:
                v = next(it, None)
                if a in ("-O", "--output-file"):
                    other = v
            elif a.startswith("--output-file="):
                other = a.split("=", 1)[1]
            elif a == "--move" or (a[:1] == "-" and a[:2] != "--" and "m" in a[1:]):
                move = True
            elif a == "-" or not a.startswith("-"):
                pos.append(a)
        if pos and pos[0] != "-":
            archive = other or pos[0]
            out.append((archive, True, "zip changes"))
            # zip adds .zip to a name without one
            if "." not in os.path.basename(archive):
                out.append((archive + ".zip", True, "zip changes"))
            if move:
                out += [(s, False, "zip -m removes") for s in pos[1:]]
    elif name == "git":
        cur, tree, it, sub = ".", None, iter(words), None
        for a in it:
            if a in _GIT_VALUE:
                v = next(it, None) or ""
                if a == "-C":
                    cur = os.path.join(cur, v)
                elif a == "--work-tree":
                    tree = v
            elif a.startswith("--work-tree="):
                tree = a.split("=", 1)[1]
            elif not a.startswith("-"):
                sub = a
                break
        if sub == "clean":
            dry, specs, dd = False, [], False
            for a in it:
                if dd or not a.startswith("-"):
                    specs.append(a)
                elif a == "--":
                    dd = True
                elif a == "--dry-run":
                    dry = True
                elif a == "--exclude":
                    next(it, None)
                elif not a.startswith("--"):
                    for i, c in enumerate(a[1:]):
                        if c == "e":
                            if i == len(a) - 2:
                                next(it, None)
                            break
                        dry = dry or c == "n"
            if not dry:
                top = os.path.join(cur, tree) if tree else cur
                out += [
                    (
                        os.path.join(top, "" if s.startswith(":") else s),
                        False,
                        "git clean in",
                    )
                    for s in specs
                ] or [(top, False, "git clean in")]
    return out


# A BitLocker recovery password: eight groups of six digits
_RECOVERY_KEY = re.compile(r"(?<!\d)\d{6}(?:-\d{6}){7}(?!\d)")
# libyal's FUSE tools that take a secret as an option: the letters that take
# one (recovery password, password, keys) and every letter that takes a value
_SECRET_OPTIONS = {
    "bdemount": ("kpr", "koprsX"),
    "fvdemount": ("kpr", "kopreX"),
    "luksdemount": ("kp", "kopX"),
}
_KEY_GUIDANCE = (
    " A secret on a command line lands in the case audit. To open a BitLocker "
    "disk, register the image and its recovery key file and run vhir-mount-image "
    "IMAGE MOUNT_DIR --recovery-key-file KEYFILE: it reads the key from the file."
)


def validate_no_secret_on_command_line(command: list[str]) -> None:
    """Refuse a command that holds a BitLocker recovery password anywhere in
    its words, or gives bdemount (and its kin) a key, password or recovery
    password as an option, however clustered (-r KEY, -rKEY, -Xallow_other -r)."""
    if any(_RECOVERY_KEY.search(str(w)) for w in command):
        raise ValueError(
            "Blocked: a BitLocker recovery password in the command." + _KEY_GUIDANCE
        )
    cmd = unwrap(command)
    if not cmd:
        return
    name = os.path.basename(cmd[0])
    if name not in _SECRET_OPTIONS:
        return
    secret, takes_value = _SECRET_OPTIONS[name]
    words = iter(cmd[1:])
    for w in words:
        if w == "--":
            break
        if not w.startswith("-") or w.startswith("--") or w == "-":
            continue
        for i, ch in enumerate(w[1:]):
            if ch in secret:
                raise ValueError(
                    f"Blocked: {name} -{ch} takes a secret." + _KEY_GUIDANCE
                )
            if ch in takes_value:
                if i == len(w) - 2:  # its value is the next word
                    next(words, None)
                break


def validate_case_data_targets(
    command: list[str], base: str | None = None, case_dir: str | None = None
) -> None:
    """Refuse commands that delete or overwrite case records, audit/ or evidence.

    Moving other files into the case's DELETE/ directory, filing new files
    into evidence/, and reading anything stay allowed. A best-effort check of
    the listed commands (no shell runs here, so there are no redirections),
    as the command or behind the wrappers unwrap reads: rm, shred, unlink and
    truncate on a path, tee onto one, mv from or onto one, and cp, install
    and ln onto one (a folder given as -t DIR or --target-directory
    included); rsync, zip and git clean as _more_targets reads them; when
    that path resolves to case records, audit/, evidence files or a folder
    that holds them.
    """
    cmd = unwrap(command)
    if not cmd:
        return
    name = os.path.basename(cmd[0])
    args, dd, tdir, no_t, it = [], False, None, False, iter(cmd[1:])
    for a in it:
        if a == "--" and not dd:
            dd = True
        elif not dd and (
            a == "--no-target-directory"
            or (a[:2] != "--" and a[:1] == "-" and "T" in a)
        ):
            no_t = True
        elif not dd and a in ("-t", "--target-directory"):
            tdir = next(it, None)
        elif not dd and a.startswith("--target-directory="):
            tdir = a.split("=", 1)[1]
        elif dd or not a.startswith("-"):
            args.append(a)
    if tdir is not None:
        args.append(tdir)
    args = [_at(a, base) for a in args]
    roots = _case_data_roots(_case(case_dir))
    bad = []
    if name in ("rm", "shred", "unlink", "truncate", "tee"):
        bad = [a for a in args if _harms_case_data(a, roots, new_ok=name == "tee")]
    elif name in ("mv", "cp", "install", "ln") and len(args) >= 2:
        dst = args[-1]
        into = not no_t and os.path.isdir(dst)
        for s in args[:-1]:
            if name == "mv" and _harms_case_data(s, roots):
                bad.append(s)
            tgt = os.path.join(dst, os.path.basename(s)) if into else dst
            if _harms_case_data(tgt, roots, new_ok=True):
                bad.append(tgt)
    elif name in ("rsync", "zip", "git"):
        isdir = lambda p: os.path.isdir(_at(p, base))  # noqa: E731
        for p, new_ok, _what in _more_targets(name, cmd[1:], isdir):
            if _harms_case_data(_at(p, base), roots, new_ok=new_ok):
                bad.append(p)
    if bad:
        raise ValueError(
            f"Blocked: {name} would delete or overwrite case data at '{bad[0]}'. "
            "Case records, audit/ and evidence files are protected; move other "
            "files to the case's DELETE/ directory instead."
        )


_BLOCKED_DIRECTORIES = (
    *SYSTEM_DIRS,  # /etc, /proc, /sys, /dev, /boot, /var/lib/vhir
    os.path.expanduser("~/.vhir"),
    os.path.expanduser("~/.ssh"),
    os.path.expanduser("~/.claude.json"),
    os.path.expanduser("~/.config/opencti-mcp"),
    os.path.expanduser("~/.claude"),
    os.path.expanduser("~/.agents"),  # the deployed skills Codex reads
    os.path.expanduser("~/.codex"),  # Codex's profile and agents
)

# Exceptions within blocked directories (evidence data, not config)
_BLOCKED_EXCEPTIONS = (
    os.path.expanduser("~/.vhir/cases"),
    os.path.expanduser("~/.vhir/hayabusa-output"),
)


def is_output_flag(flag: str, output_flags: frozenset, tool: str = "") -> bool:
    """Whether ``flag`` names one of ``output_flags`` (``tool``'s): itself, or
    a long option that abbreviates one (getopt_long takes --out as --output;
    a prefix of more than one is held too), also as a getopt_long_only
    program spells it (nmap -json): its own one-dash ones (-oN) match as given.
    For a program that folds its option names (exiftool), any case, and a run
    of digits, + and ! after the name, in any order, dropped (-W+! and -w!+
    are -w, -efile3! is -efile)."""
    if tool in _get_policy().get("folded_option_tools", ()):
        flag = re.sub(r"[\d+!]+$", "", flag.lower())
        output_flags = frozenset(o.lower() for o in output_flags)
    if flag in output_flags:
        return True
    flag = _as_long_option(flag, tool)
    if flag in output_flags:
        return True
    if not flag.startswith("--") or len(flag) < 3:
        return False
    return any(o.startswith(flag) for o in output_flags if o.startswith("--"))


def attached_output(arg: str, output_flags: frozenset, tool: str = "") -> str | None:
    """The path attached to a one-dash output flag in ``arg`` (-o<path>,
    nmap's -oN<path>), by the longest such flag. In a cluster of short options
    (-uo<path>) the first letter that is an output flag takes the rest of the
    word, and "" when nothing follows it (-ro): the next word is the path.
    None when there is none. Named limit: a letter before it that takes a value
    is read as a switch, so its value's rest is held as an output too."""
    if arg.startswith("--") or arg[:1] != "-":
        return None
    flags = [
        f
        for f in output_flags
        if f[:1] == "-" and f[1:2] != "-" and len(arg) > len(f) and arg.startswith(f)
    ]
    if flags:
        # nmap's -oN<path> is held as <path>, by the longest flag; nmap itself
        # refuses an attached -oN<path> and writes no file
        return arg[len(max(flags, key=len)) :]
    p = _get_policy()
    if (
        tool in p.get("long_only_tools", ())
        or tool in p.get("prefix_option_tools", ())
        or tool in p.get("word_option_tools", ())
    ):
        # a one-dash word is one long option for these (nmap -json), or one
        # switch (7z -so): no letter in it is an output flag
        return None
    return option_value(arg, output_flags)


def get_input_flags(tool: str = "") -> frozenset:
    """``tool``'s options whose value is a file it reads (grep -f)."""
    return _get_policy().get("tool_input_flags", {}).get(tool, frozenset())


def get_comma_output_flags(tool: str = "") -> frozenset:
    """``tool``'s long options whose value is "<name>,<folder>", the folder
    an output (tshark --export-objects http,<folder>)."""
    return _get_policy().get("tool_comma_output_flags", {}).get(tool, frozenset())


def get_text_flags(tool: str = "") -> frozenset:
    """``tool``'s options whose value is text, never a path (tshark -Y)."""
    return _get_policy().get("tool_text_flags", {}).get(tool, frozenset())


def get_no_value_options(tool: str = "") -> frozenset:
    """``tool``'s options that take no value (tshark -V), for a tool with
    text options."""
    return _get_policy().get("tool_no_value_options", {}).get(tool, frozenset())


def value_may_follow(word: str | None, text_flags, no_value) -> bool:
    """Whether the word after ``word`` may be its value (tshark -r <file>).
    It can't when ``word`` is no option word, "-" or "--", an option that
    takes no value (``no_value``; a one-dash cluster all of whose letters
    are), one with "=", or a text option with its text in it (-Y<filter>).
    After any other it may, so a word there is read as any word is (fail
    closed)."""
    if not word or word[:1] != "-" or word in ("-", "--"):
        return False
    if word not in text_flags and text_value(word, text_flags) is not None:
        return False
    if word.startswith("--"):
        return "=" not in word and word not in no_value
    return not all("-" + c in no_value for c in word[1:])


def text_value(arg: str, text_flags: frozenset) -> str | None:
    """The text ``arg`` gives one of ``text_flags``: what follows a one-dash
    one at the word's start (-Y<filter>) or a two-dash one's "=" ("" for
    --display-filter=, which getopt takes as its value: the next word is no
    text); "" too when the word is the option alone, which alone takes the
    next word as its text; None when it gives none. A cluster that ends in
    one (-qY<x>) gives none (over-hold only)."""
    for flag in text_flags:
        if flag[1:2] == "-":
            if arg == flag:
                return ""
            if arg.startswith(flag + "="):
                return arg[len(flag) + 1 :]
        elif arg.startswith(flag):
            return arg[len(flag) :]
    return None


def attached_input(arg: str, input_flags: frozenset) -> str | None:
    """The path attached to an input option (a tool's ``input_flags``) in a
    one-dash word, read as an attached output is (attached_output), and as a
    cluster even for a tool that reads a one-dash long option (gawk -nf<path>):
    the whole rest after the option's letter (grep -fsub/x is sub/x; -if/etc/x
    is /etc/x, -i a switch). None when there is none or nothing follows it (the
    next word is the path, checked as any word is). Named limit: a letter
    before it that takes a value (grep -e<pattern>) is read as a switch, so a
    pattern with that letter in it may be held as a path."""
    if arg.startswith("--") or arg[:1] != "-" or not input_flags:
        return None
    flags = [
        f
        for f in input_flags
        if f[:1] == "-" and f[1:2] != "-" and len(arg) > len(f) and arg.startswith(f)
    ]
    if flags:
        return arg[len(max(flags, key=len)) :]
    return option_value(arg, input_flags) or None


def attached_paths(arg: str) -> Iterator[str]:
    """For a tool with no input options listed: in a one-dash word, each part
    from its third character on that starts with "/", "~" or "../" (tshark
    -r/x is /x; tar -tf../x is ../x), any of which may be a path it reads:
    each is checked, so one that is a value's tail may be held (over-hold
    only). Given one at a time, so the checks stop at the first refusal and
    never hold them all; in a run of slashes only the tail from its last one
    (//etc/x names /etc/x)."""
    if arg.startswith("--") or arg[:1] != "-":
        return
    for i in range(2, len(arg)):
        if arg[i] == "/" and arg[i + 1 : i + 2] == "/":
            continue
        if arg[i] in "/~" or arg.startswith("../", i):
            yield arg[i:]


def option_value(arg: str, flags) -> str | None:
    """In a one-dash word, a cluster of short options (-uo<x>), what follows
    the first letter that is one of ``flags``: the rest of the word, or ""
    when nothing does (the next word is its value); None when no letter is."""
    if arg[:1] != "-" or arg.startswith("--"):
        return None
    for i, letter in enumerate(arg[1:], 2):
        if "-" + letter in flags:
            return arg[i:]
        if not letter.isalnum():
            return None
    return None


def get_preference_flags(tool: str = "") -> frozenset:
    """``tool``'s options that take a name:value preference (tshark -o)."""
    return _get_policy().get("tool_preference_flags", {}).get(tool, frozenset())


def preference_path(pref: str) -> str | None:
    """The path a name:value preference writes to (tshark's tls.debug_file:x):
    its value, when the name has "file" in it, any case; else None. White space
    before the value is dropped, so the path held is the one the value names."""
    name, colon, value = pref.partition(":")
    value = value.lstrip()
    return value if colon and value and "file" in name.lower() else None


def get_output_flags(tool: str = "") -> frozenset:
    """The flags whose value is an output path, for `tool`: the global ones,
    less those that are a switch for it (`grep -o`), plus its own (`tshark -w`)."""
    p = _get_policy()
    switches = p.get("tool_switch_flags", {}).get(tool, frozenset())
    return (p["output_flags"] - switches) | p.get("tool_output_flags", {}).get(
        tool, frozenset()
    )


# Directories blocked for output (superset of _BLOCKED_DIRECTORIES)
_OUTPUT_BLOCKED_DIRECTORIES = _BLOCKED_DIRECTORIES + (
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/var",
    "/home",
)


def validate_output_path(
    path: str, base: str | None = None, case_dir: str | None = None
) -> str:
    """Validate that an output path is safe to write to.

    Stricter than validate_input_path. When VHIR_CASE_DIR is set, the
    output path must be inside the case directory. When not set, only
    /tmp and the current working directory are allowed.

    Protected paths and the home folder's dot-files come first, case or no
    case. Then case-dir containment, so that case directories under /home
    are allowed.
    """
    resolved = str(Path(_at(path, base)).resolve())
    _refuse_protected(path, resolved)
    _refuse_home_settings_write(path, resolved)

    # Case-dir containment: if inside case dir, it's allowed
    case_dir = _case(case_dir)
    if case_dir:
        case_resolved = str(Path(case_dir).resolve())
        if resolved == case_resolved or resolved.startswith(case_resolved + "/"):
            return resolved
        raise ValueError(
            f"Output path '{path}' leads outside the case directory '{case_resolved}'"
        )

    # No case dir: allow /tmp and cwd before checking blocked dirs
    if resolved.startswith("/tmp/") or resolved == "/tmp":
        return resolved
    cwd = str(Path(base or Path.cwd()).resolve())
    if resolved == cwd or resolved.startswith(cwd + "/"):
        return resolved

    # Block system directories
    for blocked in _OUTPUT_BLOCKED_DIRECTORIES:
        if resolved == blocked or resolved.startswith(blocked + "/"):
            raise ValueError(
                f"Output denied: path '{path}' leads inside blocked directory "
                f"'{blocked}'"
            )

    raise ValueError(
        f"Output denied: path '{path}' leads outside /tmp and the current "
        "working directory. Without an active case, output is only allowed "
        "in /tmp or the current working directory"
    )


def validate_input_path(path: str, base: str | None = None) -> str:
    """Validate that an input file path is not under a protected path.

    Resolves symlinks, then checks against a blocklist of sensitive system
    directories. Also parses flag=value arguments and validates the value
    portion as a path. Raises ValueError if the resolved path falls within
    a blocked directory. Returns the resolved path string if valid.
    """
    # Handle flag=value arguments: validate the value portion as a path, and
    # the whole as a file so named (an option's value: grep -f-link=x)
    if "=" in path and path.startswith("-"):
        validate_named_file(path, base)
        value = path.split("=", 1)[1]
        return validate_input_path(value, base) if value else path

    resolved = str(Path(_at(path, base)).resolve())
    _refuse_protected(path, resolved)
    return resolved


# The longest path a program can open (Linux PATH_MAX, its NUL included)
_PATH_MAX = 4096


def validate_named_file(word: str, base: str | None = None) -> None:
    """A word that starts with "-" may be a file so named, given as an
    option's value (grep -f -link=x, --file=-link=x and -if-link=x read the
    file "-link=x"): checked whole, as a bare name is, never split at "=".
    A word of PATH_MAX bytes or more names no file a program can open."""
    if len(os.fsencode(word)) < _PATH_MAX:
        _refuse_protected(word, str(Path(_at(word, base)).resolve()))


def _refuse_protected(path: str, resolved: str) -> None:
    """Refuse a path under a protected path, its exceptions (evidence data)
    excepted: read or written."""
    for blocked in _BLOCKED_DIRECTORIES:
        if (
            resolved == blocked
            or resolved.startswith(blocked + "/")
            or resolved.startswith(blocked + ".vhir-backup-")  # vhir's own copies
        ):
            # Check if path falls within an allowed exception (evidence data)
            if any(
                resolved == exc or resolved.startswith(exc + "/")
                for exc in _BLOCKED_EXCEPTIONS
            ):
                return  # Allowed exception
            raise ValueError(
                f"Refused (not a tool failure): path '{path}' leads under "
                f"protected path '{blocked}'. "
                f"{_refusal_reason(blocked)} To change your call: drop that "
                "path and go on without it, or use a path in the case's "
                "evidence folders. Don't read it another way."
            )


def _refuse_home_settings_write(path: str, resolved: str) -> None:
    """Refuse a write to a dot-file or dot-folder directly in the home folder
    (~/.bashrc, ~/.config/...) that the protected paths don't name (those
    decide, with their exceptions): they hold the login's settings.

    Named limits: a case folder kept under such a dot-folder (~/.cases/C) has
    every output refused, as it comes before the case check; a protected
    path's refusal, shared with the input check, says "read" for a write too;
    and tools read their own config files from home (~/.ExifTool_config,
    ~/.ssh/config): writes there are refused."""
    home = os.path.expanduser("~").rstrip("/")
    if not home or not resolved.startswith(home + "/"):
        return
    name = resolved[len(home) + 1 :].split("/")[0]
    entry = f"{home}/{name}"
    if name.startswith(".") and entry not in _BLOCKED_DIRECTORIES:
        raise ValueError(
            f"Refused (not a tool failure): path '{path}' leads under "
            f"'{entry}', a dot-file or dot-folder in the home folder: it holds "
            "the login's settings, and tools don't write there. "
            "To change your call: write into the case folder instead."
        )


def _refusal_reason(blocked: str) -> str:
    """What a protected path holds, said plainly to the agent it refuses."""
    if blocked in SYSTEM_DIRS:
        return "It is a system folder, not evidence, and tools don't read it."
    if blocked == os.path.expanduser("~/.agents"):
        return (
            "It holds the AI client's skills, and tools don't read it: a skill "
            "reaches you through your client, and a sub-agent's instructions "
            "are already complete."
        )
    return (
        "It holds Valhuntir's or the AI client's own configuration or "
        "credentials, not evidence, and tools don't read it; the "
        "investigation doesn't need it."
    )
