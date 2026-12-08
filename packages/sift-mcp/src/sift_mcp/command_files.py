"""The files a command names: what it reads and where it says it writes.

Read from the command itself, never from a list the caller gives: an input
is an argument naming an existing file or folder, bare or as the value of a
``--flag=value``; an output flag's value (also attached, ``-o<path>``) is
where the tool writes, never an input. dd-style operands (``if=``, ``of=``) are read the same way.
A ``file:`` URI names its file (sqlite3's ``file:x.db?mode=ro``); one with a
host other than localhost, no path, or a byte that isn't UTF-8 names none.
"""

from __future__ import annotations

import os
import re
import stat
from urllib.parse import unquote

from sift_mcp.security import (
    attached_output,
    get_comma_output_flags,
    get_preference_flags,
    is_output_flag,
    option_value,
    preference_path,
)

_DD_IN = frozenset({"if", "ifs"})
_DD_OUT = frozenset({"of", "ofs", "hof", "hofs", "log", "hlog", "mlog"})
_PYTHON = re.compile(r"python(3(\.\d+)?)?")
_PY_VALUE = frozenset({"--check-hash-based-pycs"})  # long options taking the next token


def absolute(path: str, base: str | None = None) -> str:
    """A relative path resolved against the run's working folder."""
    return path if os.path.isabs(path) else os.path.join(base or os.getcwd(), path)


def _uri_path(tok: str, bad: list | None = None) -> str | None:
    """The path a ``file:`` URI names, or None: another host, no path,
    sqlite's in-memory name, or a path that doesn't decode (`tok` goes on `bad`)."""
    rest = re.split(r"[?#]", tok[len("file:") :], maxsplit=1)[0]
    if rest.startswith("//"):
        host, slash, path = rest[2:].partition("/")
        if host not in ("", "localhost"):
            return None
        rest = slash + path
    if unquote(rest, errors="replace") != unquote(rest, errors="surrogateescape"):
        if bad is not None:
            bad.append(tok)  # a byte that isn't UTF-8: no file is told
        return None
    path = unquote(rest)
    return None if path in ("", ":memory:") else path


def _path(tok: str, base: str | None, bad: list | None = None) -> str | None:
    """A token as a path: a ``file:`` URI as the file it names."""
    if tok.startswith("file:"):
        p = _uri_path(tok, bad)
        return absolute(p, base) if p else None
    return absolute(tok, base)


def program(command: list[str], base: str | None = None) -> str | None:
    """The script a python interpreter runs: the first argument after its
    options when it names a regular file; None for ``-c``, ``-m`` or ``-``
    (stdin), or for any other program. ``-W``, ``-X`` and
    ``--check-hash-based-pycs`` take the next token as their value unless
    it's attached (``-Wignore``)."""
    if not command or not _PYTHON.fullmatch(os.path.basename(command[0])):
        return None
    skip = False
    for tok in command[1:]:
        if skip:
            skip = False
            continue
        if tok == "-":
            return None
        if tok.startswith("--"):
            skip = tok in _PY_VALUE
            continue
        if tok.startswith("-"):
            for i, ch in enumerate(tok[1:], 1):
                if ch in "cm":
                    return None  # the program is inline or a module
                if ch in "WX":
                    skip = i == len(tok) - 1  # the value is the next token
                    break
            continue
        path = absolute(tok, base)
        try:
            return path if stat.S_ISREG(os.stat(path).st_mode) else None
        except OSError:
            return None
    return None


def named(
    command: list[str], output_flags, base: str | None = None, bad: list | None = None
):
    """``(candidates, outputs)``: every path an argument names as something
    read, and every output flag's value, each made absolute against ``base``.
    An output flag is matched as run_command's path check matches it
    (abbreviated, nmap's -oN), and so is the folder of a "<name>,<folder>"
    value (tshark --export-objects http,<folder>). A ``file:`` URI read whose
    path doesn't decode goes on `bad`."""
    tool = os.path.basename(command[0]) if command else ""
    preference_flags = get_preference_flags(tool)
    comma_flags = get_comma_output_flags(tool)
    reads: list[str] = []
    writes: list[str] = []
    after_output_flag = after_preference = after_comma_output = False
    for tok in command[1:]:
        pref = tok if after_preference else option_value(tok, preference_flags)
        after_preference = not after_preference and pref == ""
        if pref and (p := preference_path(pref)) is not None:
            # tshark -o tls.debug_file:<path>. Named limit: one read
            # (tls.keylog_file) is recorded as an output only, as the path
            # check holds it as an output
            writes.append(absolute(p, base))
            continue
        if after_output_flag:
            after_output_flag = False
            writes.append(absolute(tok, base))
            continue
        if after_comma_output:  # <name>,<folder>: the folder is written
            after_comma_output = False
            if folder := tok.partition(",")[2]:
                writes.append(absolute(folder, base))
            continue
        if comma_flags and tok.startswith("--"):
            name, eq, rest = tok.partition("=")
            if is_output_flag(name, comma_flags, tool):
                after_comma_output = not eq
                if eq and (folder := rest.partition(",")[2]):
                    writes.append(absolute(folder, base))
                continue
        if tok.startswith("-"):
            if "=" in tok:
                flag, value = tok.split("=", 1)
                out = is_output_flag(flag, output_flags, tool)
                if value and (p := _path(value, base, None if out else bad)):
                    (writes if out else reads).append(p)
            elif is_output_flag(tok, output_flags, tool):
                after_output_flag = True
            elif (attached := attached_output(tok, output_flags, tool)) is not None:
                if attached:  # -o<path>, -oN<path>, -uo<path>
                    writes.append(absolute(attached, base))
                else:  # -ro: the next word
                    after_output_flag = True
            continue
        key, eq, value = tok.partition("=")
        if eq and value and key in _DD_OUT:
            writes.append(absolute(value, base))
        elif eq and value and key in _DD_IN:
            reads.append(absolute(value, base))
        elif tok and (p := _path(tok, base, bad)):
            reads.append(p)
    return reads, writes


def inputs(
    command: list[str], output_flags, base: str | None = None, bad: list | None = None
) -> list[str]:
    """The existing files and folders the command reads, once each, in order
    (and on `bad`, each ``file:`` URI it reads that names no file: it doesn't decode)."""
    seen: set[str] = set()
    out = []
    for p in named(command, output_flags, base, bad)[0]:
        if os.path.exists(p) and os.path.realpath(p) not in seen:
            seen.add(os.path.realpath(p))
            out.append(p)
    return out


def files_at(paths) -> dict[str, tuple[int, int, int, int]]:
    """Each regular file at or under the paths (symlinks not followed), with
    what tells a rewrite: (inode, size, mtime_ns, ctime_ns). ctime is there
    because a tool can put mtime back (utime) after rewriting a file in place
    at the same size; no caller can set ctime."""
    out: dict[str, tuple[int, int, int, int]] = {}

    def add(p: str) -> None:
        try:
            st = os.lstat(p)
        except OSError:
            return
        if stat.S_ISREG(st.st_mode):
            out[p] = (st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)

    for top in paths:
        if os.path.isdir(top) and not os.path.islink(top):
            for root, dirs, names in os.walk(top):
                dirs.sort()
                for n in sorted(names):
                    add(os.path.join(root, n))
        else:
            add(top)
    return out
