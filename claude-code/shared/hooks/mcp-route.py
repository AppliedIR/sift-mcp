"""Whether a shell command has an MCP route, for the audit hooks.

The audit hook loads this file and calls route(command) in its own process.
Run as `python3 -I mcp-route.py`, it reads the command on stdin. When it runs
an executable in mcp-routes.tsv (beside this file), the route is one object:
{"mcp_route", "tool", "command", "advisory"} (printed as JSON when run).
Otherwise None (nothing printed). Exits 0 either way: the hooks mark and
advise, never block. Standard library only.

Every simple command is looked at, by its executable's basename: those split
by ; && || | & and newlines, after a loop body's do, the wrappers below
(timeout with its duration) and VAR=value prefixes. The first routed one marks
the line. Not scanned: $( ), backticks, if and while bodies, what xargs, find
-exec, bash -c or sh -c runs, or a script or another interpreter. A heredoc
body's lines are read as commands.
"""

import json
import re
import shlex
import sys
from pathlib import Path

# each wrapper, and its options that take a separate value
WRAPPERS = {
    "sudo": {"-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-T", "-U"},
    "env": {"-u", "-C", "-S"},
    "nice": {"-n"},
    "nohup": set(),
    "time": {"-f", "-o"},
    "command": set(),
    "exec": {"-a"},
    "timeout": {"-s", "-k"},
}
ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
SEPARATORS = set(";&|\n")


def _routes():
    out = {}
    try:
        text = Path(__file__).with_name("mcp-routes.tsv").read_text(encoding="utf-8")
    except OSError:
        return out
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) >= 2:
            out[parts[0]] = (parts[1], parts[2] if len(parts) > 2 else "")
    return out


def _commands(command):
    """Each simple command's words, split on ; && || | & and newlines."""
    lex = shlex.shlex(command, posix=True, punctuation_chars=";&|\n")
    lex.whitespace, lex.commenters, lex.whitespace_split = " \t\r", "", True
    try:
        tokens = list(lex)
    except ValueError:  # an unclosed quote
        tokens = re.findall(r"[;&|\n]+|[^\s;&|]+", command)
    words = []
    for token in [*tokens, ";"]:
        if token and set(token) <= SEPARATORS:
            if words:
                yield words
            words = []
        else:
            words.append(token)


def _executable(words):
    words = words[1:] if words[:1] == ["do"] else words  # a loop body
    while words:
        w = words[0]
        if ASSIGNMENT.match(w):
            words = words[1:]
        elif w.rsplit("/", 1)[-1] in WRAPPERS:
            takes_value = WRAPPERS[w.rsplit("/", 1)[-1]]
            words = words[1:]
            while words and (words[0].startswith("-") or ASSIGNMENT.match(words[0])):
                if words[0] == "--":
                    words = words[1:]
                    break
                words = words[2:] if words[0] in takes_value else words[1:]
            if w.rsplit("/", 1)[-1] == "timeout":
                words = words[1:]
        else:
            break
    return words


def route(command):
    """The route for a command, as the hooks report it, or None."""
    routes = _routes()
    for words in map(_executable, _commands(command)):
        if not words:
            continue
        name = words[0].rsplit("/", 1)[-1]
        key = f"vhir {words[1]}" if name == "vhir" and len(words) > 1 else name
        if key in routes:
            break
    else:
        return None
    mcp_route, tool = routes[key]
    server, _, mcp_tool = mcp_route.partition(" ")
    via = f"{server}'s {mcp_tool}" + (f" (catalog tool {tool})" if tool else "")
    return {
        "mcp_route": mcp_route,
        "tool": tool,
        "command": key,
        "advisory": (
            f"`{key}` has an MCP route: {via}. Prefer it: the call and its "
            "output go into the case audit, and a finding can cite its audit "
            "id. The shell stays allowed when the MCP tool can't do the job or "
            "the output is too large for it, never in place of a call that "
            "failed."
        ),
    }


if __name__ == "__main__":
    try:
        found = route(sys.stdin.read())
    except Exception:
        found = None
    if found:
        print(json.dumps(found))
