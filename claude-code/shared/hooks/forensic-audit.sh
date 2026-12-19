#!/bin/sh
# The audit hook: one line per tool event in the active case's
# audit/claude-code.jsonl, for every tool the client runs.
#   PostToolUse          the result, with its own audit_id
#   PostToolUseFailure   "failed", with the error
#   PermissionDenied     "denied", with the reason
#   PermissionRequest    "requested", with "hook_event": "PermissionRequest":
#                        a permission prompt was shown. A call refused there
#                        has no result line after it.
#   PreToolUse (Codex)   "requested": nothing has run yet
# A shell command's line has its command, a hash of the command and its
# output, and an excerpt. Every other tool's line names what it acted on
# (path, pattern, URL, query, skill, MCP server, subagent) with hashes and a
# byte count, never content. Every line has "tool", and "agent_id" when a
# subagent made the call.
# With --client codex (Codex's managed hooks): lines carry "client": "codex",
# "event" ("shell", "apply_patch" or "mcp"), "exit_status": "not given by Codex" on
# a shell command's completion line, and "outside_case" when the session runs
# outside the active case, and each run also records Codex's write_stdin text
# (codex-stdin-capture.sh), which no hook sees.
# A skill load also appends its line to the lookups log,
# ~/.vhir/logs/lookups.jsonl, with or without a case.
# With no case to write to, the line goes to ~/.vhir/logs/no-case-audit.jsonl
# with "case": null and the reason, and the model is told once per session.
# With --remote (a client machine's settings): the case lives on the SIFT,
# whose servers record Valhuntir's tool calls; the notice says only this
# machine's own actions stay local. With --lite (Valhuntir Lite's settings):
# the notice names Lite's own /case command, the way Lite sets a case.
# One Python process per event (isolated, -I). Never exits 2 (that would block).
PROG=$(
    cat <<'PY'
import datetime, hashlib, json, os, sys, time

HOOK_DIR = os.path.dirname(sys.argv[1])
ARGS = sys.argv[2:]
CLIENT = ARGS[1] if len(ARGS) > 1 and ARGS[0] == "--client" and ARGS[1] else "claude-code"
REMOTE = "--remote" in ARGS  # a client machine: the case lives on the SIFT
LITE = "--lite" in ARGS  # Valhuntir Lite: its cases come from its /case command
MAX = 2000
B32 = "0123456789abcdefghjkmnpqrstvwxyz"  # Crockford, for the ULID
AUDIT_FILE = "claude-code.jsonl"  # in the case's audit folder: the only case file written
LOGS = os.path.expanduser("~/.vhir/logs")  # outside any case:
LOOKUPS_LOG = "lookups.jsonl"  # each skill load
NO_CASE_LOG = "no-case-audit.jsonl"  # each call with no case to write to
NO_CASE_SOURCE = f"hook-{CLIENT}"  # the source of this hook's lines there
SHELL = ("Bash", "apply_patch")  # Codex sends apply_patch with a command too
RESULT_KEYS = ("audit_id", "output_hash", "output_excerpt", "output_bytes")
RESULT_EVENTS = ("PostToolUse", "PostToolUseFailure")  # can carry additionalContext


def text(v):
    """A payload value as a string, trailing newlines and NULs dropped (as the
    shell hook read it, so a command's line and hash are what they were)."""
    s = v if isinstance(v, str) else str(v)
    return s.replace("\x00", "").rstrip("\n")


def utf8(s):
    return s.encode("utf-8", "surrogatepass")


def canon(v):
    """The bytes a hash and byte count are taken over: a string's UTF-8, else
    its JSON with sorted keys."""
    if isinstance(v, str):
        return utf8(v)
    return utf8(json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False))


def sha(b):
    return hashlib.sha256(b).hexdigest()


def now(fmt="%Y-%m-%dT%H:%M:%SZ"):
    return datetime.datetime.now(datetime.timezone.utc).strftime(fmt)


def audit_id():
    """hook-<examiner>-<UTC date>-<ULID>: 48-bit milliseconds, 80 random bits,
    so parallel calls never share one."""
    examiner = os.environ.get("VHIR_EXAMINER", "")
    if not examiner:
        try:
            import pwd

            examiner = pwd.getpwuid(os.geteuid()).pw_name
        except (ImportError, KeyError):
            examiner = str(os.geteuid())
    n = (time.time_ns() // 1000000) << 80 | int.from_bytes(os.urandom(10), "big")
    ulid = "".join(B32[(n >> s) & 31] for s in range(125, -1, -5))
    return f"hook-{examiner}-{now('%Y%m%d')}-{ulid}"


def find_case():
    """(case folder, None, None), or (None, why there is none, the path tried)."""
    env = os.environ.get("VHIR_CASE_DIR", "")
    if env and os.path.isdir(env):
        return env, None, None
    pointer = os.path.expanduser("~/.vhir/active_case")
    if not os.path.isfile(pointer):
        return None, "no active case is set", None
    try:
        with open(pointer, "rb") as f:
            path = text(f.read().decode("utf-8", "surrogateescape"))
    except OSError:
        path = ""
    if not path:
        return None, "the active case file is empty", None
    if not path.startswith("/"):
        return None, "the active case is not an absolute path", path
    if not os.path.isdir(path):
        return None, "the active case folder does not exist", path
    return path, None, None


def kind_of(tool, ti):
    if tool.startswith("mcp__"):
        return "mcp"
    if tool in SHELL or (not tool and ti.get("command")):
        return "shell"
    return KINDS.get(tool, "other")


KINDS = {
    "Read": "read", "NotebookRead": "read", "Glob": "search", "Grep": "search",
    "Write": "write", "Edit": "write", "MultiEdit": "write", "NotebookEdit": "write",
    "WebFetch": "web", "WebSearch": "web", "Agent": "agent", "Task": "agent",
    "Skill": "skill",
}  # fmt: skip


def shell_fields(p, ti):
    """A command's fields, exactly as before: the hash is over the command and
    the response's text, the excerpt is its first 2000 bytes."""
    command = utf8(text(ti.get("command", "")))
    response = utf8(text(p.get("tool_response", "")))
    return {
        "command": command.decode("utf-8", "surrogateescape"),
        "output_hash": sha(command + response),
        "output_excerpt": response[:MAX].decode("utf-8", "surrogateescape")[:MAX],
        "output_bytes": len(response),
    }


def named(ti, *keys):
    return {out: text(ti[k])[:MAX] for k, out in keys if ti.get(k) not in (None, "")}


def tool_fields(kind, tool, p, ti):
    """What a non-shell call acted on, and hashes: never content."""
    if kind in ("read", "search"):
        f = named(ti, ("file_path", "path"), ("notebook_path", "path"), ("pattern", "pattern"),
                  ("path", "path"), ("glob", "glob"))  # fmt: skip
    elif kind == "write":
        f = named(ti, ("file_path", "path"), ("notebook_path", "path"), ("cell_id", "cell_id"))
        new = [ti[k] for k in ("content", "new_string", "new_source") if k in ti]
        if isinstance(ti.get("edits"), list):
            new = [e.get("new_string") for e in ti["edits"] if isinstance(e, dict)]
        if new:
            f["content_sha256"] = sha(canon(new[0] if len(new) == 1 else new))
    elif kind == "web":
        f = named(ti, ("url", "url"), ("query", "query"))
    elif kind == "agent":
        f = named(ti, ("description", "description"), ("subagent_type", "subagent_type"))
        f["prompt_sha256"] = sha(canon(ti.get("prompt", "")))
        r = p.get("tool_response")
        if isinstance(r, dict) and r.get("agentId"):
            f["spawned_agent_id"] = text(r["agentId"])
    elif kind == "skill":
        f = named(ti, ("skill", "skill"))
    else:  # an MCP call, or any other tool
        f = {}
        if kind == "mcp":
            server = p.get("mcp_server") or tool[5:].split("__", 1)[0]
            f["mcp_server"] = text(server)
        f["args_sha256"] = sha(canon(ti))
    if "tool_response" in p:
        response = canon(p["tool_response"])
        f.update(output_hash=sha(response), output_bytes=len(response))
    return f


def outcome(e, p, event, kind):
    """What became of the call: failed with its error, or denied with the
    reason. Codex's PostToolUse for a shell command carries no exit status, so
    the hook can't tell a failed command from a good one: its completion line
    says so."""
    if event == "PostToolUseFailure":
        e.update(event="failed", error=text(p.get("error", ""))[:MAX])
    elif event == "PermissionDenied":
        e.update(event="denied", denial_reason=text(p.get("reason", ""))[:MAX])
    elif CLIENT == "codex" and event == "PostToolUse" and kind == "shell" and (
        text(p.get("tool_name", "")) != "apply_patch"
    ):
        e["exit_status"] = "not given by Codex"


def load_route():
    """mcp-route.py beside this hook, run in this process; None without it."""
    path = os.path.join(HOOK_DIR, "mcp-route.py")
    if not os.path.isfile(path):
        return None
    import importlib.util

    spec = importlib.util.spec_from_file_location("mcp_route", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.route


def build_line(p, event, tool, ti, kind, case_dir):
    """The one audit line for this event, and the command's MCP route (or None).
    Every field of every client's line is set here."""
    requested = event in ("PreToolUse", "PermissionRequest")
    e = {
        "ts": now(),
        "source": "claude-code-hook",
        "tool_use_id": text(p.get("tool_use_id", "")),
        "audit_id": "" if requested else audit_id(),
    }
    try:
        e.update(shell_fields(p, ti) if kind == "shell" else tool_fields(kind, tool, p, ti))
    except Exception as exc:  # a call this hook can't read in full: still a line, saying so
        e["hook_error"] = f"this call's input could not be read in full ({type(exc).__name__})"
    cwd = text(p.get("cwd", ""))  # Claude Code sends it at the top level
    e.update(cwd=cwd, session_id=text(p.get("session_id", "")))
    outcome(e, p, event, kind)
    if CLIENT == "codex":
        # the kind of call (the full name stays in "tool"): an MCP call is "mcp"
        cat = "apply_patch" if tool == "apply_patch" else "mcp" if kind == "mcp" else "shell"
        e.update(client="codex", event=cat)
        if case_dir:
            case = os.path.realpath(case_dir)
            if cwd and not (os.path.realpath(cwd) + "/").startswith(case + "/"):
                e["outside_case"] = True
    route = None
    if kind == "shell":  # the command's MCP route: marked, never blocked
        try:
            find = load_route()
            route = find(e["command"]) if find else None
            if route:
                e.update(mcp_route=route["mcp_route"], mcp_tool=route.get("tool", ""))
        except BaseException:  # a lookup that fails, however, still leaves the line
            route = None
            e.pop("mcp_route", None)
            e.pop("mcp_tool", None)
    if requested:  # nothing has run yet
        for k in RESULT_KEYS:
            e.pop(k, None)
        e.update(call=e.pop("event", "shell" if kind == "shell" else kind), event="requested")
        if event == "PermissionRequest":  # every client's prompt line says so
            e["hook_event"] = "PermissionRequest"
    e["tool"] = tool
    if p.get("agent_id"):
        e["agent_id"] = text(p["agent_id"])
    return e, route


def append(path, line, mode=0o640):
    old = os.umask(0)  # a new file has this mode whatever the umask
    try:
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, mode)
    finally:
        os.umask(old)
    try:
        data = utf8(json.dumps(line) + "\n")
        while data:
            data = data[os.write(fd, data):]
    finally:
        os.close(fd)


def lookup_line(ti):
    """A skill load's line in the lookups log (keys as every lookups writer)."""
    case = None
    try:
        p = os.environ.get("VHIR_CASE_DIR", "")
        if not (p and os.path.isdir(p)):
            with open(os.path.expanduser("~/.vhir/active_case")) as f:
                p = f.read().strip()
        if p.startswith("/") and os.path.isdir(p):
            case = os.path.basename(p.rstrip("/"))
    except OSError:
        pass
    line = {"ts": now(), "source": "claude-code", "lookup": "Skill", "case": case,
            "args": {"skill": str(ti.get("skill", ""))[:120]}}  # fmt: skip
    os.makedirs(LOGS, exist_ok=True)
    append(os.path.join(LOGS, LOOKUPS_LOG), line, 0o600)


MARKER_DAYS = 30  # a session's notice marker is removed after this many days


def first_no_case_notice(session):
    """True the first time this session writes without a case. A call with
    no session id can't be told apart from another session's: it is told
    every time, rather than once ever. The first notice of a session removes
    the markers older than MARKER_DAYS, so the folder doesn't grow."""
    if not session:
        return True
    folder = os.path.join(LOGS, "no-case-notified")
    name = sha(utf8(session))[:32]
    try:
        os.makedirs(folder, exist_ok=True)
        os.close(os.open(os.path.join(folder, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    except FileExistsError:
        return False
    except OSError:
        return True  # can't remember it: tell the model again rather than never
    prune_markers(folder, keep=name)
    return True


def prune_markers(folder, keep):
    cutoff = time.time() - MARKER_DAYS * 86400
    try:
        with os.scandir(folder) as found:
            for f in found:
                try:
                    if f.name != keep and f.is_file(follow_symlinks=False) and (
                        f.stat(follow_symlinks=False).st_mtime < cutoff
                    ):
                        os.unlink(f.path)
                except OSError:
                    pass
    except OSError:
        pass


def no_case_notice(tool, reason):
    if REMOTE:  # Valhuntir's servers record their calls in the SIFT's case
        return (
            "Valhuntir audit: this machine's own actions (shell, files, web) are "
            "logged locally in ~/.vhir/logs/no-case-audit.jsonl, not in the case; "
            "Valhuntir tool calls are recorded in the case on the SIFT. "
            "(This notice is shown once per session.)"
        )
    if LITE:  # Lite's own case command (case-manager.sh init/open) sets the case
        return (
            f"Valhuntir audit: this {tool or 'tool'} call was not recorded in a case "
            f"audit trail ({reason}). Its audit line went to "
            "~/.vhir/logs/no-case-audit.jsonl. Until a case is active, nothing this "
            "session does is recorded in a case. Start or open one with /case init "
            "<name> or /case open <name>. (This notice is shown once per session.)"
        )
    return (
        f"Valhuntir audit: this {tool or 'tool'} call was not recorded in a case "
        f"audit trail ({reason}). Its audit line went to "
        "~/.vhir/logs/no-case-audit.jsonl, which no finding can cite. Until a case "
        "is active, nothing this session does is recorded in a case. Activate one "
        "first: case-mcp's case_activate, or `vhir case activate` in the examiner's "
        "terminal. (This notice is shown once per session.)"
    )


SEEN = {}  # what main() has read and said, for the last-resort line


def main():
    raw = sys.stdin.buffer.read()
    try:
        p = json.loads(raw)
    except ValueError:
        return
    if not isinstance(p, dict):
        return
    event = text(p.get("hook_event_name", ""))
    tool = text(p.get("tool_name", ""))
    SEEN.update(event=event, tool=tool, tool_use_id=p.get("tool_use_id"),
                session_id=p.get("session_id"))  # fmt: skip
    ti = p.get("tool_input") if isinstance(p.get("tool_input"), dict) else {}
    kind = kind_of(tool, ti)
    if not tool and kind != "shell":
        return  # not a tool event
    if tool == "Skill" and event in ("PostToolUse", ""):
        try:
            lookup_line(ti)
        except OSError:
            pass
    case_dir, reason, tried = find_case()
    e, route = build_line(p, event, tool, ti, kind, case_dir)
    if case_dir:
        audit_dir = os.environ.get("VHIR_AUDIT_DIR", "")
        if not (audit_dir and os.path.isdir(audit_dir)):
            audit_dir = os.path.join(case_dir, "audit")
        try:
            os.makedirs(audit_dir, exist_ok=True)
        except OSError:
            reason, tried = "the case audit folder can't be made", audit_dir
        else:
            try:
                append(os.path.join(audit_dir, AUDIT_FILE), e)
                SEEN["written"] = True
            except OSError:
                reason, tried = "the case audit file can't be written", audit_dir
    notes = []
    if route and event == "PostToolUse" and route.get("advisory"):
        notes.append(route["advisory"])
    if reason:
        # its source names the client's hook, as a server's line there names the server
        fallback = dict(e, source=NO_CASE_SOURCE, case=None, no_case_reason=reason)
        if tried:
            fallback["case_path"] = tried
        try:
            os.makedirs(LOGS, exist_ok=True)
            append(os.path.join(LOGS, NO_CASE_LOG), fallback, 0o600)
            SEEN["written"] = True
        except OSError:
            pass
        if event in RESULT_EVENTS and first_no_case_notice(e["session_id"]):
            notes.append(no_case_notice(tool, reason))
    if notes:
        out = {"hookEventName": event, "additionalContext": "\n\n".join(notes)}
        print(json.dumps({"hookSpecificOutput": out}), flush=True)
        SEEN["said"] = True
    # Codex: the write_stdin text typed since the last capture (a session
    # killed before its Stop hook loses none of it)
    if CLIENT == "codex" and event != "PreToolUse" and case_dir and not reason and e.get("command"):
        import subprocess

        script = os.path.join(HOOK_DIR or ".", "codex-stdin-capture.sh")
        subprocess.run(["bash", script], input=raw, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=False)  # fmt: skip


def hook_failed(exc):
    """Fail loud, never block: a tool event the hook failed on before writing
    its line still gets one in the no-case log, and the model is told."""
    if not SEEN.get("tool") or SEEN.get("written"):
        return  # not a tool event, or its line is already written
    why = f"the audit hook failed on this call ({type(exc).__name__})"
    line = {"ts": now(), "source": NO_CASE_SOURCE, "tool": SEEN["tool"],
            "tool_use_id": text(SEEN.get("tool_use_id") or ""),
            "session_id": text(SEEN.get("session_id") or ""),
            "case": None, "no_case_reason": why}  # fmt: skip
    os.makedirs(LOGS, exist_ok=True)
    append(os.path.join(LOGS, NO_CASE_LOG), line, 0o600)
    if SEEN.get("event") in RESULT_EVENTS and not SEEN.get("said"):
        said = (f"Valhuntir audit: {why}, so it may not be recorded in the case; "
                "a line went to ~/.vhir/logs/no-case-audit.jsonl.")  # fmt: skip
        out = {"hookEventName": SEEN["event"], "additionalContext": said}
        print(json.dumps({"hookSpecificOutput": out}), flush=True)


try:
    main()
except BaseException as exc:
    try:
        hook_failed(exc)
    except BaseException:
        pass
sys.exit(0)
PY
)
exec python3 -I -c "$PROG" "$0" "$@"
