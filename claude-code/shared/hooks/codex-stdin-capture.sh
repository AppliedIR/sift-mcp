#!/usr/bin/env bash
#
# Codex Stop hook (and run by the audit hook after each Codex call): records
# the text Codex typed into a running shell with write_stdin, which no hook
# sees. It reads the session's transcript (transcript_path) and appends one
# audit entry per write_stdin call it hasn't recorded yet, to the active
# case's claude-code.jsonl: "client": "codex", "event": "write_stdin", the
# text as "command" (its first 2000 characters, with its length and sha256
# when longer), and its transcript line. In code mode (Codex 0.163+) the
# call is a script run by the exec tool: the whole script is the command,
# marked "raw_input": true. The next run starts after the
# highest line recorded for that session in any case: a per-session cursor in
# ~/.vhir/codex-stdin/, so input already recorded in one case is never
# recorded again in the case made active after it. With no active case it
# writes nothing. Never blocks (always exits 0).
#
CAPTURE=$(
    cat <<'PY'
import datetime, hashlib, json, os, sys, time

MAX = 2000
B32 = "0123456789abcdefghjkmnpqrstvwxyz"  # Crockford, as forensic-audit.sh

try:
    payload = json.load(sys.stdin)
    session = str(payload.get("session_id", ""))
    transcript = str(payload.get("transcript_path", ""))
    cwd = str(payload.get("cwd", ""))
    case = os.environ.get("VHIR_CASE_DIR", "")
    if not (case and os.path.isdir(case)):
        with open(os.path.expanduser("~/.vhir/active_case")) as f:
            case = f.read().strip()
    if not (session and transcript and case.startswith("/") and os.path.isdir(case)):
        sys.exit(0)
    audit = os.environ.get("VHIR_AUDIT_DIR", "")
    if not (audit and os.path.isdir(audit)):
        audit = os.path.join(case, "audit")
        os.makedirs(audit, exist_ok=True)
    path = os.path.join(audit, "claude-code.jsonl")
    cursors = os.path.expanduser("~/.vhir/codex-stdin")
    cursor = os.path.join(cursors, hashlib.sha256(session.encode()).hexdigest()[:32])
    stored = 0
    try:
        with open(cursor) as f:
            stored = int(f.read().strip() or 0)  # recorded already, in whichever case
    except (OSError, ValueError):
        pass
    done = stored
    if os.path.exists(path):
        with open(path) as f:
            for ln in f:
                try:
                    e = json.loads(ln)
                except ValueError:
                    continue
                if e.get("event") == "write_stdin" and e.get("session_id") == session:
                    done = max(done, int(e.get("transcript_line", 0)))
    import pwd

    examiner = os.environ.get("VHIR_EXAMINER") or pwd.getpwuid(os.getuid()).pw_name
    real = os.path.realpath(case)
    outside = not (os.path.realpath(cwd) + "/").startswith(real + "/") if cwd else False
    out = []
    with open(transcript) as f:
        for n, ln in enumerate(f, 1):
            if n <= done or "write_stdin" not in ln:
                continue
            try:
                p = json.loads(ln).get("payload") or {}
                # code mode (Codex 0.163+): a script run by the exec tool that
                # calls tools.write_stdin, recorded as sent since the text it
                # types is built by the script. Other tools (apply_patch) aren't.
                raw = p.get("type") == "custom_tool_call" and p.get("name") == "exec"
                if raw and "write_stdin" in str(p.get("input", "")):
                    chars = str(p.get("input", ""))
                elif p.get("type") == "function_call" and p.get("name") == "write_stdin":
                    chars = str(json.loads(p.get("arguments") or "{}").get("chars", ""))
                else:
                    continue
            except (ValueError, AttributeError):
                continue
            u = (time.time_ns() // 1000000) << 80 | int.from_bytes(os.urandom(10), "big")
            ulid = "".join(B32[(u >> s) & 31] for s in range(125, -1, -5))
            day = datetime.datetime.now(datetime.timezone.utc)
            entry = {
                "ts": day.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "source": "claude-code-hook",
                "client": "codex",
                "event": "write_stdin",
                "tool_use_id": str(p.get("call_id", "")),
                "audit_id": f"hook-{examiner}-{day:%Y%m%d}-{ulid}",
                "command": chars[:MAX],
                "cwd": cwd,
                "session_id": session,
                "transcript_line": n,
            }
            if len(chars) > MAX:  # the rest isn't recorded: say so, and what it was
                entry["command_truncated"] = True
                entry["command_length"] = len(chars)
                entry["command_sha256"] = hashlib.sha256(chars.encode()).hexdigest()
            if raw:
                entry["raw_input"] = True
            if outside:
                entry["outside_case"] = True
            out.append(json.dumps(entry))
    if out:
        old = os.umask(0o027)  # a new file is 0640 whatever the umask
        with open(path, "a") as f:
            f.write("\n".join(out) + "\n")
        os.umask(old)
        done = json.loads(out[-1])["transcript_line"]
    if done > stored:  # recorded now, or before the cursor was kept: keep it
        os.makedirs(cursors, mode=0o700, exist_ok=True)
        tmp = f"{cursor}.{os.getpid()}.tmp"
        with open(tmp, "w") as f:
            f.write(str(done))
        os.replace(tmp, cursor)
except Exception:
    pass
PY
)
python3 -I -c "$CAPTURE" 2>/dev/null
exit 0
