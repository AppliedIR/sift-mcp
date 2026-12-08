#!/bin/sh
# PostToolUse hook: audit Bash commands to the active case audit trail. Also
# registered for PostToolUseFailure (a command that failed: the entry says
# "failed" with the error) and PermissionDenied (a call the permission mode
# refused: "denied" with the reason).
# With --client codex (Codex's managed hooks): entries carry "client": "codex",
# "event" ("shell" or "apply_patch") and "outside_case" when the session runs
# outside the active case, and each run also records Codex's write_stdin text
# (codex-stdin-capture.sh), which no hook sees. Codex runs it as a PreToolUse
# hook too: the "requested" line, with no audit_id or output since nothing has run.
# A skill load (matcher "Skill") is not audited: it appends one line to the
# internal lookups log, ~/.vhir/logs/lookups.jsonl, with or without a case.
# Receives JSON on stdin from Claude Code. Never exits 2 (would block).
set -e
CLIENT=claude-code
if [ "$1" = "--client" ] && [ -n "$2" ]; then CLIENT=$2; fi
INPUT=$(cat)

# 0. A skill load: its lookup line, then done (before any case check)
SKILL_LINE='
import datetime, json, os, sys
d = json.load(sys.stdin)
if not isinstance(d, dict) or d.get("tool_name") != "Skill":
    sys.exit(3)  # not a skill load
ti = d.get("tool_input") if isinstance(d.get("tool_input"), dict) else {}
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
line = {
    "ts": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "source": "claude-code",
    "lookup": "Skill",
    "case": case,
    "args": {"skill": str(ti.get("skill", ""))[:120]},
}
logs = os.path.expanduser("~/.vhir/logs")
os.makedirs(logs, exist_ok=True)
fd = os.open(os.path.join(logs, "lookups.jsonl"), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
try:
    os.write(fd, (json.dumps(line) + "\n").encode())
finally:
    os.close(fd)
'
# 0 = a skill load, logged: done. Anything else (3 = not a skill) goes on
# as before, so a failure here never costs a command its audit entry.
if printf '%s' "$INPUT" | python3 -I -c "$SKILL_LINE" 2>/dev/null; then
    exit 0
fi

# 1. Read active case directory
# Priority: VHIR_CASE_DIR env var > ~/.vhir/active_case file
if [ -n "$VHIR_CASE_DIR" ] && [ -d "$VHIR_CASE_DIR" ]; then
    CASE_DIR="$VHIR_CASE_DIR"
else
    ACTIVE_CASE_FILE="$HOME/.vhir/active_case"
    if [ ! -f "$ACTIVE_CASE_FILE" ]; then
        exit 0
    fi
    CASE_DIR=$(cat "$ACTIVE_CASE_FILE" 2>/dev/null)
    if [ -z "$CASE_DIR" ]; then
        exit 0
    fi
    # If not absolute path, skip (legacy bare ID without cases dir)
    case "$CASE_DIR" in
        /*) ;;
        *) exit 0 ;;
    esac
    if [ ! -d "$CASE_DIR" ]; then
        exit 0
    fi
fi

# 2. Examiner identity
EXAMINER="${VHIR_EXAMINER:-$(whoami)}"

# 3. Parse stdin (read above) via Python one-liner
PARSED=$(printf '%s' "$INPUT" | python3 -I -c "
import sys, json
try:
    d = json.load(sys.stdin)
    ti = d.get('tool_input', {})
    cmd = ti.get('command', '')
    resp = str(d.get('tool_response', ''))
    tuid = d.get('tool_use_id', '')
    sid = d.get('session_id', '')
    cwd = d.get('cwd', '')  # Claude Code sends it at the top level
    event = d.get('hook_event_name', '')
    tool = d.get('tool_name', '')
    error = str(d.get('error', ''))
    reason = str(d.get('reason', ''))
    print(json.dumps({'command': cmd, 'tool_response': resp, 'tool_use_id': tuid, 'session_id': sid, 'cwd': cwd,
                      'event': event, 'error': error, 'reason': reason, 'tool': tool}))
except Exception:
    print('{}')
" 2>/dev/null) || PARSED="{}"

COMMAND=$(printf '%s' "$PARSED" | python3 -I -c "import sys,json; print(json.load(sys.stdin).get('command',''))" 2>/dev/null) || COMMAND=""
if [ -z "$COMMAND" ]; then
    exit 0
fi

# 4. Ensure audit directory exists
if [ -n "$VHIR_AUDIT_DIR" ] && [ -d "$VHIR_AUDIT_DIR" ]; then
    AUDIT_DIR="$VHIR_AUDIT_DIR"
else
    AUDIT_DIR="$CASE_DIR/audit"
fi
mkdir -p "$AUDIT_DIR" 2>/dev/null || exit 0

AUDIT_FILE="$AUDIT_DIR/claude-code.jsonl"

EVENT=$(printf '%s' "$PARSED" | python3 -I -c "import sys,json; print(json.load(sys.stdin).get('event',''))" 2>/dev/null) || EVENT=""

# 5. Generate audit_id: the date, then a ULID (48-bit milliseconds, 80 random
# bits), so it's unique without a counter: parallel calls never share one
EVIDENCE_ID=""
if [ "$EVENT" != PreToolUse ]; then
TODAY=$(date -u +%Y%m%d)
ULID=$(python3 -I -c "import os,time;n=(time.time_ns()//1000000)<<80|int.from_bytes(os.urandom(10),'big');print(''.join('0123456789abcdefghjkmnpqrstvwxyz'[(n>>s)&31] for s in range(125,-1,-5)))" 2>/dev/null) || exit 0
EVIDENCE_ID="hook-${EXAMINER}-${TODAY}-${ULID}"
fi

# 6. Compute SHA-256 of command + output
TOOL_RESPONSE=$(printf '%s' "$PARSED" | python3 -I -c "import sys,json; print(json.load(sys.stdin).get('tool_response',''))" 2>/dev/null) || TOOL_RESPONSE=""
HASH_INPUT="${COMMAND}${TOOL_RESPONSE}"
if command -v sha256sum >/dev/null 2>&1; then
    OUTPUT_HASH=$(printf '%s' "$HASH_INPUT" | sha256sum | cut -d' ' -f1 2>/dev/null) || OUTPUT_HASH=""
elif command -v shasum >/dev/null 2>&1; then
    OUTPUT_HASH=$(printf '%s' "$HASH_INPUT" | shasum -a 256 | cut -d' ' -f1 2>/dev/null) || OUTPUT_HASH=""
else
    OUTPUT_HASH=""
fi

# 7. Build and write audit entry
TOOL_USE_ID=$(printf '%s' "$PARSED" | python3 -I -c "import sys,json; print(json.load(sys.stdin).get('tool_use_id',''))" 2>/dev/null) || TOOL_USE_ID=""
SESSION_ID=$(printf '%s' "$PARSED" | python3 -I -c "import sys,json; print(json.load(sys.stdin).get('session_id',''))" 2>/dev/null) || SESSION_ID=""
CWD=$(printf '%s' "$PARSED" | python3 -I -c "import sys,json; print(json.load(sys.stdin).get('cwd',''))" 2>/dev/null) || CWD=""
OUTPUT_BYTES=$(printf '%s' "$TOOL_RESPONSE" | wc -c 2>/dev/null) || OUTPUT_BYTES=0
ERROR=$(printf '%s' "$PARSED" | python3 -I -c "import sys,json; print(json.load(sys.stdin).get('error',''))" 2>/dev/null) || ERROR=""
REASON=$(printf '%s' "$PARSED" | python3 -I -c "import sys,json; print(json.load(sys.stdin).get('reason',''))" 2>/dev/null) || REASON=""
TOOL=$(printf '%s' "$PARSED" | python3 -I -c "import sys,json; print(json.load(sys.stdin).get('tool',''))" 2>/dev/null) || TOOL=""

# Truncate output to 2000 chars for excerpt
OUTPUT_EXCERPT=$(printf '%s' "$TOOL_RESPONSE" | head -c 2000 2>/dev/null) || OUTPUT_EXCERPT=""

TS=$(date -u +%Y-%m-%dT%H:%M:%SZ)

# The command's MCP route, if it has one (mcp-route.py and its table sit
# beside this hook; without them, none)
ROUTE=""
if [ -f "$(dirname "$0")/mcp-route.py" ]; then
    ROUTE=$(printf '%s' "$COMMAND" | python3 -I "$(dirname "$0")/mcp-route.py" 2>/dev/null) || ROUTE=""
fi

python3 -I -c "
import json, sys
entry = {
    'ts': '$TS',
    'source': 'claude-code-hook',
    'tool_use_id': sys.argv[1],
    'audit_id': sys.argv[2],
    'command': sys.argv[3],
    'output_hash': sys.argv[4],
    'output_excerpt': sys.argv[5][:2000],
    'output_bytes': int(sys.argv[6]),
    'cwd': sys.argv[7],
    'session_id': sys.argv[8],
}
if sys.argv[9] == 'PostToolUseFailure':
    entry.update(event='failed', error=sys.argv[10][:2000])
elif sys.argv[9] == 'PermissionDenied':
    entry.update(event='denied', denial_reason=sys.argv[11][:2000])
if sys.argv[12] == 'codex':
    import os
    entry.update(client='codex', event='apply_patch' if sys.argv[13] == 'apply_patch' else 'shell')
    case = os.path.realpath(sys.argv[14])
    if sys.argv[7] and not (os.path.realpath(sys.argv[7]) + '/').startswith(case + '/'):
        entry['outside_case'] = True
if sys.argv[15]:  # the command has an MCP route: marked, never blocked
    try:
        route = json.loads(sys.argv[15])
        entry.update(mcp_route=route['mcp_route'], mcp_tool=route.get('tool', ''))
    except (ValueError, KeyError, TypeError):
        pass
if sys.argv[9] == 'PreToolUse':  # requested: nothing has run yet
    for k in ('audit_id', 'output_hash', 'output_excerpt', 'output_bytes'):
        del entry[k]
    entry.update(call=entry.pop('event', 'shell'), event='requested')
print(json.dumps(entry))
" "$TOOL_USE_ID" "$EVIDENCE_ID" "$COMMAND" "$OUTPUT_HASH" "$OUTPUT_EXCERPT" "$OUTPUT_BYTES" "$CWD" "$SESSION_ID" "$EVENT" "$ERROR" "$REASON" "$CLIENT" "$TOOL" "$CASE_DIR" "$ROUTE" >> "$AUDIT_FILE" 2>/dev/null || true

# A routed command: the advisory goes back to the model (after the entry is
# written; a lookup that fails changes nothing, and stdout carries only JSON)
if [ -n "$ROUTE" ] && [ "$EVENT" = PostToolUse ]; then
    printf '%s' "$ROUTE" | python3 -I -c "
import json, sys
try:
    advisory = json.load(sys.stdin).get('advisory', '')
except ValueError:
    advisory = ''
if advisory:
    print(json.dumps({'hookSpecificOutput': {'hookEventName': 'PostToolUse', 'additionalContext': advisory}}))
" 2>/dev/null || true
fi

# Codex: the write_stdin text typed since the last capture (a session killed
# before its Stop hook loses none of it)
if [ "$CLIENT" = codex ] && [ "$EVENT" != PreToolUse ]; then
    printf '%s' "$INPUT" | bash "$(dirname "$0")/codex-stdin-capture.sh" >/dev/null 2>&1 || true
fi

exit 0
