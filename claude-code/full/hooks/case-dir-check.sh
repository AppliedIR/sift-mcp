#!/usr/bin/env bash
# SessionStart hook — warn if not launched from a case directory. With
# --client codex (Codex's managed hook) the advice names Codex. The model reads
# this text, so it gives the meaning, what to do and where, with no commands.
# It only warns: the session starts either way.

CLIENT="Claude Code"
if [ "$1" = "--client" ] && [ "$2" = codex ]; then CLIENT="Codex with its valhuntir profile"; fi
# The session's folder: the payload's cwd when it gives one as a string, else
# this process's.
# The launch folder can't change inside a running session, so a compaction or a
# clear gets one short line instead of the full text again.
MODE=full
DIR=""
if [ ! -t 0 ]; then
    OUT=$(python3 -I -c 'import json,sys; d=json.load(sys.stdin); c=d.get("cwd"); print("short" if d.get("source") in ("compact","clear") else "full", c if isinstance(c, str) else "")' 2>/dev/null) \
        && { MODE=${OUT%% *}; DIR=${OUT#* }; }
fi
[ -n "$DIR" ] || DIR=$PWD

if [ -f "$DIR/CASE.yaml" ]; then
    exit 0
fi

VHIR_HOME="${VHIR_HOME:-$HOME/.vhir}"
CASES_DIR="${VHIR_CASES_DIR:-$HOME/cases}"
ACTIVE_CASE=""
if [ -f "$VHIR_HOME/active_case" ]; then
    ACTIVE_CASE=$(cat "$VHIR_HOME/active_case" 2>/dev/null)
fi

if [ -n "$ACTIVE_CASE" ] && [ -d "$ACTIVE_CASE" ]; then
    WHERE="the case folder $ACTIVE_CASE"
else
    WHERE="a case folder under $CASES_DIR"
fi

if [ "$MODE" = short ]; then
    printf 'Valhuntir: this session started outside a case folder, so case isolation is off until restarted from %s.\n' "$WHERE"
else
    printf 'WARNING: this session started outside a case folder, so case isolation is off.\n\nTo work on the case, exit and start %s from %s.\n' "$CLIENT" "$WHERE"
fi
