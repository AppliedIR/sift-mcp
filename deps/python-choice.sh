# deps/python-choice.sh: the one place that chooses the interpreter of
# Valhuntir's venv. Sourced by setup-sift.sh and quickstart-lite.sh.
#
#   pc_pick      sets PC_PYTHON and PC_KIND: /usr/bin's python3, or a
#                /usr/bin/python3.1x, that is final and 3.11 or 3.12, the
#                ones this release is tested on ("system"); otherwise a
#                private uv-managed 3.12 in ~/.vhir/python ("managed"), never
#                uv's default and with no links in ~/.local/bin. A python
#                first on PATH is never taken.
#   pc_ok PY     PY is a final Python 3.11 or later: a venv on it is kept.
#   pc_tested PY PY is a final Python 3.11 or 3.12: a new venv is built on it.
#   pc_untested VENV    REPLY: the line for a kept venv on a newer Python.
#   pc_main pick | check VENV    the same, for tests and by hand.
#
# setup-sift.sh rebuilds a venv that fails pc_ok at the same path, behind four
# guards: pc_lock (install.lock), pc_resume (python-rebuild.json), the process
# check in pc_rebuild, and its traps until pc_finish.
#
# pc_* arguments added after a release are optional with defaults (${N:-…}),
# because a running older setup sources the new file.

PC_SYSTEM_DIR=/usr/bin
PC_INSTALL_TIMEOUT=70
PC_PRIVATE="$HOME/.vhir/python"
PC_RECORD="$HOME/.vhir/python-rebuild.json"
PC_LOCK="$HOME/.vhir/install.lock"
PC_LINE="Downloading a private Python 3.12 for Valhuntir (about 30-40 MB, once; about 100 MB installed). It is used only by Valhuntir's own environment; the system python3 is not changed."
PC_DONE_LINE="Downloaded${PC_LINE#Downloading}"
# Both end with the running setup's re-run, as vhir update's and check-lock.py's do
PC_LOCK_HELD="Another Valhuntir install or update is running (~/.vhir/install.lock). Let it finish, then re-run:"
PC_STOP_THESE="Stop these, then re-run:"
PC_PYTHON="" PC_KIND="" PC_OWED=false
PC_ACTIVE=false PC_STOPPED=false PC_VENV="" PC_OLD=""

pc_ok() {
    [[ -x $1 ]] && "$1" -I -c 'import sys; v = sys.version_info; sys.exit(not (v[:2] >= (3, 11) and v.releaselevel == "final"))' 2>/dev/null
}

pc_tested() {
    [[ -x $1 ]] && "$1" -I -c 'import sys; v = sys.version_info; sys.exit(not (v[:2] in ((3, 11), (3, 12)) and v.releaselevel == "final"))' 2>/dev/null
}

pc_untested() {   # VENV; REPLY is "" unless its python passes pc_ok but not pc_tested
    local py="${1-}/bin/python" v
    REPLY=""
    if ! pc_ok "$py" || pc_tested "$py"; then return 0; fi
    v=$("$py" -I -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null) || return 0
    REPLY="This install uses Python $v, which this release isn't tested on."
}

_pc_private() {   # a private 3.12 already in ~/.vhir/python
    local py
    for py in "$PC_PRIVATE"/cpython-3.12*/bin/python3.12; do
        pc_tested "$py" && { echo "$py"; return 0; }
    done
    return 1
}

pc_pick() {
    local said=false
    PC_KIND=system
    for PC_PYTHON in "$PC_SYSTEM_DIR/python3" "$PC_SYSTEM_DIR"/python3.1[1-9]; do
        pc_tested "$PC_PYTHON" && return 0
    done
    PC_KIND=managed
    PC_PYTHON=$(_pc_private) && return 0
    if [[ -t 2 ]]; then echo "$PC_LINE" >&2; said=true; fi
    UV_PYTHON_INSTALL_DIR="$PC_PRIVATE" UV_PYTHON_INSTALL_BIN=0 \
        timeout --foreground "$PC_INSTALL_TIMEOUT" uv python install 3.12 --no-bin --quiet >&2 || return 1
    PC_PYTHON=$(_pc_private) || return 1
    $said || PC_OWED=true
}

pc_download_note() {   # off a terminal, the download line once, in the past tense
    if $PC_OWED; then PC_OWED=false; echo "$PC_DONE_LINE"; fi
}

pc_main() {
    case ${1-} in
        pick) pc_pick && echo "$PC_PYTHON $PC_KIND" ;;
        check) pc_ok "${2-}/bin/python" ;;
        *) echo "usage: pc_main pick | check VENV" >&2; return 2 ;;
    esac
}

# --- setup's rebuild ----------------------------------------------------------

pc_rerun() {   # REPLY: "$@" as one command, each word quoted as Python's shlex.quote does
    local w q="'\"'\"'" unsafe='[^A-Za-z0-9_@%+=:,./-]'
    REPLY=""
    for w in "$@"; do
        if [[ -z $w || $w =~ $unsafe ]]; then w=${w//\'/$q}; w="'$w'"; fi
        REPLY+="${REPLY:+ }$w"
    done
}

pc_lock() {   # RERUN; guard 1: held on an open descriptor for the rest of the run
    mkdir -p "${PC_LOCK%/*}"
    exec {PC_LOCK_FD}>>"$PC_LOCK"
    if ! flock -n "$PC_LOCK_FD"; then echo "$PC_LOCK_HELD $1" >&2; return 1; fi
    export VHIR_INSTALL_LOCK_PID=$$
}

_pc_json() {   # REPLY: $1 as a JSON string; " and \ escaped, control characters as \u00XX
    local s=$1 c n i
    REPLY=\"
    for (( i = 0; i < ${#s}; i++ )); do
        c=${s:i:1}
        printf -v n '%d' "'$c"
        if [[ $c == '"' || $c == '\' ]]; then
            REPLY+=\\$c
        elif (( n >= 0 && n < 32 )); then
            printf -v c '\\u%04x' "$n"
            REPLY+=$c
        else
            REPLY+=$c
        fi
    done
    REPLY+=\"
}

_pc_unjson() {   # REPLY: the text of a JSON string's body $1, as _pc_json writes it
    local s=$1 c
    REPLY=""
    while [[ -n $s ]]; do
        c=${s:0:1} s=${s:1}
        if [[ $c == \\ ]]; then
            c=${s:0:1} s=${s:1}
            if [[ $c == u ]]; then printf -v c "\\x${s:2:2}"; s=${s:4}; fi
        fi
        REPLY+=$c
    done
}

_pc_record() {   # guard 2: where the old venv is, and whether setup stopped the gateway
    local old venv python
    _pc_json "$PC_OLD"; old=$REPLY
    _pc_json "$PC_VENV"; venv=$REPLY
    _pc_json "$PC_PYTHON"; python=$REPLY
    printf '{"old": %s, "venv": %s, "python": %s, "gateway_stopped": %s}\n' \
        "$old" "$venv" "$python" "$PC_STOPPED" > "$PC_RECORD.tmp" \
        && mv -f "$PC_RECORD.tmp" "$PC_RECORD"
}

_pc_restore() {   # the old venv back at its path, the gateway as it was, no record
    PC_ACTIVE=false
    if [[ $PC_VENV == /?* && $PC_OLD == "$PC_VENV".old-py* && $PC_OLD != "$PC_VENV".old-py*/* && -d $PC_OLD ]]; then
        rm -rf -- "$PC_VENV"
        mv -- "$PC_OLD" "$PC_VENV"
    fi
    if $PC_STOPPED; then systemctl --user start vhir-gateway.service 2>/dev/null || true; fi
    rm -f -- "$PC_RECORD"
}

pc_resume() {   # VENV; guard 4: a run that ended mid-rebuild is put back first, with no network
    # No record: a finish stopped after removing it leaves part of VENV.old-py*
    [[ -f $PC_RECORD || ${1-} != /?* ]] || rm -rf -- "$1".old-py*
    [[ -f $PC_RECORD ]] || return 0
    local rec ro='"old": *"(([^"\\]|\\.)*)"' rv='"venv": *"(([^"\\]|\\.)*)"' rs='"gateway_stopped": *true'
    rec=$(<"$PC_RECORD")
    if [[ $rec =~ $ro ]]; then _pc_unjson "${BASH_REMATCH[1]}"; PC_OLD=$REPLY; fi
    if [[ $rec =~ $rv ]]; then _pc_unjson "${BASH_REMATCH[1]}"; PC_VENV=$REPLY; fi
    if [[ $rec =~ $rs ]]; then PC_STOPPED=true; fi
    _pc_restore
}

_pc_holders() {   # guard 3: "pid N (unit): argv[0]" for each process running from $1/
    local venv=$1 f pid a0 a1 cg unit seen=" "
    for f in /proc/[0-9]*/cmdline $(grep -lsF -e " $venv/" /proc/[0-9]*/maps); do
        pid=${f#/proc/} pid=${pid%%/*} a0="" a1="" unit=""
        [[ $seen == *" $pid "* || $pid == "$$" || $pid == "$BASHPID" ]] && continue
        { IFS= read -r -d '' a0; IFS= read -r -d '' a1; } 2>/dev/null <"/proc/$pid/cmdline" || true
        [[ $f == */maps || $a0 == "$venv"/* || $a1 == "$venv"/* ]] || continue
        seen+="$pid "
        while IFS= read -r cg; do unit=${cg##*/}; done 2>/dev/null <"/proc/$pid/cgroup" || true
        echo "  pid $pid (${unit:-no unit}): ${a0##*/}"
    done
}

_pc_signal() {
    trap - EXIT
    _pc_restore
    echo "Stopped: Valhuntir's old environment is back at $PC_VENV." >&2
    exit 130
}

_pc_exit() {   # an install or --final that failed: the old venv is back
    local rc=$?
    if $PC_ACTIVE && (( rc != 0 )); then
        _pc_restore
        echo "The new environment wasn't finished; Valhuntir's old one is back at $PC_VENV." >&2
    fi
    exit "$rc"
}

# VENV PY RERUN: move VENV aside and make a new one at the same path on PY.
# The old venv and the record stay until pc_finish; a failure or signal until
# then puts the old venv back. RERUN ends the process check's refusal.
pc_rebuild() {
    local held ver rerun=$3
    PC_VENV=$1 PC_PYTHON=$2 PC_STOPPED=false
    ver=$("$PC_VENV/bin/python" -I -c 'import sys; print("%d%d" % sys.version_info[:2])' 2>/dev/null) || ver=""
    PC_OLD="$PC_VENV.old-py$ver-$(date -u +%Y%m%dT%H%M%SZ)"
    _pc_record || return 1
    if systemctl --user is-active --quiet vhir-gateway.service 2>/dev/null; then
        PC_STOPPED=true
        _pc_record || return 1
        systemctl --user stop vhir-gateway.service 2>/dev/null || true
    fi
    held=$(_pc_holders "$PC_VENV")
    if [[ -n $held ]]; then
        printf '%s\n%s\n%s\n' "These run from $PC_VENV:" "$held" "$PC_STOP_THESE $rerun" >&2
        PC_OLD=""
        _pc_restore
        return 1
    fi
    trap _pc_signal INT HUP TERM
    trap _pc_exit EXIT
    PC_ACTIVE=true
    mv -- "$PC_VENV" "$PC_OLD" || return 1
    UV_PYTHON_INSTALL_DIR="$PC_PRIVATE" UV_PYTHON_INSTALL_BIN=0 uv venv "$PC_VENV" \
        --python "$PC_PYTHON" --no-python-downloads --seed --quiet || return 1
}

pc_finish() {   # after --final: the new venv stays; the old one, the record and the traps go
    if $PC_ACTIVE; then
        PC_ACTIVE=false
        trap - INT HUP TERM EXIT
        rm -f -- "$PC_RECORD"
        rm -rf -- "$PC_OLD"
    fi
    pc_download_note
}
