#!/usr/bin/env bash
#
# setup-sift.sh — Valhuntir SIFT Platform Installer
#
# Installs MCP servers, the gateway, vhir CLI, and all dependencies into a
# shared virtual environment at ~/.vhir/venv/. Includes examiner identity
# setup and LLM client configuration.
#
# Three install tiers:
#   Quick        — Core platform only (~3 min)
#   Recommended  — Adds RAG search + Windows triage (~30 min with index build)
#   Custom       — Choose individual packages (+ OpenCTI)
#
# Usage:
#   ./setup-sift.sh                      # Interactive (default: Recommended)
#   ./setup-sift.sh --quick -y           # Unattended quick install
#   ./setup-sift.sh --custom             # Interactive package picker
#   ./setup-sift.sh --remote             # Enable TLS + bind 0.0.0.0
#   ./setup-sift.sh --manual-start       # Skip auto-start/systemd
#   ./setup-sift.sh -h                   # Help
#
set -euo pipefail

# =============================================================================
# Parse Arguments
# =============================================================================

AUTO_YES=false
MODE=""  # quick, recommended, custom, or "" (show menu)
REMOTE_MODE=false
INSTALL_DIR=""
VENV_DIR=""
GATEWAY_PORT=4508
MANUAL_START=false
UNINSTALL_MODE=false
INSTALL_OPENSEARCH_FLAG=false
EXAMINER_NAME=""
CLIENT=""
TORCH_FLAG=""  # cpu or gpu: the PyTorch build, given on the command line
FROM_MAIN=false  # --from-main: the repos' main branches, not the latest release
INSTALL_EZ=true  # Eric Zimmerman's tools that sift-mcp calls (--no-ez-tools: none)
SETUP_ARGS=("$@")  # the lock-held text's re-run

for arg in "$@"; do
    case "$arg" in
        -y|--yes)          AUTO_YES=true ;;
        --quick)           MODE="quick" ;;
        --recommended)     MODE="recommended" ;;
        --custom)          MODE="custom" ;;
        --remote)          REMOTE_MODE=true ;;
        --manual-start)    MANUAL_START=true ;;
        --uninstall)       UNINSTALL_MODE=true ;;
        --opensearch)      INSTALL_OPENSEARCH_FLAG=true ;;
        --no-ez-tools)     INSTALL_EZ=false ;;
        --from-main)       FROM_MAIN=true ;;
        --cpu|--gpu)
            if [[ -n "$TORCH_FLAG" && "$TORCH_FLAG" != "${arg#--}" ]]; then
                echo "Use only one of --cpu and --gpu"
                exit 1
            fi
            TORCH_FLAG="${arg#--}" ;;
        --examiner=*)      EXAMINER_NAME="${arg#*=}" ;;
        --client=*)        CLIENT="${arg#*=}" ;;
        --install-dir=*)   INSTALL_DIR="${arg#*=}" ;;
        --venv=*)          VENV_DIR="${arg#*=}" ;;
        --port=*)          GATEWAY_PORT="${arg#*=}" ;;
        --cases-dir=*)     CASE_DIR="${arg#--cases-dir=}" ;;
        -h|--help)
            echo "Usage: setup-sift.sh [OPTIONS]"
            echo ""
            echo "Tiers (pick one):"
            echo "  --quick         Core platform only (~3 min)"
            echo "  --recommended   Core + RAG + Windows triage (default)"
            echo "  --custom        Interactive package picker"
            echo ""
            echo "Options:"
            echo "  --remote          Enable TLS + bind 0.0.0.0 (for remote clients)"
            echo "  --examiner=NAME   Set examiner identity (non-interactive)"
            echo "  --client=CLIENT   Set LLM client (claude-code, codex, librechat)"
            echo "  --install-dir=X   Override source clone dir (default: ~/.vhir/src/sift-mcp)"
            echo "  --venv=X          Override venv path (default: ~/.vhir/venv)"
            echo "  --port=N          Override gateway port (default: 4508)"
            echo "  --cases-dir=X     Override cases root directory (default: ~/cases)"
            echo "  --opensearch      Clone and install opensearch-mcp (evidence indexing)"
            echo "  --cpu, --gpu      PyTorch build for knowledge search (default: asked, or the"
            echo "                    installed build; CPU on a new install). Not used on macOS."
            echo "  --no-ez-tools     Don't install Eric Zimmerman's tools that are missing"
            echo "  --from-main       Development: install the main branches, not the latest release"
            echo "  --uninstall       Uninstall Valhuntir forensic controls (delegates to vhir setup client)"
            echo "  --manual-start    Skip auto-start/systemd"
            echo "  -y, --yes         Accept all defaults (non-interactive)"
            echo "  -h, --help        Show this help"
            exit 0
            ;;
        *)
            echo "Unknown option: $arg (use -h for help)"
            exit 1
            ;;
    esac
done

# Validate --port
if ! [[ "$GATEWAY_PORT" =~ ^[0-9]+$ ]] || (( GATEWAY_PORT < 1 || GATEWAY_PORT > 65535 )); then
    echo "Invalid port: $GATEWAY_PORT (must be 1-65535)"
    exit 1
fi

# Reject running as root — $HOME becomes /root, breaking all user-dir paths.
# The script uses sudo internally only where needed (apt, samba, apparmor).
if [[ "$(id -u)" -eq 0 ]]; then
    echo "[ERROR] Do not run this script with sudo. It prompts for sudo when needed."
    echo "  Run: $(basename "$0") ${*}"
    exit 1
fi

# Defaults
[[ -z "$INSTALL_DIR" ]] && INSTALL_DIR="$HOME/.vhir/src/sift-mcp"
[[ -z "$VENV_DIR" ]] && VENV_DIR="$HOME/.vhir/venv"
# Unset under cron, systemd, cloud-init and docker exec; root is refused above.
USER="${USER:-$(id -un)}"

# =============================================================================
# Colors and Helpers
# =============================================================================

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
BOLD='\033[1m'
NC='\033[0m'

info()   { echo -e "${BLUE}[INFO]${NC} $*"; }
ok()     { echo -e "${GREEN}[OK]${NC} $*"; }
warn()   { echo -e "${YELLOW}[WARN]${NC} $*"; }
err()    { echo -e "${RED}[ERROR]${NC} $*"; }
header() { echo -e "\n${BOLD}=== $* ===${NC}\n"; }

# Every package install goes through apt_install: apt waits up to APT_LOCK_WAIT seconds
# for another package manager (Ubuntu's own daily upgrade holds dpkg's lock for minutes
# on a fresh or just-booted machine), says so first, stays quiet on success and on a
# failure prints apt's last lines. APT_OUT keeps apt's output, APT_RC its exit status.
APT_LOCK_WAIT=600
APT_OUT=""
APT_RC=0
apt_install() {
    info "apt-get install $*: waiting up to $((APT_LOCK_WAIT / 60)) min if another package manager is running"
    APT_RC=0
    APT_OUT=$(sudo apt-get -o "DPkg::Lock::Timeout=$APT_LOCK_WAIT" install -y "$@" 2>&1) || APT_RC=$?
    if [[ $APT_RC -ne 0 ]]; then tail -5 <<<"$APT_OUT"; fi
    return "$APT_RC"
}
# A failed step's reason, from its output ($1): apt's last "E:" line, else the step's
# last "Error:" line (without "Error: "), else its last line; with no output, $2.
failure_reason() {
    local said=""
    said=$(grep -E '^[[:space:]]*E: ' <<<"$1" | tail -1) || true
    [[ -n "$said" ]] || { said=$(grep -E '^[[:space:]]*Error: ' <<<"$1" | tail -1) || true; }
    [[ -n "$said" ]] || { said=$(grep -vE '^[[:space:]]*$' <<<"$1" | tail -1) || true; }
    said=$(sed -E 's/^[[:space:]]+//; s/^Error: //' <<<"$said")
    echo "${said:-${2:-}}"
}

# Steps that didn't install, named again in the end summary with their reason
BWRAP_FAILED=""
SOCAT_FAILED=""
JOIN_FAILED=""
WIN_JOIN_FAILED=""

# When running via curl | bash, stdin is the pipe. Read from /dev/tty instead.
if [[ -t 0 ]]; then
    READ_FROM="/dev/stdin"
else
    READ_FROM="/dev/tty"
fi

prompt() {
    local msg="$1" default="${2:-}"
    if $AUTO_YES && [[ -n "$default" ]]; then
        echo "$default"
        return
    fi
    if [[ -n "$default" ]]; then
        read -rp "$(echo -e "${BOLD}$msg${NC} [$default]: ")" answer < "$READ_FROM"
        echo "${answer:-$default}"
    else
        read -rp "$(echo -e "${BOLD}$msg${NC}: ")" answer < "$READ_FROM"
        echo "$answer"
    fi
}

prompt_yn() {
    local msg="$1" default="${2:-y}"
    if $AUTO_YES; then
        [[ "$default" == "y" ]]
        return
    fi
    local suffix
    if [[ "$default" == "y" ]]; then suffix="[Y/n]"; else suffix="[y/N]"; fi
    read -rp "$(echo -e "${BOLD}$msg${NC} $suffix: ")" answer < "$READ_FROM"
    answer="${answer:-$default}"
    [[ "${answer,,}" == "y" ]]
}

prompt_yn_strict() {
    local msg="$1"
    while true; do
        if ! read -rp "$(echo -e "${BOLD}$msg${NC} [y/n]: ")" answer < "$READ_FROM"; then
            echo ""
            return 1
        fi
        case "${answer,,}" in
            y) return 0 ;;
            n) return 1 ;;
            *) echo "    Please enter y or n." ;;
        esac
    done
}

# =============================================================================
# Platform Check
# =============================================================================

PLATFORM="$(uname -s)"
if [[ "$PLATFORM" != "Linux" ]]; then
    if [[ "$PLATFORM" == "Darwin" ]]; then
        warn "macOS detected. This installer targets Linux (SIFT Workstation)."
        warn "Homebrew python3 + venv should work, but systemd will not."
    else
        err "Unsupported platform: $PLATFORM"
        exit 1
    fi
fi

# =============================================================================
# Uninstall passthrough
# =============================================================================

if ${UNINSTALL_MODE:-false}; then
    # Deletion on a forensics machine requires human approval per component.
    # Never allow -y to bypass uninstall prompts.
    AUTO_YES=false

    echo ""
    echo -e "${BOLD}============================================================${NC}"
    echo -e "${BOLD}  Valhuntir — Platform Uninstall${NC}"
    echo -e "${BOLD}============================================================${NC}"
    echo ""

    # [1] Client forensic controls (while venv still exists)
    VHIR_CMD="$HOME/.vhir/venv/bin/vhir"
    if [[ ! -x "$VHIR_CMD" ]]; then
        VHIR_CMD=$(command -v vhir 2>/dev/null || true)
    fi
    if [[ -n "$VHIR_CMD" ]]; then
        echo -e "${BOLD}[1] Client forensic controls${NC}"
        echo "    MCP config, hooks, permissions, discipline docs"
        echo ""
        if prompt_yn_strict "    Remove client forensic controls?"; then
            "$VHIR_CMD" setup client --uninstall
        else
            info "Skipped client controls."
        fi
        echo ""
    else
        warn "vhir CLI not found. Client forensic controls must be removed manually:"
        echo "    ~/.claude.json (MCP entries)"
        echo "    ~/.claude/settings.json (hooks, permissions)"
        echo "    ~/.vhir/hooks/forensic-audit.sh"
        echo "    ~/.claude/CLAUDE.md, ~/.claude/rules/"
        echo ""
    fi

    # [2] Gateway systemd service
    SERVICE_NAME="vhir-gateway"
    UNIT_FILE="$HOME/.config/systemd/user/${SERVICE_NAME}.service"
    if systemctl --user is-enabled "$SERVICE_NAME" &>/dev/null 2>&1 || [[ -f "$UNIT_FILE" ]]; then
        echo -e "${BOLD}[2] Gateway systemd service${NC}"
        echo "    Service: $SERVICE_NAME"
        echo "    Status: $(systemctl --user is-active "$SERVICE_NAME" 2>/dev/null || echo 'unknown')"
        echo ""
        if prompt_yn_strict "    Stop and disable gateway service?"; then
            systemctl --user stop "$SERVICE_NAME" 2>/dev/null || true
            systemctl --user disable "$SERVICE_NAME" 2>/dev/null || true
            if [[ -f "$UNIT_FILE" ]]; then
                rm -f "$UNIT_FILE"
                systemctl --user daemon-reload 2>/dev/null || true
            fi
            ok "Gateway service stopped and removed."
        else
            info "Skipped gateway service."
        fi
        echo ""
    fi

    # [3] Virtual environment
    KEPT_VENV=false
    if [[ -d "$VENV_DIR" ]]; then
        VENV_SIZE=$(du -sh "$VENV_DIR" 2>/dev/null | cut -f1 || echo "unknown")
        echo -e "${BOLD}[3] Virtual environment${NC}"
        echo "    Path: $VENV_DIR"
        echo "    Size: $VENV_SIZE"
        echo ""
        if prompt_yn_strict "    Remove virtual environment?"; then
            rm -rf "$VENV_DIR"
            ok "Virtual environment removed."
        else
            KEPT_VENV=true
            info "Skipped virtual environment."
        fi
        echo ""
    fi

    # [4] Source code (includes RAG index and triage databases via editable install)
    KEPT_SRC=false
    SRC_DIR="$(dirname "$INSTALL_DIR")"
    SRC_REPOS=()
    for d in "$INSTALL_DIR" "$SRC_DIR/vhir" "$SRC_DIR/opensearch-mcp"; do
        [[ -d "$d" ]] && SRC_REPOS+=("$d")
    done
    if [[ ${#SRC_REPOS[@]} -gt 0 ]]; then
        SRC_SIZE=$(du -shc "${SRC_REPOS[@]}" 2>/dev/null | tail -1 | cut -f1 || echo "unknown")
        echo -e "${BOLD}[4] Source code${NC}"
        for d in "${SRC_REPOS[@]}"; do echo "    Path: $d"; done
        echo "    Size: $SRC_SIZE"

        # Surface RAG index and triage DB sizes if present
        INCLUDES=""
        RAG_DIR="$SRC_DIR/sift-mcp/packages/forensic-rag/data"
        if [[ -d "$RAG_DIR/chroma" ]]; then
            RAG_SIZE=$(du -sh "$RAG_DIR" 2>/dev/null | cut -f1)
            [[ -n "$RAG_SIZE" ]] && INCLUDES="RAG index (~$RAG_SIZE)"
        fi
        TRIAGE_DIR="$SRC_DIR/sift-mcp/packages/windows-triage/data"
        if [[ -f "$TRIAGE_DIR/known_good.db" ]]; then
            TRIAGE_SIZE=$(du -sh "$TRIAGE_DIR" 2>/dev/null | cut -f1)
            if [[ -n "$TRIAGE_SIZE" ]]; then
                if [[ -n "$INCLUDES" ]]; then
                    INCLUDES="$INCLUDES, triage databases (~$TRIAGE_SIZE)"
                else
                    INCLUDES="triage databases (~$TRIAGE_SIZE)"
                fi
            fi
        fi
        [[ -n "$INCLUDES" ]] && echo "    Includes: $INCLUDES"

        echo ""
        if prompt_yn_strict "    Remove source code?"; then
            rm -rf "${SRC_REPOS[@]}"
            rmdir "$SRC_DIR" 2>/dev/null || true
            ok "Source code removed."
        else
            KEPT_SRC=true
            info "Skipped source code."
        fi
        echo ""
    fi

    # [5] Shell profile: Valhuntir's block and an older install's lines, in every file
    OLD_RC='^export VHIR_(EXAMINER|CASES_DIR)=[^$]*$|  # vhir-(path|gateway-ca)$|register-python-argcomplete vhir'
    RC_FILES=()
    for rc in "$HOME/.bashrc" "$HOME/.zshrc" "$HOME/.zshenv"; do
        grep -qE "^# (BEGIN|END) Valhuntir managed block|^# (Valhuntir|ValiHuntIR) Platform\$|$OLD_RC" "$rc" 2>/dev/null && RC_FILES+=("$rc")
    done
    if (( ${#RC_FILES[@]} > 0 )); then
        echo -e "${BOLD}[5] Shell profile${NC}"
        printf '    File: %s\n' "${RC_FILES[@]}"
        echo "    Lines: Valhuntir's block; VHIR_EXAMINER, VHIR_CASES_DIR, PATH, CA, argcomplete"
        echo ""
        if prompt_yn_strict "    Remove Valhuntir lines from these files?"; then
            for rc in "${RC_FILES[@]}"; do
                # a BEGIN with no END would take every line after it: leave that file
                n=$(awk '/^# BEGIN Valhuntir managed block/ && !s { s = 1; n = NR }
                    s && /^# END Valhuntir managed block/ { s = 0 }
                    END { if (s) print n }' "$rc")
                if [[ -n "$n" ]]; then
                    warn "$rc line $n: '# BEGIN Valhuntir managed block' has no END line: this file is left unchanged; remove the block by hand"
                    continue
                fi
                tmp=$(mktemp)
                awk -v old="$OLD_RC" '/^# BEGIN Valhuntir managed block/ { s = 1 }
                    s { if (/^# END Valhuntir managed block/) s = 0; next }
                    /^# (Valhuntir|ValiHuntIR) Platform$/ { b = ""; next }
                    $0 ~ old { next }
                    /^$/ { b = b "\n"; next }
                    { printf "%s%s\n", b, $0; b = "" }
                    END { printf "%s", b }' "$rc" > "$tmp" && cat "$tmp" > "$rc"
                rm -f "$tmp"
            done
            ok "Shell profile cleaned."
        else
            info "Skipped. Remove manually if needed."
        fi
        echo ""
    fi

    # [6] Gateway config and credentials
    CONFIG_FILES=()
    for f in gateway.yaml manifest.json config.yaml opensearch.yaml; do
        [[ -f "$HOME/.vhir/$f" ]] && CONFIG_FILES+=("$HOME/.vhir/$f")
    done
    TLS_DIR="$HOME/.vhir/tls"
    if [[ ${#CONFIG_FILES[@]} -gt 0 ]] || [[ -d "$TLS_DIR" ]]; then
        echo -e "${BOLD}[6] Gateway config and credentials${NC}"
        for f in "${CONFIG_FILES[@]}"; do
            echo "    $f"
        done
        [[ -d "$TLS_DIR" ]] && echo "    $TLS_DIR/ (TLS certificates)"
        echo ""
        if prompt_yn_strict "    Remove gateway config and credentials?"; then
            for f in "${CONFIG_FILES[@]}"; do
                rm -f "$f"
            done
            [[ -d "$TLS_DIR" ]] && rm -rf "$TLS_DIR"
            ok "Gateway config removed."
        else
            info "Skipped gateway config."
        fi
        echo ""
    fi

    # [7] Remaining ~/.vhir/ contents (hooks, logs, start-gateway.sh)
    # Exclude items the user chose to keep in steps 3-4
    VHIR_DIR="$HOME/.vhir"
    if [[ -d "$VHIR_DIR" ]]; then
        EXCLUDE_ARGS=()
        $KEPT_VENV && EXCLUDE_ARGS+=(! -name "venv" ! -name "python")
        $KEPT_SRC  && EXCLUDE_ARGS+=(! -name "src")
        EXCLUDE_ARGS+=(! -name gateway.yaml ! -name manifest.json ! -name config.yaml ! -name opensearch.yaml ! -name tls)

        REMAINING=$(find "$VHIR_DIR" -mindepth 1 -maxdepth 1 "${EXCLUDE_ARGS[@]}" 2>/dev/null | head -5)
        if [[ -n "$REMAINING" ]]; then
            echo -e "${BOLD}[7] Remaining ~/.vhir/ contents${NC}"
            while IFS= read -r item; do
                echo "    $(basename "$item")"
            done <<< "$REMAINING"
            REMAINING_COUNT=$(find "$VHIR_DIR" -mindepth 1 -maxdepth 1 "${EXCLUDE_ARGS[@]}" 2>/dev/null | wc -l)
            if (( REMAINING_COUNT > 5 )); then
                echo "    ... and $((REMAINING_COUNT - 5)) more"
            fi
            echo ""
            if prompt_yn_strict "    Remove remaining ~/.vhir/ contents?"; then
                # Remove only items not preserved in earlier steps
                find "$VHIR_DIR" -mindepth 1 -maxdepth 1 "${EXCLUDE_ARGS[@]}" -exec rm -rf {} +
                ok "Remaining ~/.vhir/ contents removed."
            else
                info "Skipped. Directory preserved at $VHIR_DIR"
            fi
        else
            # Only remove directory if truly empty
            rmdir "$VHIR_DIR" 2>/dev/null || true
        fi
        echo ""
    fi

    # [8] Approval ledgers and signing keys (/var/lib/vhir)
    VERIF_DIR="/var/lib/vhir"
    if [[ -d "$VERIF_DIR" ]]; then
        echo -e "${BOLD}[8] Approval ledgers and signing keys${NC}"
        # What can't be read can't be listed or counted: leave it, and go on.
        UNREADABLE=""
        for d in "$VERIF_DIR" "$VERIF_DIR/verification" "$VERIF_DIR/passwords" "$VERIF_DIR/keys" "$VERIF_DIR/ledger"; do
            [[ ! -e "$d" ]] || { [[ -r "$d" && -x "$d" ]]; } || UNREADABLE="$d"
        done
        if [[ -n "$UNREADABLE" ]]; then
            warn "Can't read $UNREADABLE (owner: $(stat -c %U "$UNREADABLE" 2>/dev/null || echo unknown)): not removing $VERIF_DIR. Run uninstall as that user."
        else
            # A count find couldn't finish isn't printed as a number.
            if [[ ! -d "$VERIF_DIR/verification" ]]; then
                LEDGERS="0 ledger files"
            elif FOUND=$(find "$VERIF_DIR/verification" -name "*.jsonl" 2>/dev/null); then
                LEDGERS="$(printf '%s' "$FOUND" | grep -c . || true) ledger files"
            else
                LEDGERS="ledger files: count unavailable, part of verification/ can't be read"
            fi
            if [[ ! -d "$VERIF_DIR/ledger" ]]; then
                CHAINS="0 signed chains"
            elif FOUND=$(find "$VERIF_DIR/ledger" -name "*.jsonl" 2>/dev/null); then
                CHAINS="$(printf '%s' "$FOUND" | grep -c . || true) signed chains"
            else
                CHAINS="signed chains: count unavailable, part of ledger/ can't be read"
            fi
            echo "    Removes $VERIF_DIR/ and everything in it ($LEDGERS, $CHAINS):"
            ls -A "$VERIF_DIR" | sed 's|^|      |'
            echo -e "    ${YELLOW}Contains the signed approval chains, 0.6 approval records and the examiners' signing keys.${NC}"
            echo -e "    ${YELLOW}Without them this box can't sign for those examiners, and a case verifies only from the copies that close, export or backup put in it.${NC}"
            echo ""
            if prompt_yn_strict "    Remove $VERIF_DIR? (requires sudo)"; then
                sudo rm -rf "$VERIF_DIR" && ok "Approval ledgers and signing keys removed." || warn "Could not remove $VERIF_DIR (sudo required)"
            else
                info "Skipped. Ledgers and signing keys preserved at $VERIF_DIR"
            fi
        fi
        echo ""
    fi

    # [9] AppArmor bwrap profile
    BWRAP_PROFILE="/etc/apparmor.d/bwrap"
    if [[ -f "$BWRAP_PROFILE" ]]; then
        echo -e "${BOLD}[9] AppArmor bwrap profile${NC}"
        echo "    Path: $BWRAP_PROFILE"
        echo ""
        if prompt_yn_strict "    Remove AppArmor bwrap profile? (requires sudo)"; then
            if sudo rm -f "$BWRAP_PROFILE"; then
                if sudo apparmor_parser --remove bwrap 2>/dev/null || sudo systemctl reload apparmor 2>/dev/null; then
                    ok "AppArmor bwrap profile removed and unloaded."
                else
                    ok "AppArmor bwrap profile removed from disk."
                    info "Could not unload from kernel. Profile will clear on next reboot."
                fi
            else
                warn "Could not remove $BWRAP_PROFILE (sudo required)"
            fi
        else
            info "Skipped. Profile preserved at $BWRAP_PROFILE"
        fi
        echo ""
    fi

    # Case data warning
    CASES_DIR="$HOME/cases"
    if [[ -d "$CASES_DIR" ]]; then
        echo -e "${YELLOW}${BOLD}Case data preserved${NC}"
        echo "    $CASES_DIR"
        echo "    Case data is never removed by uninstall."
        echo "    Back up and remove manually if needed."
        echo ""
    fi

    echo -e "${BOLD}Uninstall complete.${NC}"
    exit 0
fi

# =============================================================================
# Banner
# =============================================================================

echo ""
echo -e "${BOLD}============================================================${NC}"
echo -e "${BOLD}  Valhuntir — SIFT Platform Installer${NC}"
echo -e "${BOLD}  Artificial Intelligence Incident Response${NC}"
echo -e "${BOLD}============================================================${NC}"
echo ""

# =============================================================================
# Phase 1: Prerequisites
# =============================================================================

header "Checking Prerequisites"

# Python: the venv block picks the venv's interpreter with
# deps/python-choice.sh (a final 3.11+ in /usr/bin, else a private 3.12).
PYTHON=""

# uv makes the venv; it is installed in Phase 4 if missing
if command -v uv &>/dev/null; then
    ok "uv available"
elif command -v curl &>/dev/null || command -v wget &>/dev/null; then
    ok "uv will be installed in Phase 4"
else
    err "Neither uv, curl, nor wget found"
    echo "  Install curl: sudo apt install curl"
    exit 1
fi

# git
if command -v git &>/dev/null; then
    ok "git $(git --version | awk '{print $3}')"
else
    err "git not found"
    echo "  Install: sudo apt install git"
    exit 1
fi

# curl (used for health checks and network test)
if command -v curl &>/dev/null; then
    ok "curl available"
else
    err "curl not found"
    echo "  Install: sudo apt install curl"
    exit 1
fi

# bubblewrap + socat (kernel sandbox: required for Claude Code; Codex bundles its own bwrap and can use the system one)
if command -v bwrap &>/dev/null; then
    ok "bubblewrap (bwrap) available"
else
    info "Installing bubblewrap (kernel sandbox for Claude Code and Codex)..."
    if apt_install bubblewrap; then
        ok "bubblewrap installed"
    else
        BWRAP_FAILED=$(failure_reason "$APT_OUT" "apt exited $APT_RC")
        warn "Could not install bubblewrap. Claude Code sandbox (L9) will not function."
        echo "  Install manually: sudo apt install bubblewrap"
    fi
fi

if command -v socat &>/dev/null; then
    ok "socat available"
else
    info "Installing socat (required for sandbox network proxy)..."
    if apt_install socat; then
        ok "socat installed"
    else
        SOCAT_FAILED=$(failure_reason "$APT_OUT" "apt exited $APT_RC")
        warn "Could not install socat. Sandbox network proxy may not function."
        echo "  Install manually: sudo apt install socat"
    fi
fi

# openssl (required for --remote)
if $REMOTE_MODE; then
    if command -v openssl &>/dev/null; then
        ok "openssl available (needed for TLS)"
    else
        err "openssl not found (required for --remote TLS)"
        echo "  Install: sudo apt install openssl"
        exit 1
    fi
fi

# Network check
if curl -sf --max-time 10 "https://github.com" &>/dev/null; then
    ok "Network access to GitHub"
elif git ls-remote https://github.com/AppliedIR/sift-mcp.git HEAD &>/dev/null 2>&1; then
    ok "Network access to GitHub"
else
    warn "Cannot reach GitHub. Installation requires network access."
    exit 1
fi

# The ledger directories may belong to another examiner OS user: never take
# them over (that user could no longer approve or verify), and stop before
# any sudo, so neither directory is touched.
for d in /var/lib/vhir/verification /var/lib/vhir/passwords /var/lib/vhir/keys /var/lib/vhir/ledger; do
    if [ -d "$d" ] && [ ! -L "$d" ] && [ ! -O "$d" ] && [ "$(stat -c %u "$d")" != 0 ]; then
        err "$d/ belongs to $(stat -c %U "$d"), not $USER: the ledger is theirs. One examiner OS user per machine is supported; run the installer as $(stat -c %U "$d")."
        exit 1
    fi
done

# =============================================================================
# Phase 1b: Verification Ledger Directory
# =============================================================================

if [ -d /var/lib/vhir/verification ] && [ ! -L /var/lib/vhir/verification ] && [ -O /var/lib/vhir/verification ] && [ -w /var/lib/vhir/verification ]; then
    ok "0.6 approval records: /var/lib/vhir/verification/"
else
    info "Creating the 0.6 approval records folder (requires sudo)..."
    if [ ! -L /var/lib/vhir/verification ] && sudo mkdir -p /var/lib/vhir/verification && \
       sudo chown "$USER:$USER" /var/lib/vhir/verification && \
       sudo chmod 700 /var/lib/vhir/verification; then
        ok "0.6 approval records: /var/lib/vhir/verification/"
    else
        err "Could not create /var/lib/vhir/verification/"
        echo "  It holds the 0.6 approval records that approvals made before signing are checked against."
        echo "  Run: sudo mkdir -p /var/lib/vhir/verification && sudo chown $USER:$USER /var/lib/vhir/verification && sudo chmod 700 /var/lib/vhir/verification"
        exit 1
    fi
fi

# =============================================================================
# Phase 1b2: Signing Directories (passphrase verifiers, signing keys, ledger)
# =============================================================================
# passwords/: the passphrase verifiers (and 0.6 passwords); keys/: each
# examiner's wrapped signing key; ledger/: the signed approval chains and
# their case locks. Each is the examiner OS user's, mode 700.

for d in /var/lib/vhir/passwords /var/lib/vhir/keys /var/lib/vhir/ledger; do
    if [ -d "$d" ] && [ ! -L "$d" ] && [ -O "$d" ] && [ -w "$d" ]; then
        ok "Signing folder: $d/"
    else
        info "Creating $d/ (requires sudo)..."
        if [ ! -L "$d" ] && sudo mkdir -p "$d" && \
           sudo chown "$USER:$USER" "$d" && \
           sudo chmod 700 "$d"; then
            ok "Signing folder: $d/"
        else
            err "Could not create $d/"
            echo "  Run: sudo mkdir -p $d && sudo chown $USER:$USER $d && sudo chmod 700 $d"
            exit 1
        fi
    fi
done

# =============================================================================
# Phase 1c: Sandbox Diagnostic + AppArmor Fix
# =============================================================================
# Claude Code's kernel sandbox (L9) uses bubblewrap to isolate Bash commands
# in network and PID namespaces. On non-setuid bwrap (all Ubuntu 18.10+),
# this requires unprivileged user namespace support in the kernel.
#
# Multiple mechanisms can block user namespaces:
#   - AppArmor restrict_unprivileged_userns (Ubuntu 23.10+)
#   - kernel.unprivileged_userns_clone=0 (older Ubuntu, hardened kernels)
#   - Container restrictions (Docker, LXC without nesting)
#   - WSL1 (no namespace support)
#   - user.max_user_namespaces=0
#
# See: https://appliedir.github.io/Valhuntir/security/ (L9 — Kernel Sandbox)

BWRAP_PROFILE="/etc/apparmor.d/bwrap"

# Container detection — covers Docker, Podman, LXC, nspawn, Kubernetes
_is_container() {
    if command -v systemd-detect-virt &>/dev/null; then
        local virt
        virt=$(systemd-detect-virt --container 2>/dev/null)
        # Exclude "wsl" — handled by dedicated WSL check in cascade
        [[ $? -eq 0 && "$virt" != "wsl" ]] && return 0
    fi
    [[ -f /.dockerenv ]] && return 0
    [[ -f /run/.containerenv ]] && return 0
    grep -qE '/(docker|lxc|containerd|kubepods)' /proc/1/cgroup 2>/dev/null && return 0
    return 1
}

if command -v bwrap &>/dev/null; then
    # Test what the sandbox actually does: network namespace isolation
    # Capture exit code without letting set -e kill the script on failure
    BWRAP_RC=0
    BWRAP_ERR=$(timeout 5 bwrap --ro-bind / / --unshare-net -- /bin/true 2>&1) || BWRAP_RC=$?

    if [[ $BWRAP_RC -eq 0 ]]; then
        ok "Sandbox: bwrap network namespace works"

    # --- Timeout? (RC=124 from timeout command) ---
    elif [[ $BWRAP_RC -eq 124 ]]; then
        warn "Sandbox test timed out (5s)."
        echo "  bwrap may be hanging on a kernel call."
        echo "  Run: timeout 5 bwrap --ro-bind / / --unshare-net -- /bin/true"

    # --- Container? (check first — overrides everything else) ---
    elif _is_container; then
        warn "Sandbox test failed — running inside a container."
        [[ -n "$BWRAP_ERR" ]] && echo "  bwrap: $BWRAP_ERR"
        echo "  Containers restrict namespace creation by default."
        echo ""
        echo "  Docker:  run with --privileged or --security-opt seccomp=unconfined"
        echo "  LXC/LXD: set security.nesting=true on the container profile"
        echo "  Podman:  podman run --privileged or --security-opt label=disable"
        echo ""
        echo "  If you cannot enable privileged namespaces, Claude Code's"
        echo "  enableWeakerNestedSandbox provides partial isolation (network +"
        echo "  filesystem restrictions remain; process isolation is reduced)."
        echo "  Set in settings.json: \"sandbox\": {\"enableWeakerNestedSandbox\": true}"
        echo "  WARNING: This weakens process isolation. Only use inside containers."

    # --- WSL1? ---
    elif [[ "$(uname -r)" == *Microsoft* || "$(uname -r)" == *WSL* ]] \
         && [[ "$(uname -r)" != *microsoft-standard-WSL2* ]]; then
        warn "Sandbox test failed — WSL1 does not support user namespaces."
        [[ -n "$BWRAP_ERR" ]] && echo "  bwrap: $BWRAP_ERR"
        echo "  Upgrade to WSL2: wsl --set-version <distro> 2"

    # --- AppArmor bwrap profile already installed but test still fails? ---
    elif [[ -f "$BWRAP_PROFILE" ]]; then
        warn "AppArmor bwrap profile exists at $BWRAP_PROFILE but sandbox test failed."
        [[ -n "$BWRAP_ERR" ]] && echo "  bwrap: $BWRAP_ERR"
        echo "  Try: sudo apparmor_parser -rT $BWRAP_PROFILE (or reboot)"

    # --- AppArmor userns restriction? (Ubuntu 23.10+) ---
    elif [[ "$(sysctl -n kernel.apparmor_restrict_unprivileged_userns 2>/dev/null)" == "1" ]]; then
        echo ""
        warn "Sandbox test failed."
        echo "  AppArmor on this system blocks unprivileged user namespaces"
        echo "  (kernel.apparmor_restrict_unprivileged_userns=1). This prevents"
        echo "  Claude Code's kernel sandbox (L9) from isolating Bash commands."
        echo ""
        echo "  Recommended fix: install a targeted AppArmor profile that grants"
        echo "  only /usr/bin/bwrap the 'userns' permission. This only affects"
        echo "  /usr/bin/bwrap — other processes are not changed."
        echo ""
        echo "  Profile location: $BWRAP_PROFILE"
        echo "  Side effect:      Any process using /usr/bin/bwrap gains user namespace access."
        echo ""

        if ! prompt_yn "  Install AppArmor profile for bwrap? (requires sudo)" "y"; then
            info "Skipped. The kernel sandbox (L9) will not function on this system."
            echo "  You can install the profile later by re-running setup-sift.sh."
        elif ! sudo tee "$BWRAP_PROFILE" > /dev/null << 'APPARMOR'
# AppArmor profile for bubblewrap — grants user namespace access.
# Installed by Valhuntir setup-sift.sh for Claude Code kernel sandbox (L9).
# This profile is specific to /usr/bin/bwrap and does not affect other
# processes. Safe to remove: sudo rm /etc/apparmor.d/bwrap && sudo systemctl reload apparmor
abi <abi/4.0>,
include <tunables/global>

profile bwrap /usr/bin/bwrap flags=(unconfined) {
  userns,
  include if exists <local/bwrap>
}
APPARMOR
        then
            warn "Could not write AppArmor profile (sudo required)."
            echo "  The kernel sandbox (L9) will not function on this system."
            echo "  Manual fix:"
            echo "    sudo tee $BWRAP_PROFILE << 'EOF'"
            echo "    abi <abi/4.0>,"
            echo "    include <tunables/global>"
            echo "    profile bwrap /usr/bin/bwrap flags=(unconfined) {"
            echo "      userns,"
            echo "      include if exists <local/bwrap>"
            echo "    }"
            echo "    EOF"
            echo "    sudo systemctl reload apparmor"
        else
            # Profile written — try to load it
            PARSER_OUTPUT=""
            if PARSER_OUTPUT=$(sudo apparmor_parser -rT "$BWRAP_PROFILE" 2>&1); then
                PROFILE_LOADED=true
            elif PARSER_OUTPUT=$(sudo apparmor_parser -r "$BWRAP_PROFILE" 2>&1); then
                PROFILE_LOADED=true
            elif sudo systemctl reload apparmor 2>/dev/null; then
                PROFILE_LOADED=true
            else
                PROFILE_LOADED=false
            fi

            if $PROFILE_LOADED; then
                if bwrap --ro-bind / / --unshare-net -- /bin/true 2>/dev/null; then
                    ok "AppArmor bwrap profile installed and verified"
                else
                    warn "AppArmor profile installed and loaded but sandbox test still fails."
                    echo "  This may require a reboot to take effect."
                    echo "  After reboot, verify: bwrap --ro-bind / / --unshare-net -- /bin/true"
                fi
            else
                warn "Could not load AppArmor profile."
                if [[ -n "$PARSER_OUTPUT" ]]; then
                    echo "  apparmor_parser: $PARSER_OUTPUT"
                fi
                echo "  Profile written to $BWRAP_PROFILE but not active."
                echo "  Try: sudo apparmor_parser -rT $BWRAP_PROFILE"
                echo "  Or reboot to load the profile automatically."
            fi
        fi

    # --- unprivileged_userns_clone=0? (pre-23.10 mechanism, hardened kernels) ---
    elif [[ "$(sysctl -n kernel.unprivileged_userns_clone 2>/dev/null)" == "0" ]]; then
        warn "Sandbox test failed — user namespaces disabled by sysctl."
        [[ -n "$BWRAP_ERR" ]] && echo "  bwrap: $BWRAP_ERR"
        echo "  kernel.unprivileged_userns_clone=0 prevents bwrap from creating"
        echo "  the namespaces needed for Claude Code's kernel sandbox (L9)."
        echo ""
        echo "  Temporary fix:"
        echo "    sudo sysctl -w kernel.unprivileged_userns_clone=1"
        echo ""
        echo "  Permanent fix:"
        echo "    echo 'kernel.unprivileged_userns_clone=1' | sudo tee /etc/sysctl.d/60-userns.conf"
        echo "    sudo sysctl --system"

    # --- user.max_user_namespaces=0? ---
    elif [[ "$(sysctl -n user.max_user_namespaces 2>/dev/null)" == "0" ]]; then
        warn "Sandbox test failed — user namespace limit is zero."
        [[ -n "$BWRAP_ERR" ]] && echo "  bwrap: $BWRAP_ERR"
        echo "  Fix: sudo sysctl -w user.max_user_namespaces=15000"

    # --- Unknown cause ---
    else
        warn "Sandbox test failed."
        if [[ -n "$BWRAP_ERR" ]]; then
            echo "  bwrap: $BWRAP_ERR"
        fi
        echo "  Run manually to diagnose: bwrap --ro-bind / / --unshare-net -- /bin/true"
        echo "  The kernel sandbox (L9) may not function correctly."
    fi
else
    warn "Sandbox test skipped: bubblewrap (bwrap) isn't installed, so the kernel sandbox (L9) is off."
fi

# =============================================================================
# Phase 2: Tier Selection
# =============================================================================

header "Tier Selection"

if [[ -z "$MODE" ]]; then
    if $AUTO_YES; then
        MODE="recommended"
    else
        echo "  1. Quick        — forensic-mcp, sift-mcp, gateway (~3 min)"
        echo "  2. Recommended  — Adds RAG search + Windows triage (~30 min)"
        echo "  3. Custom       — Choose individual packages"
        echo ""
        CHOICE=$(prompt "Choose" "2")
        case "$CHOICE" in
            1) MODE="quick" ;;
            3) MODE="custom" ;;
            *) MODE="recommended" ;;
        esac
    fi
fi

case "$MODE" in
    quick)       TIER_DISPLAY="Quick" ;;
    recommended) TIER_DISPLAY="Recommended" ;;
    custom)      TIER_DISPLAY="Custom" ;;
esac

info "Install tier: $TIER_DISPLAY"

# Flags for optional packages
INSTALL_RAG=false
INSTALL_TRIAGE=false
INSTALL_OPENCTI=false

case "$MODE" in
    quick)
        # Core only
        ;;
    recommended)
        INSTALL_RAG=true
        INSTALL_TRIAGE=true
        ;;
    custom)
        echo ""
        echo -e "  ${BOLD}Always installed:${NC}"
        echo "    forensic-knowledge   — Forensic tool + artifact knowledge base"
        echo "    sift-common          — Shared audit, logging, output utilities"
        echo "    forensic-mcp         — Case management, findings, discipline"
        echo "    sift-mcp             — Forensic tool execution on SIFT"
        echo "    sift-gateway         — HTTP gateway for all MCPs"
        echo ""
        echo -e "  ${BOLD}Optional packages:${NC}"
        prompt_yn "    Install forensic-rag (knowledge search — Sigma, MITRE, KAPE)?" "y" && INSTALL_RAG=true
        prompt_yn "    Install windows-triage (Windows baseline validation)?" "y" && INSTALL_TRIAGE=true
        prompt_yn "    Install opencti (threat intelligence — needs OpenCTI server)?" "n" && INSTALL_OPENCTI=true
        prompt_yn "    Install opensearch-mcp (evidence indexing — needs Docker)?" "n" && INSTALL_OPENSEARCH_FLAG=true
        echo ""
        ;;
esac

# --- PyTorch build: knowledge search (forensic-rag) embeds with PyTorch ---
# The flag, else the build already in the venv, else CPU. Asked only when
# interactive and either the venv has PyTorch but was never asked (the record
# is in the manifest) or RAG is being installed without it. macOS has one
# build (PyPI's, no CUDA) and is never asked.
TORCH_INSTALLED=""
if [[ -x "$VENV_DIR/bin/python" ]]; then
    TORCH_INSTALLED=$("$VENV_DIR/bin/python" -c \
        'import importlib.metadata as m; print(m.version("torch"))' 2>/dev/null) || true
fi
TORCH_RECORD=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1])).get("torch_variant", ""))' \
    "$HOME/.vhir/manifest.json" 2>/dev/null) || true
if [[ "$PLATFORM" == "Darwin" ]]; then
    if [[ -n "$TORCH_FLAG" ]]; then
        info "--$TORCH_FLAG is not applicable on macOS (PyPI's PyTorch has no CUDA)."
    fi
    TORCH_VARIANT=pypi
    TORCH_RECORD=""
elif [[ -n "$TORCH_FLAG" ]]; then
    TORCH_VARIANT=$TORCH_FLAG
    TORCH_RECORD=$TORCH_FLAG
else
    if [[ "$TORCH_INSTALLED" == *+cpu ]]; then
        TORCH_VARIANT=cpu
    elif [[ -n "$TORCH_INSTALLED" ]]; then
        TORCH_VARIANT=gpu
    else
        TORCH_VARIANT=cpu
    fi
    # A terminal: stdin, or /dev/tty for `curl | bash` (readable /dev/tty
    # alone isn't enough: it exists without one).
    if ! $AUTO_YES && { [[ -t 0 ]] || { : </dev/tty; } 2>/dev/null; } \
        && { { [[ -n "$TORCH_INSTALLED" && -z "$TORCH_RECORD" ]]; } \
        || { $INSTALL_RAG && [[ -z "$TORCH_INSTALLED" ]]; }; }; then
        if command -v nvidia-smi &>/dev/null && timeout 10 nvidia-smi -L 2>/dev/null | grep -q '^GPU'; then
            gpu_found="an NVIDIA GPU was found"
        else
            gpu_found="no NVIDIA GPU was found"
        fi
        echo ""
        echo -e "  ${BOLD}PyTorch for knowledge search${NC} ($gpu_found):"
        if [[ -n "$TORCH_INSTALLED" ]]; then
            echo "    Installed now: the $(tr a-z A-Z <<< "$TORCH_VARIANT") build (torch $TORCH_INSTALLED)."
            echo "    Choosing the other build replaces it; CUDA packages it leaves are listed after the install."
        fi
        echo "    cpu  about 0.2 GB download, 0.7 GB on disk; slower index builds"
        echo "    gpu  about 3 GB download, 5.4 GB on disk; much faster index builds; needs an NVIDIA GPU"
        while true; do
            # No answer (end of input) must not become a silent CPU swap.
            if ! read -rp "$(echo -e "${BOLD}    PyTorch build (cpu/gpu)${NC} [cpu]: ")" choice < "$READ_FROM"; then
                echo ""
                err "No answer to the PyTorch question; nothing installed. Re-run with --cpu or --gpu."
                exit 1
            fi
            choice=$(tr A-Z a-z <<< "${choice:-cpu}")
            case "$choice" in
                cpu|gpu) TORCH_VARIANT=$choice; break ;;
                *) echo "    Please enter cpu or gpu." ;;
            esac
        done
        TORCH_RECORD=$TORCH_VARIANT
    else
        info "PyTorch build: $TORCH_VARIANT (switch with --cpu or --gpu)."
    fi
fi

# =============================================================================
# Phase 3: Clone Repository
# =============================================================================

header "Source Repository"

INSTALL_DIR=$(realpath -m "$INSTALL_DIR")
mkdir -p "$(dirname "$INSTALL_DIR")"
VHIR_DIR="$(dirname "$INSTALL_DIR")/vhir"
OPENSEARCH_MCP_DIR="$INSTALL_DIR/../opensearch-mcp"
if [ ! -d "$OPENSEARCH_MCP_DIR" ] && [ -d "$HOME/.vhir/src/opensearch-mcp" ]; then
    OPENSEARCH_MCP_DIR="$HOME/.vhir/src/opensearch-mcp"
fi

# --- The latest release's code ---
# All the repos are settled here, before anything is installed from them: at the commits
# of one release (release.json in the vhir repo, read by its src/vhir_cli/release.py, as
# `vhir update` does), or not moved at all. A checkout with a commit checked out (no
# branch) is a developer's choice of code: then nothing is moved to a release.
SOURCES=()       # NAME, DIR and new or kept, one after another
SOURCES_STALE="" # an existing checkout that couldn't be fetched

get_source() {  # NAME DIR REPO
    local how=kept
    if [[ -d "$2/.git" ]]; then
        if ! git -C "$2" symbolic-ref --quiet HEAD >/dev/null; then
            info "$1: using the commit checked out in $2"
            FROM_MAIN=true
        elif git -C "$2" fetch --quiet origin; then
            ok "$1 checked for updates ($2)"
        else
            SOURCES_STALE="$1"
        fi
    elif [[ -d "$2" ]]; then
        err "$2 exists but is not a git repository"
        echo "  Remove it or choose a different --install-dir"
        exit 1
    else
        info "Cloning $1..."
        # vhir.unplaced: cloned, and not yet at a release (a run that stopped here)
        if ! git clone --quiet -c vhir.unplaced=true "https://github.com/AppliedIR/$3.git" "$2"; then
            err "Failed to clone $1"
            echo "  Check network access and try again"
            exit 1
        fi
        ok "$1 cloned to $2"
    fi
    [[ "$(git -C "$2" config --get vhir.unplaced || true)" != true ]] || how=new
    SOURCES+=("$1" "$2" "$how")
}

# The release can't be used. A new install stops; one that has code keeps it.
no_release() {
    local i
    for ((i = 2; i < ${#SOURCES[@]}; i += 3)); do
        [[ "${SOURCES[i]}" == new ]] || continue
        err "$1"
        echo "  Nothing was installed. Run the installer again later."
        exit 1
    done
    warn "$1"
    warn "Could not update the code. Continuing with existing code."
}

# Prints "release VERSION", then "NAME STATE COMMIT" for each repo; on a problem says it
# and exits 1.
read_release() {
    local reader
    reader=$(git -C "$VHIR_DIR" show origin/main:src/vhir_cli/release.py 2>/dev/null) || {
        echo "No numbered release is published yet"
        return 1
    }
    VHIR_RELEASE_READER="$reader" python3 -I - "${SOURCES[@]}" <<'READ_RELEASE'
import os, re, subprocess, sys, types
from pathlib import Path

release = types.ModuleType("release")
sys.modules["release"] = release
exec(compile(os.environ["VHIR_RELEASE_READER"], "release.py", "exec"), release.__dict__)
args = sys.argv[1:]
repos = [(name, Path(where)) for name, where in zip(args[::3], args[1::3])]
kept = subprocess.run(
    ["git", "-C", str(dict(repos)["vhir"]), "show", "HEAD:pyproject.toml"],
    capture_output=True, text=True,
).stdout
version = re.search(r'^version = "([^"]+)"', kept, re.M)
try:
    plan = release.plan(repos, version[1] if version else "0")
    changes = release.local_changes(plan.behind)
except release.ReleaseError as e:
    sys.exit(print(f"The release can't be used: {e}") or 1)
if changes:
    sys.exit(print("There are local changes in " + ", ".join(changes)) or 1)
if plan.release is None and "new" in args[2::3]:
    sys.exit(print("No numbered release is published yet") or 1)
print("release", plan.release.version if plan.release else "none")
for step in plan.steps:
    print(step.name, step.state, step.target)
READ_RELEASE
}

place_sources() {
    local i name dir how said word state commit
    if $FROM_MAIN; then
        for ((i = 0; i < ${#SOURCES[@]}; i += 3)); do
            name=${SOURCES[i]} dir=${SOURCES[i + 1]} how=${SOURCES[i + 2]}
            git -C "$dir" symbolic-ref --quiet HEAD >/dev/null || continue
            if [[ "$how" == kept ]] && ! git -C "$dir" merge --quiet --ff-only origin/main; then
                warn "Could not update $name. Continuing with existing code."
            fi
            git -C "$dir" config --unset-all vhir.unplaced || true
        done
        warn "This is development code, not a numbered release."
        return 0
    fi
    if [[ -n "$SOURCES_STALE" ]]; then
        no_release "Could not fetch $SOURCES_STALE"
        return 0
    fi
    if ! said=$(read_release); then
        no_release "${said:-Could not read the release}"
        return 0
    fi
    while read -r word state commit; do
        if [[ "$word" == release ]]; then
            [[ "$state" == none ]] || ok "Valhuntir $state is the latest release"
            continue
        fi
        for ((i = 0; i < ${#SOURCES[@]}; i += 3)); do
            [[ "${SOURCES[i]}" == "$word" ]] || continue
            dir=${SOURCES[i + 1]} how=${SOURCES[i + 2]}
            if [[ "$how" == new ]]; then
                git -C "$dir" reset --quiet --hard "$commit"
                git -C "$dir" config --unset-all vhir.unplaced
            elif [[ "$state" == behind ]]; then
                git -C "$dir" merge --quiet --ff-only "$commit"
            elif [[ "$state" == ahead ]]; then
                warn "$word is newer than the latest release. Continuing with existing code."
            fi
        done
    done <<<"$said"
}

get_source sift-mcp "$INSTALL_DIR" sift-mcp
get_source vhir "$VHIR_DIR" Valhuntir  # vhir-cli: case-mcp and report-mcp need it
if $INSTALL_OPENSEARCH_FLAG || [ -d "$OPENSEARCH_MCP_DIR/.git" ]; then
    get_source opensearch-mcp "$OPENSEARCH_MCP_DIR" opensearch-mcp
fi
place_sources

# =============================================================================
# Phase 4: Virtual Environment + Package Installation
# =============================================================================

header "Installing Packages"

# --- uv package manager ---
ensure_uv() {
    if command -v uv &>/dev/null; then
        return
    fi
    info "Installing uv package manager..."
    if ! curl -LsSf https://astral.sh/uv/install.sh | sh 2>/dev/null; then
        err "uv installation failed"
        echo "  Install manually: curl -LsSf https://astral.sh/uv/install.sh | sh"
        exit 1
    fi
    export PATH="$HOME/.local/bin:$PATH"
    if ! command -v uv &>/dev/null; then
        err "uv installed but not found on PATH"
        exit 1
    fi
    ok "uv installed"
}

# Bridge existing pip mirror config to uv
[ -n "${PIP_INDEX_URL:-}" ] && export UV_INDEX_URL="$PIP_INDEX_URL"

ensure_uv

# Older uv installs from the lock without checking its hashes, and says
# nothing; --torch-backend (the CPU PyTorch lock) first appears in 0.6.9 and
# `python install --no-bin` (the private Python) in 0.8.0.
UV_VERSION=$(uv --version 2>/dev/null | awk '{print $2}')
if ! awk -v v="${UV_VERSION:-0}" 'BEGIN { split(v, p, "."); exit !(p[1] + 0 > 0 || p[2] + 0 >= 8) }'; then
    err "uv ${UV_VERSION:-unknown} is older than 0.8.0, which this installer needs for a private Python, --torch-backend and hash checks."
    echo "  Update it: uv self update   (or reinstall: curl -LsSf https://astral.sh/uv/install.sh | sh)"
    exit 1
fi

# --- The venv's Python ---
# A missing dependency lock stops setup before any Python is picked,
# downloaded or rebuilt on (the lock step below needs it too).
DEPS_LOCK="$INSTALL_DIR/deps/vhir.lock"
if [[ "${TORCH_VARIANT:-}" == cpu ]]; then
    DEPS_LOCK="$INSTALL_DIR/deps/vhir-cpu.lock"
fi
if [[ ! -f "$DEPS_LOCK" ]]; then
    err "Dependency lock not found: $DEPS_LOCK"
    exit 1
fi

VENV_DIR=$(realpath -m "$VENV_DIR")
mkdir -p "$(dirname "$VENV_DIR")"

# The venv's interpreter comes from deps/python-choice.sh. install.lock is held
# for the rest of this run; a rebuild an earlier run left part-way is put back
# first, and what a finished one left of its old venv is removed.
source "$INSTALL_DIR/deps/python-choice.sh"
pc_rerun "$INSTALL_DIR/setup-sift.sh" ${SETUP_ARGS[@]+"${SETUP_ARGS[@]}"}
SETUP_RERUN=$REPLY  # the lock's and the process check's refusals end with it
pc_lock "$SETUP_RERUN" || exit 1
pc_resume "$VENV_DIR"

# A folder that is neither a venv nor empty gets no Python: the venv step
# stops on it before anything is picked or downloaded.
NOT_A_VENV=false
if [[ -d "$VENV_DIR" && ! -f "$VENV_DIR/bin/python" && ! -f "$VENV_DIR/pyvenv.cfg" ]] \
    && [[ -n "$(find "$VENV_DIR" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
    NOT_A_VENV=true
fi

if [[ $NOT_A_VENV == false ]] \
    && { [[ ! -f "$VENV_DIR/bin/python" ]] || ! pc_main check "$VENV_DIR"; }; then
    if ! pc_pick; then
        err "No final Python 3.11 or 3.12 in /usr/bin, and a private Python 3.12 could not be downloaded"
        exit 1
    fi
    PYTHON=$PC_PYTHON
    # A system Python without pip or venv (a stock Ubuntu has neither) gets them from
    # apt, as bubblewrap and socat are installed: pip is required, venv is not.
    if [[ $PC_KIND == system ]]; then
        PY_VENV_PKG=$("$PYTHON" -c 'import sys; print("python%d.%d-venv" % sys.version_info[:2])')
        if ! "$PYTHON" -m pip --version &>/dev/null; then
            info "Installing python3-pip (pip for $PYTHON)..."
            apt_install python3-pip && ok "python3-pip installed" || true  # checked below
        fi
        if ! "$PYTHON" -c 'import ensurepip' &>/dev/null; then
            info "Installing $PY_VENV_PKG (venv for $PYTHON)..."
            if apt_install "$PY_VENV_PKG"; then
                ok "$PY_VENV_PKG installed"
            else
                warn "Could not install $PY_VENV_PKG."
                echo "  Install manually: sudo apt install $PY_VENV_PKG"
            fi
        fi
    fi
    if [[ $PC_KIND == system ]] && ! "$PYTHON" -m pip --version &>/dev/null; then
        err "pip not found for $PYTHON"
        echo "  Install: sudo apt install python3-pip"
        exit 1
    fi
    ok "Python $PYTHON"
elif [[ $NOT_A_VENV == false ]]; then
    # A kept venv on 3.13 or later: kept, and said once
    pc_untested "$VENV_DIR"
    if [[ -n $REPLY ]]; then warn "$REPLY"; fi
fi

# A rebuilt venv gets opencti-mcp again when the old one had it (the OpenCTI
# step below), with no question: gateway.yaml's threatintel entry runs it. The
# old venv's python may not run (an OS upgrade removed it), so its dist-info
# is looked for, before the rebuild moves the old venv or the venv step
# removes it.
OPENCTI_KEPT=false
for _dist in "$VENV_DIR"/lib/python*/site-packages/opencti_mcp-*.dist-info; do
    if [[ -d "$_dist" ]]; then
        OPENCTI_KEPT=true
    fi
done
if [[ -f "$VENV_DIR/bin/python" ]] && ! pc_main check "$VENV_DIR"; then
    info "Rebuilding the virtual environment at $VENV_DIR on $PYTHON..."
    pc_rebuild "$VENV_DIR" "$PYTHON" "$SETUP_RERUN" || exit 1
fi

# Every third-party package is installed at the version and hash in the lock
# (as constraint and as build constraint).
# The CPU PyTorch lock pins torch from the PyTorch CPU index, which only
# --torch-backend reaches; 2.14.0+cpu satisfies the GPU lock's ==2.14.0, so a
# switch to GPU has to reinstall it.
LOCK="$INSTALL_DIR/deps/vhir.lock"
if [[ "$TORCH_VARIANT" == cpu ]]; then
    LOCK="$INSTALL_DIR/deps/vhir-cpu.lock"
fi
if [[ ! -f "$LOCK" ]]; then
    err "Dependency lock not found: $LOCK"
    exit 1
fi
LOCKED=(-c "$LOCK" -b "$LOCK")
if [[ "$TORCH_VARIANT" == cpu ]]; then
    LOCKED+=(--torch-backend cpu)
elif [[ "$TORCH_VARIANT" == gpu && "$TORCH_INSTALLED" == *+cpu ]]; then
    LOCKED+=(--reinstall-package torch)
fi
torch_index_hint() {
    if [[ "$TORCH_VARIANT" == cpu ]]; then
        echo "  CPU PyTorch comes from download.pytorch.org; if you use a package mirror, re-run with --gpu."
    fi
}

# --- Virtual environment ---
if [[ -d "$VENV_DIR" && ! -f "$VENV_DIR/bin/python" ]]; then
    if [[ -f "$VENV_DIR/pyvenv.cfg" ]]; then
        warn "Broken virtual environment detected at $VENV_DIR — recreating..."
        rm -rf "$VENV_DIR"
    elif ! rmdir "$VENV_DIR" 2>/dev/null; then
        err "$VENV_DIR exists and is not a virtual environment (no pyvenv.cfg)"
        echo "  Remove it or choose a different --venv"
        exit 1
    fi
fi

if [[ ! -d "$VENV_DIR" ]]; then
    info "Creating virtual environment at $VENV_DIR..."
    if ! uv venv "$VENV_DIR" --python "$PYTHON" --no-python-downloads --seed --quiet; then
        err "Failed to create virtual environment"
        exit 1
    fi
fi

if [[ ! -f "$VENV_DIR/bin/python" ]]; then
    err "Virtual environment at $VENV_DIR is missing python binary"
    exit 1
fi

ok "Virtual environment ready at $VENV_DIR"

VENV_PYTHON="$VENV_DIR/bin/python"

# Helper: install a single package (used for fallback and one-off installs)
install_pkg() {
    local name="$1" path="$2"
    if ! uv pip install --python "$VENV_PYTHON" --quiet "${LOCKED[@]}" -e "$path"; then
        err "Failed to install $name"
        echo "  Check: uv pip install --python $VENV_PYTHON -c $LOCK -b $LOCK -e $path"
        return 1
    fi
    ok "$name installed"
}

INSTALL_ERRORS=0

# Packages already in the venv that the lock names (pip's seeds, or what an
# earlier OpenCTI install pulled in) join the first locked install, so it
# moves them to the lock too.
LOCK_HELD_LIST=$("$VENV_PYTHON" "$INSTALL_DIR/deps/check-lock.py" --installed --lock "$LOCK") \
    || { err "Cannot read the venv's packages against the dependency lock."; exit 1; }
read -ra LOCK_HELD <<< "$LOCK_HELD_LIST"

# --- Core packages (always installed) — batched for unified resolution ---
info "Installing core packages..."
if ! uv pip install --python "$VENV_PYTHON" --quiet "${LOCKED[@]}" ${LOCK_HELD[@]+"${LOCK_HELD[@]}"} \
    -e "$INSTALL_DIR/packages/forensic-knowledge" \
    -e "$INSTALL_DIR/packages/sift-common" \
    -e "$INSTALL_DIR/packages/forensic-mcp" \
    -e "$INSTALL_DIR/packages/sift-mcp" \
    -e "$INSTALL_DIR/packages/sift-gateway" \
    -e "$VHIR_DIR" \
    -e "$INSTALL_DIR/packages/case-mcp" \
    -e "$INSTALL_DIR/packages/report-mcp" \
    -e "$INSTALL_DIR/packages/case-dashboard"; then
    err "Failed to install core packages"
    torch_index_hint
    exit 1
fi
ok "Core packages installed"

# --- Optional packages — batched for unified opentelemetry resolution ---
OPTIONAL_PKGS=""
$INSTALL_TRIAGE  && OPTIONAL_PKGS="$OPTIONAL_PKGS -e $INSTALL_DIR/packages/windows-triage"

if $INSTALL_RAG; then
    echo ""
    info "Installing optional packages (including ML dependencies)..."
    echo "  (may take several minutes on first install)"
    OPTIONAL_PKGS="$OPTIONAL_PKGS -e $INSTALL_DIR/packages/forensic-rag"
fi

if [ -n "$OPTIONAL_PKGS" ]; then
    if ! uv pip install --python "$VENV_PYTHON" --quiet "${LOCKED[@]}" $OPTIONAL_PKGS; then
        # If batched optional fails, try each individually to isolate the failure
        warn "Batched optional install failed. Installing individually..."
        if $INSTALL_TRIAGE; then
            install_pkg "windows-triage-mcp" "$INSTALL_DIR/packages/windows-triage" || {
                warn "windows-triage install failed. Continuing without it."
                INSTALL_TRIAGE=false
            }
        fi
        if $INSTALL_RAG; then
            install_pkg "rag-mcp" "$INSTALL_DIR/packages/forensic-rag" || {
                warn "forensic-rag install failed. Continuing without it."
                torch_index_hint
                INSTALL_RAG=false
            }
        fi
    else
        ok "Optional packages installed"
    fi
fi

# --- OpenSearch MCP (evidence indexing — optional) ---
OPENSEARCH_SETUP_FAILED=""  # the setup script to re-run, if it ran and failed
OPENSEARCH_SNAPSHOTS_FAILED=""  # the same, when only its snapshots weren't set up
OPENSEARCH_KEPT_DATA=""  # the same, when it stopped over kept data with no opensearch.yaml
COMPOSE_FAILED=""  # why Docker Compose v2 didn't install, when it didn't
# setup-opensearch.sh exits 3 when OpenSearch runs but its snapshots aren't set
# up, and 4 when it has data but no opensearch.yaml (it writes no new password)
opensearch_setup_failed() {
    if [ "$1" -eq 3 ]; then
        warn "OpenSearch is running, but its snapshots aren't set up (see above)."
        OPENSEARCH_SNAPSHOTS_FAILED="$SETUP_OS_SCRIPT"
    elif [ "$1" -eq 4 ]; then
        warn "OpenSearch setup stopped: it has data but no ~/.vhir/opensearch.yaml (see above)."
        OPENSEARCH_KEPT_DATA="$SETUP_OS_SCRIPT"
    else
        warn "OpenSearch setup failed. Run manually: $SETUP_OS_SCRIPT"
        OPENSEARCH_SETUP_FAILED="$SETUP_OS_SCRIPT"
    fi
}
INSTALL_OPENSEARCH=false
if [ -d "$OPENSEARCH_MCP_DIR" ]; then
    info "Installing opensearch-mcp from $OPENSEARCH_MCP_DIR..."
    if uv pip install --python "$VENV_PYTHON" --quiet "${LOCKED[@]}" -e "$OPENSEARCH_MCP_DIR"; then
        ok "opensearch-mcp installed"
        INSTALL_OPENSEARCH=true

        # Run setup-opensearch.sh to start Docker + templates + credentials
        SETUP_OS_SCRIPT="$OPENSEARCH_MCP_DIR/scripts/setup-opensearch.sh"
        if [ -f "$SETUP_OS_SCRIPT" ]; then
            echo ""
            info "Setting up OpenSearch (Docker container, templates, credentials)..."

            # setup-opensearch.sh runs OpenSearch with Docker Compose v2: installed when
            # missing, as bubblewrap and socat are; else the step stops and says so.
            if command -v docker &>/dev/null && ! docker compose version &>/dev/null; then
                info "Installing docker-compose-v2 (Docker Compose v2, which runs OpenSearch)..."
                if ! apt_install --no-install-recommends docker-compose-v2; then
                    COMPOSE_FAILED=$(failure_reason "$APT_OUT" "apt exited $APT_RC")
                elif ! docker compose version &>/dev/null; then
                    COMPOSE_FAILED="apt installed it, but 'docker compose version' still fails"
                else
                    ok "docker-compose-v2 installed"
                fi
                if [ -n "$COMPOSE_FAILED" ]; then
                    warn "Could not install docker-compose-v2. OpenSearch setup skipped."
                    echo "  Install manually: sudo apt install docker-compose-v2"
                    SETUP_OS_SCRIPT=""
                fi
            fi

            # Ensure Docker is accessible before calling setup-opensearch.sh
            if [ -z "$SETUP_OS_SCRIPT" ]; then
                :  # Docker Compose didn't install (above)
            elif command -v docker &>/dev/null; then
                if ! docker ps &>/dev/null; then
                    if ! groups | grep -qw docker; then
                        info "Adding $USER to docker group (requires sudo)..."
                        if sudo usermod -aG docker "$USER"; then
                            ok "Added to docker group"
                            if sg docker -c 'bash "'"$SETUP_OS_SCRIPT"'"'; then
                                ok "OpenSearch setup complete"
                            else
                                opensearch_setup_failed $?
                            fi
                        else
                            warn "Could not add $USER to docker group. OpenSearch setup skipped."
                        fi
                        SETUP_OS_SCRIPT=""
                    else
                        info "Starting Docker daemon..."
                        sudo systemctl start docker || true  # the check below reports it
                        if ! docker ps &>/dev/null; then
                            warn "Could not start Docker. OpenSearch setup skipped."
                            SETUP_OS_SCRIPT=""
                        fi
                    fi
                fi
            else
                warn "Docker not installed. OpenSearch setup skipped."
                warn "Install Docker: https://docs.docker.com/engine/install/"
                SETUP_OS_SCRIPT=""
            fi

            # Normal call (docker access already working)
            if [ -n "$SETUP_OS_SCRIPT" ]; then
                if bash "$SETUP_OS_SCRIPT"; then
                    ok "OpenSearch setup complete"
                else
                    opensearch_setup_failed $?
                fi
            fi
        fi
    else
        warn "opensearch-mcp install failed. OpenSearch features unavailable."
    fi
else
    info "opensearch-mcp not found — skipping (use --opensearch to install, or clone to $INSTALL_DIR/../opensearch-mcp)"
fi

# --- OpenCTI (optional) ---
# Installed with the lock like everything else. Reinstalled whenever it's
# already there, so an install from before keeps its dependencies at the
# lock's versions; a rebuilt venv gets it again when the old one had it.
if $INSTALL_OPENCTI || $OPENCTI_KEPT \
    || uv pip show --python "$VENV_PYTHON" opencti-mcp &>/dev/null; then
    info "Installing opencti-mcp..."
    if ! uv pip install --python "$VENV_PYTHON" --quiet "${LOCKED[@]}" -e "$INSTALL_DIR/packages/opencti"; then
        warn "opencti install failed. Continuing without it."
        INSTALL_OPENCTI=false
    else
        ok "opencti-mcp installed"
    fi
fi

# --- Dependency check: everything installed is at the lock's versions ---
if ! "$VENV_PYTHON" "$INSTALL_DIR/deps/check-lock.py" --strict --lock "$LOCK"; then
    err "Installed packages differ from the dependency lock (listed above)."
    exit 1
fi
# The packages agree with each other.
if ! "$VENV_PYTHON" "$INSTALL_DIR/deps/check-lock.py" --final --lock "$LOCK"; then
    err "Installed packages conflict (listed above)."
    exit 1
fi
# The new venv stays: the old one, the rebuild record and the traps go.
pc_finish

# =============================================================================
# Phase 5: Smoke Tests
# =============================================================================

echo ""
info "Verifying installations..."

smoke_test() {
    local name="$1" module="$2"
    if "$VENV_PYTHON" -c "import $module" 2>/dev/null; then
        ok "$name"
    else
        warn "$name import failed"
        INSTALL_ERRORS=$((INSTALL_ERRORS + 1))
    fi
}

smoke_test "forensic-knowledge" "forensic_knowledge"
smoke_test "sift-common"        "sift_common"
smoke_test "forensic-mcp"       "forensic_mcp"
smoke_test "sift-mcp"           "sift_mcp"
smoke_test "sift-gateway"       "sift_gateway"
smoke_test "vhir-cli"           "vhir_cli"
smoke_test "case-mcp"           "case_mcp"
smoke_test "report-mcp"         "report_mcp"
smoke_test "case-dashboard"     "case_dashboard"
$INSTALL_TRIAGE  && smoke_test "windows-triage-mcp" "windows_triage"
$INSTALL_RAG     && smoke_test "rag-mcp"            "rag_mcp"
$INSTALL_OPENCTI    && smoke_test "opencti-mcp"        "opencti_mcp"
$INSTALL_OPENSEARCH && smoke_test "opensearch-mcp"     "opensearch_mcp"

if (( INSTALL_ERRORS > 0 )); then
    warn "$INSTALL_ERRORS component(s) failed import. Check output above."
fi

# =============================================================================
# Phase 5b: Post-Install Setup (data downloads, index builds)
# =============================================================================

if $INSTALL_RAG || $INSTALL_TRIAGE; then
    header "Post-Install Setup"
fi

# --- forensic-rag index ---
if $INSTALL_RAG; then
    INDEX_COUNT=$("$VENV_PYTHON" -m rag_mcp.status --json --no-check 2>/dev/null | \
        "$VENV_PYTHON" -c "import sys,json; print(json.load(sys.stdin).get('document_count',0))" \
        2>/dev/null) || INDEX_COUNT=0

    if [ "$INDEX_COUNT" -gt 0 ] 2>/dev/null; then
        ok "RAG index exists ($INDEX_COUNT records)"
    else
        echo "  Downloading pre-built RAG index..."
        if ANONYMIZED_TELEMETRY=False "$VENV_PYTHON" -m rag_mcp.scripts.download_index 2>&1; then
            ok "RAG index downloaded"
        else
            if ! $AUTO_YES; then
                echo "Download failed. Build from source instead?"
                echo "  This takes 15 minutes to 3 hours depending on CPU."
                echo "  Skip: build later with: $VENV_PYTHON -m rag_mcp.build"
                if prompt_yn "Build index now?" "y"; then
                    info "Building from source..."
                    ANONYMIZED_TELEMETRY=False "$VENV_PYTHON" -m rag_mcp.build && \
                        ok "Index built" || warn "Build failed. Retry later."
                else
                    info "Skipping index build."
                fi
            else
                warn "RAG index download failed. Build manually: $VENV_PYTHON -m rag_mcp.build"
            fi
        fi
    fi
fi

# --- windows-triage database setup ---
if $INSTALL_TRIAGE; then
    WT_DIR="$INSTALL_DIR/packages/windows-triage"
    DB_DIR="$WT_DIR/data"

    # Ensure zstandard is available for the download module
    uv pip install --python "$VENV_PYTHON" --quiet "${LOCKED[@]}" zstandard 2>/dev/null || true

    # Check if databases already exist: each DB the release file list fetches
    # by default; a list that can't be read counts them as missing (the closing
    # summary checks again with the same list)
    TRIAGE_DBS=$("$VENV_PYTHON" -c "from windows_triage import release_manifest as m; print(' '.join(m.default_databases()))") || TRIAGE_DBS=""
    [[ -n "$TRIAGE_DBS" ]] || warn "The triage release file list could not be read from the venv ($VENV_PYTHON); the databases count as missing"
    triage_dbs_present() {
        [[ -n "$TRIAGE_DBS" ]] || return 1
        local db
        for db in $TRIAGE_DBS; do
            [[ -s "$DB_DIR/$db" ]] || return 1
        done
    }
    DB_EXISTS=false
    if triage_dbs_present; then
        if "$VENV_PYTHON" -c "import sqlite3; sqlite3.connect('$DB_DIR/known_good.db').execute('SELECT 1')" 2>/dev/null; then
            DB_EXISTS=true
        fi
    fi

    if $DB_EXISTS; then
        DB_SIZE=$(du -sh "$DB_DIR" 2>/dev/null | cut -f1 || echo "unknown")
        ok "Triage databases exist ($DB_SIZE)"
        DB_CHOICE="3"  # skip
    elif ! $AUTO_YES; then
        echo ""
        echo "windows-triage needs Windows baseline databases."
        echo "  1. Download pre-built databases (recommended, ~1.2 GB download)"
        echo "  2. Build from source (clones 4 repos, 30-60 minutes)"
        echo "  3. Skip (set up later)"
        echo ""
        DB_CHOICE=$(prompt "Database setup [1/2/3]" "1")
    else
        DB_CHOICE="1"   # -y mode: auto-download (was: skip)
    fi

    case "$DB_CHOICE" in
        1)
            info "Downloading pre-built databases..."
            "$VENV_PYTHON" -m windows_triage.scripts.download_databases \
                --dest "$DB_DIR" && \
                ok "Databases downloaded and verified" || {
                TRIAGE_DL_FAILED=true
                warn "Triage database download FAILED (see the lines above); the installed databases were not changed."
                warn "  Retry: $VENV_PYTHON -m windows_triage.scripts.download_databases --dest $DB_DIR"
            }
            ;;
        2)
            # import_all clones each source into a temp dir and replaces data/
            # only when every clone and import passes and each table it built
            # reaches its floor
            info "Building databases from source..."
            if "$VENV_PYTHON" "$WT_DIR/scripts/import_all.py" --fetch --skip-registry; then
                ok "Databases built from source"
            else
                err "Building the databases from source failed (see the ERROR lines above); the installed data was not changed"
                exit 1
            fi
            ;;
        3|*)
            info "Skipping database setup."
            info "  Download later: $VENV_PYTHON -m windows_triage.scripts.download_databases --dest $DB_DIR"
            ;;
    esac

    # Validate triage databases (after all download/build/skip paths)
    for db in $TRIAGE_DBS; do
        db_path="$DB_DIR/$db"
        if [ -s "$db_path" ]; then
            if "$VENV_PYTHON" -c "import sqlite3; sqlite3.connect('$db_path').execute('SELECT 1')" 2>/dev/null; then
                ok "$db valid"
            else
                warn "$db exists but is not valid SQLite"
            fi
        else
            warn "$db missing or empty"
        fi
    done
fi

# --- OpenCTI credential wizard ---
OPENCTI_URL=""
OPENCTI_TOKEN=""

if $INSTALL_OPENCTI; then
    echo ""
    echo "opencti needs an OpenCTI server URL and API token."
    echo ""
    OPENCTI_URL=$(prompt "OpenCTI URL (e.g., https://opencti.example.com)" "")
    if [[ -n "$OPENCTI_URL" ]]; then
        # Validate URL — reject quotes/backslashes that would break Python heredoc
        if [[ "$OPENCTI_URL" =~ [\"\'\\] ]]; then
            err "OpenCTI URL contains invalid characters (quotes or backslashes)"
            OPENCTI_URL=""
        else
            read -rsp "OpenCTI API Token: " OPENCTI_TOKEN < "$READ_FROM"
            echo ""
            if [[ "$OPENCTI_TOKEN" =~ [\"\'\\] ]]; then
                err "OpenCTI token contains invalid characters (quotes or backslashes)"
                OPENCTI_URL=""
                OPENCTI_TOKEN=""
            fi
        fi
    fi
    if [[ -z "$OPENCTI_URL" ]]; then
        info "Skipping. Set OPENCTI_URL and OPENCTI_TOKEN in gateway.yaml later."
        OPENCTI_URL=""
        OPENCTI_TOKEN=""
    fi
fi

# =============================================================================
# Phase 5c: Eric Zimmerman's Tools
# =============================================================================
# The 12 that sift-mcp calls on Linux (SrumECmd runs only on Windows). SIFT's
# release fetches builds the vendor no longer serves, and SIFT never installs
# PECmd. Only what is missing is installed, in SIFT's layout: the .dll in
# /opt/zimmermantools (at its root or in the tool's folder) and a wrapper on
# PATH. A file already there, SIFT's or the user's, is never replaced. Each
# zip's sha256, URL and size are added to valhuntir-manifest.tsv there, so a
# later change by the vendor shows.

EZ_DIR=/opt/zimmermantools
EZ_BIN=/usr/local/bin
EZ_URL=https://download.ericzimmermanstools.com/net
EZ_TOOLS="AmcacheParser PECmd AppCompatCacheParser RECmd MFTECmd EvtxECmd JLECmd LECmd SBECmd RBCmd SQLECmd bstrings"
EZ_MISSING=""
EZ_FAILED=""

ez_dll() {  # the tool's .dll where sift-mcp runs it from: the root, or its folder in any case
    local d n
    [[ -f "$EZ_DIR/$1.dll" ]] && { echo "$EZ_DIR/$1.dll"; return 0; }
    for d in "$EZ_DIR"/*/; do
        d=${d%/}; n=${d##*/}
        if [[ "${n,,}" == "${1,,}" && -f "$d/$1.dll" ]]; then echo "$d/$1.dll"; return 0; fi
    done
    return 1
}

ez_net10() { grep -q '^Microsoft\.NETCore\.App 10\.' <<<"$(dotnet --list-runtimes 2>/dev/null)"; }

ez_install() {  # $1 tool, $2 temp dir: one line, what was installed or why not (rc 1)
    local t=$1 z="$2/$1.zip" names dll out sum="" w
    if ! ez_dll "$t" >/dev/null; then
        if ! command -v unzip >/dev/null; then
            echo "unzip isn't installed (sudo apt install unzip)"
            return 1
        fi
        out=$(curl -fsSL --proto '=https' --max-filesize 200M --retry 2 --connect-timeout 20 \
            --max-time 600 -o "$z" "$EZ_URL/$t.zip" 2>&1) || { echo "download failed ($EZ_URL/$t.zip): $out"; return 1; }
        names=$(unzip -Z1 "$z" 2>/dev/null) || { echo "$EZ_URL/$t.zip isn't a valid zip"; return 1; }
        if grep -qE '^/|(^|/)\.\.(/|$)|\\' <<<"$names"; then
            echo "refused: $EZ_URL/$t.zip has a path outside $EZ_DIR"; return 1
        fi
        unzip -tq "$z" >/dev/null 2>&1 || { echo "$EZ_URL/$t.zip isn't a valid zip"; return 1; }
        grep -qE "^([^/]+/)?$t\.dll\$" <<<"$names" || { echo "$EZ_URL/$t.zip has no $t.dll"; return 1; }
        sum=$(sha256sum "$z" | cut -d' ' -f1)
        { sudo mkdir -p "$EZ_DIR" && sudo unzip -qn "$z" -d "$EZ_DIR"; } || { echo "unzip into $EZ_DIR failed"; return 1; }
        printf '%s\t%s\t%s\t%s\t%s\n' "$(date -u +%FT%TZ)" "$t" "$EZ_URL/$t.zip" "$(stat -c %s "$z")" "$sum" |
            sudo tee -a "$EZ_DIR/valhuntir-manifest.tsv" >/dev/null || { echo "couldn't add to $EZ_DIR/valhuntir-manifest.tsv"; return 1; }
    fi
    dll=$(ez_dll "$t") || { echo "$t.dll isn't in $EZ_DIR or its $t folder"; return 1; }
    for w in "$EZ_BIN/$t" "$EZ_BIN/${t,,}"; do  # SIFT's wrapper, under both its names
        [[ -e "$w" ]] && continue
        # shellcheck disable=SC2016  # "$@" is the wrapper's own
        { printf '#!/bin/bash\nexec dotnet %s "$@"\n' "$dll" | sudo tee "$w" >/dev/null && sudo chmod 755 "$w"; } ||
            { echo "couldn't write $w"; return 1; }
    done
    { out=$(timeout 120 dotnet "$dll" --help 2>&1) && grep -qi -- "$t" <<<"$out"; } ||
        { echo "'dotnet $dll --help' doesn't run: $(tail -1 <<<"$out")"; return 1; }
    echo "$dll${sum:+ (sha256 $sum)}"
}

for ez_t in $EZ_TOOLS; do
    { ez_dll "$ez_t" >/dev/null && command -v "$ez_t" >/dev/null; } || EZ_MISSING+=" $ez_t"
done
if [[ "$PLATFORM" == "Linux" && -n "$EZ_MISSING" ]]; then
    header "Eric Zimmerman's Tools"
    if ! $INSTALL_EZ; then
        info "Not installed (--no-ez-tools). sift-mcp can't run:$EZ_MISSING"
    elif ! prompt_yn "Install Eric Zimmerman's tools that are missing:$EZ_MISSING (up to 45 MB, and .NET 10; requires sudo)?" "y"; then
        info "Skipped. sift-mcp can't run:$EZ_MISSING. Re-run setup-sift.sh to install them."
    else
        EZ_APT_FAILED=""
        if ! ez_net10; then
            info "Installing dotnet-runtime-10.0 (requires sudo)..."
            apt_install dotnet-runtime-10.0 || EZ_APT_FAILED=$(failure_reason "$APT_OUT" "apt exited $APT_RC")
        fi
        EZ_UNZIP_FAILED=""
        EZ_DOWNLOADS=""  # the missing tools with no .dll: only these need unzip
        for ez_t in $EZ_MISSING; do ez_dll "$ez_t" >/dev/null || EZ_DOWNLOADS+=" $ez_t"; done
        if [[ -z "$EZ_APT_FAILED" && -n "$EZ_DOWNLOADS" ]] && ez_net10 && ! command -v unzip &>/dev/null; then
            info "Installing unzip (the tools come as zips; requires sudo)..."
            if apt_install unzip; then
                ok "unzip installed"
            else
                EZ_UNZIP_FAILED=$(failure_reason "$APT_OUT" "apt exited $APT_RC")
            fi
        fi
        if [[ -n "$EZ_APT_FAILED" ]]; then
            EZ_FAILED=$EZ_MISSING
            err "Eric Zimmerman's tools need .NET 10, and dotnet-runtime-10.0 didn't install: $EZ_APT_FAILED"
        elif ! ez_net10; then
            EZ_FAILED=$EZ_MISSING
            err "Eric Zimmerman's tools need .NET 10, and dotnet-runtime-10.0 didn't install (SIFT's apt sources carry it: the dotnet/backports PPA)"
        else
            if [[ -n "$EZ_UNZIP_FAILED" ]]; then  # tools with a .dll still get their wrappers
                err "Eric Zimmerman's tools come as zips, and unzip didn't install: $EZ_UNZIP_FAILED"
                echo "  Install manually: sudo apt install unzip"
            fi
            EZ_TMP=$(mktemp -d)
            for ez_t in $EZ_MISSING; do
                if EZ_OUT=$(ez_install "$ez_t" "$EZ_TMP"); then ok "$ez_t: $EZ_OUT"; else err "$ez_t: $EZ_OUT"; EZ_FAILED+=" $ez_t"; fi
            done
            rm -rf "$EZ_TMP"
        fi
    fi
fi

# =============================================================================
# Phase 6: Examiner Identity
# =============================================================================

header "Examiner Identity"

if [[ -z "$EXAMINER_NAME" ]]; then
    DEFAULT_EXAMINER=$(whoami | tr '[:upper:]' '[:lower:]' | sed 's/[^a-z0-9-]/-/g' | head -c 20)
    while true; do
        # No answer (end of input, no tty) must not ask again forever.
        NO_ANSWER=false
        if $AUTO_YES && [[ -n "$DEFAULT_EXAMINER" ]]; then
            EXAMINER_NAME="$DEFAULT_EXAMINER"
        elif ! read -rp "$(echo -e "${BOLD}Examiner identity (name slug)${NC} [$DEFAULT_EXAMINER]: ")" EXAMINER_NAME < "$READ_FROM"; then
            NO_ANSWER=true
        fi
        EXAMINER_NAME=$(echo "${EXAMINER_NAME:-$DEFAULT_EXAMINER}" | LC_ALL=C.UTF-8 tr '[:upper:]' '[:lower:]' | LC_ALL=C.UTF-8 sed 's/[^a-z0-9-]/-/g; s/^-*//' | head -c 20 | sed 's/-*$//')
        [[ -z "$EXAMINER_NAME" ]] && { err "the examiner name needs a Latin letter or digit, e.g. --examiner=yamada"; { $AUTO_YES || $NO_ANSWER; } && exit 1; continue; }
        echo ""
        echo "  Examiner: $EXAMINER_NAME"
        if prompt_yn "Correct?" "y"; then break; fi
    done
else
    EXAMINER_NAME=$(echo "$EXAMINER_NAME" | LC_ALL=C.UTF-8 tr '[:upper:]' '[:lower:]' | LC_ALL=C.UTF-8 sed 's/[^a-z0-9-]/-/g; s/^-*//' | head -c 20 | sed 's/-*$//')
fi
[[ -z "$EXAMINER_NAME" ]] && { err "the examiner name needs a Latin letter or digit, e.g. --examiner=yamada"; exit 1; }
ok "Examiner: $EXAMINER_NAME"

# Write to config.yaml
VHIR_CONFIG="$HOME/.vhir/config.yaml"
mkdir -p "$HOME/.vhir"
if [[ -f "$VHIR_CONFIG" ]]; then
    # Update examiner in existing config
    if grep -q "^examiner:" "$VHIR_CONFIG" 2>/dev/null; then
        sed -i "s/^examiner:.*/examiner: \"$EXAMINER_NAME\"/" "$VHIR_CONFIG"
    else
        echo "examiner: \"$EXAMINER_NAME\"" >> "$VHIR_CONFIG"
    fi
else
    echo "examiner: \"$EXAMINER_NAME\"" > "$VHIR_CONFIG"
    chmod 600 "$VHIR_CONFIG"
fi

export VHIR_EXAMINER="$EXAMINER_NAME"

# --- Signing passphrase and key ---
# The passphrase reads from /dev/tty. `vhir config --upgrade-key` says where
# this examiner stands: a signing key already (it prints the fingerprint and
# changes nothing), a 0.6 password (it upgrades it, with its own prompts), or
# none ("No passphrase for ..."), when the installer runs --setup-password.
# --setup-password is never run once a credential exists.
# Skipped in non-interactive mode (AUTO_YES / no terminal).
if [[ -t 0 ]] && ! $AUTO_YES; then
    echo ""
    echo "Signing key for your approvals..."
    echo ""
    # Flush stdin to discard typeahead before the prompts
    read -r -d '' -t 0.1 < /dev/tty 2>/dev/null || true
    KEY_OUT=$(mktemp)
    KEY_RC=0
    "$VENV_DIR/bin/vhir" config --upgrade-key 2>&1 | tee "$KEY_OUT" || KEY_RC=$?
    if grep -q "^No passphrase for" "$KEY_OUT"; then
        echo ""
        echo "Setting up your approval passphrase..."
        echo ""
        echo "Your passphrase unlocks your signing key. You need it every time you"
        echo "sign reviews (Examiner Portal or CLI). If you forget it, run"
        echo "\`vhir config --forgot-password\`: you get a new key, and your earlier"
        echo "approvals stay valid under the old one."
        echo ""
        echo "Minimum 8 characters; 15 or more recommended. A few random words work well."
        echo ""
        "$VENV_DIR/bin/vhir" config --setup-password || {
            warn "Passphrase setup failed or was cancelled."
            echo "  Set it later with: vhir config --setup-password"
        }
    elif [[ "$KEY_RC" -ne 0 ]]; then
        warn "The signing-key step didn't complete."
        echo "  Run it later with: vhir config --upgrade-key"
    fi
    rm -f "$KEY_OUT"
else
    echo ""
    warn "Skipping the signing passphrase (non-interactive mode)."
    echo "  Set it later with: vhir config --upgrade-key (or --setup-password if you have none)"
fi

# =============================================================================
# Phase 7: Generate Bearer Token
# =============================================================================

echo ""
info "Generating gateway bearer token..."

# Preserve existing token if gateway.yaml already has one
GATEWAY_CONFIG="$HOME/.vhir/gateway.yaml"
EXISTING_TOKEN=""
if [[ -f "$GATEWAY_CONFIG" ]]; then
    EXISTING_TOKEN=$("$VENV_PYTHON" -c "
import yaml, sys
try:
    with open('$GATEWAY_CONFIG') as f:
        cfg = yaml.safe_load(f) or {}
    keys = cfg.get('api_keys', {}) or {}
    if keys:
        print(next(iter(keys)))
except Exception:
    pass
" 2>/dev/null || true)
fi

if [[ -n "$EXISTING_TOKEN" ]]; then
    TOKEN="$EXISTING_TOKEN"
    ok "Reusing existing token from gateway.yaml"
else
    TOKEN=$("$VENV_PYTHON" -c "from sift_gateway.token_gen import generate_gateway_token; print(generate_gateway_token())")
    ok "Token generated"
fi

# This box's address for a client of its gateway: one rule (sift_gateway.address) names it for
# the certificate a fresh install makes, the join text and the local client's URL, so a URL
# names the address its certificate was made for. Its warnings (a static IP it passes over)
# show on stderr.
gw_address() {  # gw_address BIND: the address, or nothing
    "$VENV_PYTHON" -I -m sift_gateway.address "$1" || true
}
gw_url_host() {  # in a URL or scp, an IPv6 address goes in brackets (RFC 3986)
    if [[ "$1" == *:* && "$1" != \[* ]]; then echo "[$1]"; else echo "$1"; fi
}
gw_cert() {  # the certificate the gateway serves: gateway.yaml's, else the installer's own
    local cert
    cert=$("$VENV_PYTHON" -I -c 'import os, sys, yaml
g = (yaml.safe_load(open(sys.argv[1])) or {}).get("gateway") or {}
print(os.path.expanduser((g.get("tls") or {}).get("certfile") or ""))' "$GATEWAY_CONFIG" 2>/dev/null) || cert=""
    echo "${cert:-$HOME/.vhir/tls/gateway-cert.pem}"
}
cert_covers() {  # cert_covers ADDR: the gateway's certificate names ADDR
    local cert out
    cert=$(gw_cert)
    if [[ "$1" == *:* || "$1" =~ ^[0-9.]+$ ]]; then
        out=$(openssl x509 -in "$cert" -noout -checkip "$1" 2>/dev/null) || return 1
    else
        out=$(openssl x509 -in "$cert" -noout -checkhost "$1" 2>/dev/null) || return 1
    fi
    [[ "$out" == *" does match "* ]]
}
cert_not_covering() {  # cert_not_covering ADDR: the line for a kept certificate that doesn't name ADDR
    warn "The existing certificate doesn't cover this machine's address ($1), so a client can't join with it."
    if [[ "$(gw_cert)" == "$HOME/.vhir/tls/gateway-cert.pem" ]]; then
        echo "  To make new certificates for this address, delete $HOME/.vhir/tls/ and run setup-sift.sh --remote again."
    fi
}
sh_word() {  # one shell word, read back as it is: quoted only when it needs it (as shlex.quote)
    local safe='^[A-Za-z0-9_@%+=:,./-]+$' sq="'" q="'\"'\"'"
    if [[ "$1" =~ $safe ]]; then printf '%s' "$1"; else printf "'%s'" "${1//$sq/$q}"; fi
}

# =============================================================================
# Phase 7b: Static IP Configuration (--remote only)
# =============================================================================

if $REMOTE_MODE; then
    header "Network Configuration"

    echo "  The SIFT gateway connects to remote clients by IP address."
    echo "  A static IP prevents the address from changing after reboot."
    echo ""

    # _ensure_static_ip() is interactive (prompts + reads stdin) and prints
    # status to stdout. We run it directly (not captured) so the user sees
    # prompts, then read the result from ~/.vhir/network.yaml afterward.
    VHIR_ASSUME_DEFAULTS=$AUTO_YES "$VENV_PYTHON" -c "
from vhir_cli.commands.join import _ensure_static_ip
_ensure_static_ip()
" || true

    # Read the configured IP from network.yaml (written by _apply_static_ip)
    STATIC_IP=""
    NETWORK_YAML="$HOME/.vhir/network.yaml"
    if [[ -f "$NETWORK_YAML" ]]; then
        STATIC_IP=$("$VENV_PYTHON" -c "
import yaml
with open('$NETWORK_YAML') as f:
    doc = yaml.safe_load(f) or {}
ip = doc.get('static_ip', '')
if ip:
    print(ip)
" 2>/dev/null || true)
    fi

    if [[ -n "$STATIC_IP" ]]; then
        ok "Static IP: $STATIC_IP"
    else
        info "Skipped static IP. Current address may change after reboot."
    fi
fi

# =============================================================================
# Phase 8: TLS Certificates (--remote only)
# =============================================================================

if $REMOTE_MODE; then
    header "TLS Certificate Generation"

    TLS_DIR="$HOME/.vhir/tls"
    mkdir -p "$TLS_DIR"

    # SAN entries: the address the join text names (the gateway's bind, gateway.yaml's on a
    # re-run, else the "0.0.0.0" this install writes), plus this box's name and loopback
    TLS_BIND=$("$VENV_PYTHON" -I -c 'import sys, yaml
print(((yaml.safe_load(open(sys.argv[1])) or {}).get("gateway") or {}).get("host") or "")' "$GATEWAY_CONFIG" 2>/dev/null) || TLS_BIND=""
    HOST_IP=$(gw_address "${TLS_BIND:-0.0.0.0}")
    HOST_NAME=$(hostname 2>/dev/null || echo "localhost")

    SAN="DNS:$HOST_NAME,DNS:localhost,IP:127.0.0.1"
    if [[ "$HOST_IP" == *:* || "$HOST_IP" =~ ^[0-9.]+$ ]]; then
        SAN="IP:$HOST_IP,$SAN"
    elif [[ -n "$HOST_IP" ]]; then
        SAN="DNS:$HOST_IP,$SAN"
    fi

    if [[ -f "$TLS_DIR/ca-cert.pem" ]] && [[ -f "$TLS_DIR/gateway-cert.pem" ]]; then
        info "Existing TLS certificates found. Preserving."
        echo "  Delete $TLS_DIR/ and re-run to regenerate."
    else
        info "Generating CA certificate (10-year validity)..."
        openssl genrsa -out "$TLS_DIR/ca-key.pem" 4096 2>/dev/null
        openssl req -new -x509 -key "$TLS_DIR/ca-key.pem" \
            -out "$TLS_DIR/ca-cert.pem" \
            -days 3650 \
            -subj "/CN=Valhuntir Gateway CA" 2>/dev/null
        ok "CA certificate generated"

        info "Generating gateway certificate (1-year validity)..."
        openssl genrsa -out "$TLS_DIR/gateway-key.pem" 2048 2>/dev/null

        # Create CSR with SAN
        openssl req -new \
            -key "$TLS_DIR/gateway-key.pem" \
            -out "$TLS_DIR/gateway.csr" \
            -subj "/CN=Valhuntir Gateway" \
            -addext "subjectAltName=$SAN" 2>/dev/null

        # Sign with CA
        openssl x509 -req \
            -in "$TLS_DIR/gateway.csr" \
            -CA "$TLS_DIR/ca-cert.pem" \
            -CAkey "$TLS_DIR/ca-key.pem" \
            -CAcreateserial \
            -out "$TLS_DIR/gateway-cert.pem" \
            -days 365 \
            -copy_extensions copyall 2>/dev/null
        ok "Gateway certificate generated (SAN: $SAN)"

        # Clean up CSR
        rm -f "$TLS_DIR/gateway.csr" "$TLS_DIR/ca-cert.srl"

        # Restrict key permissions
        chmod 600 "$TLS_DIR/ca-key.pem" "$TLS_DIR/gateway-key.pem"
        chmod 644 "$TLS_DIR/ca-cert.pem" "$TLS_DIR/gateway-cert.pem"
    fi
fi

# =============================================================================
# Phase 9: Gateway Configuration
# =============================================================================

header "Gateway Configuration"

mkdir -p "$HOME/.vhir"

if [[ -f "$GATEWAY_CONFIG" ]]; then
    info "Existing gateway config found — checking for new backends..."

    # Merge any newly installed backends into existing config
    MERGE_CONFIG="$GATEWAY_CONFIG" \
    MERGE_VENV="$VENV_PYTHON" \
    MERGE_TRIAGE="${INSTALL_TRIAGE:-false}" \
    MERGE_RAG="${INSTALL_RAG:-false}" \
    MERGE_OPENCTI="${INSTALL_OPENCTI:-false}" \
    MERGE_OPENSEARCH="${INSTALL_OPENSEARCH:-false}" \
    "$VENV_PYTHON" 3<<< "$OPENCTI_URL"$'\n'"$OPENCTI_TOKEN" << 'MERGE_EOF'
import os, yaml

config_path = os.environ["MERGE_CONFIG"]
venv_python = os.environ["MERGE_VENV"]

with open(config_path) as f:
    config = yaml.safe_load(f) or {}

existing = set(config.get("backends", {}).keys())

# Same backend list as initial generation
expected = [("forensic-mcp", "forensic_mcp"), ("sift-mcp", "sift_mcp"),
            ("case-mcp", "case_mcp"), ("report-mcp", "report_mcp")]
if os.environ.get("MERGE_TRIAGE") == "true":
    expected.append(("windows-triage-mcp", "windows_triage"))
if os.environ.get("MERGE_RAG") == "true":
    expected.append(("forensic-rag-mcp", "rag_mcp"))
if os.environ.get("MERGE_OPENCTI") == "true":
    expected.append(("threatintel-mcp", "opencti_mcp"))
# The threat-intel backend's earlier name counts as present: never a second
# entry, and the user's own entry is never renamed or rewritten.
if "opencti-mcp" in existing:
    existing.add("threatintel-mcp")
if os.environ.get("MERGE_OPENSEARCH") == "true":
    expected.append(("opensearch-mcp", "opensearch_mcp"))

added = []
for name, module in expected:
    if name not in existing:
        entry = {
            "type": "stdio",
            "command": venv_python,
            "args": ["-m", module],
            "env": {
                "VHIR_CASE_DIR": "${VHIR_CASE_DIR}",
                "VHIR_ACTIVE_CASE": "${VHIR_ACTIVE_CASE}",
                "VHIR_EXAMINER": "${VHIR_EXAMINER}",
            },
            "enabled": True,
        }
        if name == "forensic-mcp":
            entry["args"].append("--deferred-tools")
        if name in ("case-mcp", "report-mcp", "forensic-mcp"):
            entry["env"]["VHIR_CASES_DIR"] = "${VHIR_CASES_DIR}"
        if name == "threatintel-mcp":  # the wizard's answers, on fd 3: never in argv or env
            url, token = (os.fdopen(3).read().split("\n") + ["", ""])[:2]
            entry["env"]["OPENCTI_URL"] = url or "${OPENCTI_URL}"
            entry["env"]["OPENCTI_TOKEN"] = token or "${OPENCTI_TOKEN}"
        if name == "forensic-rag-mcp":
            entry["env"]["ANONYMIZED_TELEMETRY"] = "False"
        if name == "opensearch-mcp":
            entry["env"]["OPENSEARCH_CONFIG"] = os.path.expanduser("~/.vhir/opensearch.yaml")
        config.setdefault("backends", {})[name] = entry
        added.append(name)

# An entry written before --deferred-tools (v0.5.x) names no mode, so
# forensic-mcp starts in resources mode: give it the flag, and change nothing
# else in it. An entry that names a mode (--resources: the examiner's choice)
# is left as it is.
fm = config.get("backends", {}).get("forensic-mcp")
args = fm.get("args") if isinstance(fm, dict) else None
flagged = (isinstance(args, list) and "forensic_mcp" in args
           and not any(a in ("--resources", "--deferred-tools") for a in args))
if flagged:
    args.append("--deferred-tools")

if added or flagged:
    # It holds the gateway's key: only its owner's (0600) before anything is
    # written, whatever its mode was
    fd = os.open(config_path, os.O_WRONLY | os.O_CREAT, 0o600)
    os.fchmod(fd, 0o600)
    os.ftruncate(fd, 0)
    with os.fdopen(fd, "w") as f:
        yaml.dump(config, f, default_flow_style=False, sort_keys=False)
    kind = "backends" if len(added) > 1 else "backend"
    changed = [f"added {kind} {', '.join(added)}"] if added else []
    if flagged:
        changed.append("set forensic-mcp to tools mode (--deferred-tools)")
    print(f"  Updated {config_path}: {'; '.join(changed)}."
          " Comments in that file are not kept.")
else:
    # Nothing to write: the file it holds the key in is still only its owner's
    os.chmod(config_path, 0o600)
    print("  All expected backends already present.")
MERGE_EOF

else
    info "Generating gateway configuration..."

    # Build config with Python for proper YAML output
    "$VENV_PYTHON" << PYEOF
import yaml, os

venv_python = "$VENV_PYTHON"
remote = "$REMOTE_MODE" == "true"
token = "$TOKEN"
port = int("$GATEWAY_PORT")
examiner = "$EXAMINER_NAME"

config = {
    "gateway": {
        "host": "0.0.0.0" if remote else "127.0.0.1",
        "port": port,
        "log_level": "INFO",
    },
    "api_keys": {
        token: {
            "examiner": examiner,
            "role": "lead",
        },
    },
    "backends": {},
}

if remote:
    config["gateway"]["tls"] = {
        "certfile": os.path.expanduser("~/.vhir/tls/gateway-cert.pem"),
        "keyfile": os.path.expanduser("~/.vhir/tls/gateway-key.pem"),
    }

# Core backends (always installed)
core_backends = [
    ("forensic-mcp", "forensic_mcp"),
    ("sift-mcp", "sift_mcp"),
    ("case-mcp", "case_mcp"),
    ("report-mcp", "report_mcp"),
]

# Optional backends
optional = []
if "$INSTALL_TRIAGE" == "true":
    optional.append(("windows-triage-mcp", "windows_triage"))
if "$INSTALL_RAG" == "true":
    optional.append(("forensic-rag-mcp", "rag_mcp"))
if "$INSTALL_OPENCTI" == "true":
    optional.append(("threatintel-mcp", "opencti_mcp"))
if "$INSTALL_OPENSEARCH" == "true":
    optional.append(("opensearch-mcp", "opensearch_mcp"))

for name, module in core_backends + optional:
    entry = {
        "type": "stdio",
        "command": venv_python,
        "args": ["-m", module],
        "env": {
            "VHIR_CASE_DIR": "\${VHIR_CASE_DIR}",
            "VHIR_ACTIVE_CASE": "\${VHIR_ACTIVE_CASE}",
            "VHIR_EXAMINER": "\${VHIR_EXAMINER}",
        },
        "enabled": True,
    }
    if name == 'forensic-mcp':
        entry['args'].append('--deferred-tools')
    if name in ('case-mcp', 'report-mcp', 'forensic-mcp'):
        entry['env']['VHIR_CASES_DIR'] = '\${VHIR_CASES_DIR}'
    if name == "threatintel-mcp":
        octi_url = "$OPENCTI_URL"
        octi_token = "$OPENCTI_TOKEN"
        entry["env"]["OPENCTI_URL"] = octi_url if octi_url else "\${OPENCTI_URL}"
        entry["env"]["OPENCTI_TOKEN"] = octi_token if octi_token else "\${OPENCTI_TOKEN}"
    if name == "forensic-rag-mcp":
        entry["env"]["ANONYMIZED_TELEMETRY"] = "False"
    if name == "opensearch-mcp":
        entry["env"]["OPENSEARCH_CONFIG"] = os.path.expanduser("~/.vhir/opensearch.yaml")
    config["backends"][name] = entry

# It holds the gateway's key: only its owner's (0600) before anything is written
fd = os.open("$GATEWAY_CONFIG", os.O_WRONLY | os.O_CREAT, 0o600)
os.fchmod(fd, 0o600)
os.ftruncate(fd, 0)
with os.fdopen(fd, "w") as f:
    yaml.dump(config, f, default_flow_style=False, sort_keys=False)
PYEOF

    ok "Generated: $GATEWAY_CONFIG"
fi

# =============================================================================
# Phase 10: Manifest
# =============================================================================

MANIFEST="$HOME/.vhir/manifest.json"
info "Writing manifest..."

"$VENV_PYTHON" << PYEOF
import json, datetime, subprocess, os

venv_python = "$VENV_PYTHON"
venv_dir = "$VENV_DIR"
install_dir = "$INSTALL_DIR"
port = int("$GATEWAY_PORT")
tier = "$MODE"

packages = {}
pkg_list = [
    ("forensic-knowledge", "forensic_knowledge"),
    ("sift-common", "sift_common"),
    ("forensic-mcp", "forensic_mcp"),
    ("sift-mcp", "sift_mcp"),
    ("case-mcp", "case_mcp"),
    ("case-dashboard", "case_dashboard"),
    ("report-mcp", "report_mcp"),
    ("sift-gateway", "sift_gateway"),
    ("vhir-cli", "vhir_cli"),
]

if "$INSTALL_TRIAGE" == "true":
    pkg_list.append(("windows-triage-mcp", "windows_triage"))
if "$INSTALL_RAG" == "true":
    pkg_list.append(("rag-mcp", "rag_mcp"))
if "$INSTALL_OPENCTI" == "true":
    pkg_list.append(("opencti-mcp", "opencti_mcp"))

for pip_name, module in pkg_list:
    version = "unknown"
    try:
        result = subprocess.run(
            [venv_python, "-c", f"import importlib.metadata; print(importlib.metadata.version('{pip_name}'))"],
            capture_output=True, text=True, timeout=10,
        )
        if result.returncode == 0:
            version = result.stdout.strip()
    except Exception:
        pass
    packages[pip_name] = {"module": module, "version": version}

git_hashes = {}
for repo_name, repo_dir in [("sift-mcp", install_dir), ("vhir", os.path.join(os.path.dirname(install_dir), "vhir"))]:
    try:
        result = subprocess.run(
            ["git", "-C", repo_dir, "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=10,
        )
        if result.returncode == 0:
            git_hashes[repo_name] = result.stdout.strip()
    except Exception:
        pass

manifest = {
    "version": "1.0",
    "installed_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "tier": tier,
    "venv": venv_dir,
    "source": install_dir,
    "gateway_port": port,
    "packages": packages,
    "case_dir": os.path.expanduser("~/cases"),
    "git": git_hashes,
}
import platform, sys
base = getattr(sys, "_base_executable", sys.executable)
private = os.path.realpath(os.path.expanduser("~/.vhir/python")) + os.sep
manifest["python"] = {
    "version": platform.python_version(),
    "source": "managed" if os.path.realpath(base).startswith(private) else "system",
    "path": base,
}
# Says the user chose (asked, or --cpu/--gpu); kept from the last manifest otherwise.
if "${TORCH_RECORD:-}":
    manifest["torch_variant"] = "${TORCH_RECORD:-}"

with open("$MANIFEST", "w") as f:
    json.dump(manifest, f, indent=2)
    f.write("\n")
PYEOF

chmod 600 "$MANIFEST"
ok "Manifest written: $MANIFEST"

# =============================================================================
# Phase 11: Default Case Directory
# =============================================================================

CASE_DIR="${CASE_DIR:-$HOME/cases}"
if [[ ! -d "$CASE_DIR" ]]; then
    mkdir -p "$CASE_DIR"
    ok "Created default case directory: $CASE_DIR"
else
    ok "Case directory exists: $CASE_DIR"
fi


# =============================================================================
# Phase 12: Add venv to PATH
# =============================================================================

VHIR_BIN="$VENV_DIR/bin"
SHELL_RC=""
if [[ -f "$HOME/.bashrc" ]]; then SHELL_RC="$HOME/.bashrc";
elif [[ -f "$HOME/.zshrc" ]]; then SHELL_RC="$HOME/.zshrc"; fi

if [[ ":$PATH:" != *":$VHIR_BIN:"* ]]; then
    export PATH="$VHIR_BIN:$PATH"
fi
export VHIR_CASES_DIR="$CASE_DIR"

# Symlink: valhuntir → vhir (users expect the product name to work)
if [[ -f "$VHIR_BIN/vhir" && ! -e "$VHIR_BIN/valhuntir" ]]; then
    ln -sf "$VHIR_BIN/vhir" "$VHIR_BIN/valhuntir"
fi

# Tab completion
if command -v register-python-argcomplete &>/dev/null; then
    COMP_LINE='eval "$(register-python-argcomplete vhir)"'
    if [[ -n "$SHELL_RC" ]] && ! grep -q "register-python-argcomplete vhir" "$SHELL_RC" 2>/dev/null; then
        echo "$COMP_LINE" >> "$SHELL_RC"
        ok "Added vhir tab completion to $SHELL_RC"
    fi
fi

# =============================================================================
# Phase 13: Systemd Service + Gateway Start
# =============================================================================

header "Starting Gateway"

# Generate startup script (always regenerate — contains paths)
GATEWAY_START="$HOME/.vhir/start-gateway.sh"
cat > "$GATEWAY_START" << SCRIPT
#!/usr/bin/env bash
# Start Valhuntir Gateway
export VHIR_EXAMINER="$EXAMINER_NAME"
export VHIR_CASES_DIR="$CASE_DIR"
exec "$VENV_DIR/bin/python" -I -m sift_gateway --config "$GATEWAY_CONFIG"
SCRIPT
chmod +x "$GATEWAY_START"

# The host and TLS gateway.yaml has (a re-run keeps an existing one's), no secret printed
GW_READ='import sys, yaml; g = (yaml.safe_load(open(sys.argv[1])) or {}).get("gateway") or {}; print(g.get("host") or "127.0.0.1", "yes" if g.get("tls") else "no")'
read -r GW_HOST GW_TLS < <("$VENV_PYTHON" -I -c "$GW_READ" "$GATEWAY_CONFIG" 2>/dev/null || echo "- no")

# The health check asks the gateway on an address it listens on: on all IPv4 addresses (or an
# unread gateway.yaml) 127.0.0.1, on all IPv6 addresses ::1, on one address that address
case "$GW_HOST" in
    ::) HEALTH_HOST="[::1]" ;;
    0.0.0.0|-|"") HEALTH_HOST=127.0.0.1 ;;
    *) HEALTH_HOST=$(gw_url_host "$GW_HOST") ;;
esac
# Determine protocol for health check
if [[ "$GW_TLS" == yes ]]; then
    HEALTH_URL="https://$HEALTH_HOST:$GATEWAY_PORT/health"
    CURL_EXTRA="-k"  # self-signed cert
else
    HEALTH_URL="http://$HEALTH_HOST:$GATEWAY_PORT/health"
    CURL_EXTRA=""
fi

# Check if gateway is already running
GATEWAY_PID=""
GW_DIRECT_PID=""
GW_DIRECT_FAILED=false
GW_DIRECT_EXITED=false  # the direct start's process exited (it couldn't bind, say)
if curl -sf ${CURL_EXTRA:+"$CURL_EXTRA"} "$HEALTH_URL" &>/dev/null; then
    ok "Gateway already running on port $GATEWAY_PORT"
elif ! $MANUAL_START; then
    info "Starting gateway on port $GATEWAY_PORT..."
    ( [[ -z ${PC_LOCK_FD:-} ]] || exec {PC_LOCK_FD}>&-; exec "$VENV_DIR/bin/python" -I -m sift_gateway --config "$GATEWAY_CONFIG" >/dev/null 2>&1 ) &
    GATEWAY_PID=$!
    GW_DIRECT_PID=$GATEWAY_PID

    # Wait for health endpoint (backends need time to start)
    # Don't warn here — systemd fallback may recover. Track failure silently.
    GW_READY=false
    GW_DIRECT_FAILED=false
    for i in 1 2 3 4 5 6; do
        sleep 1
        if ! kill -0 "$GATEWAY_PID" 2>/dev/null; then
            GW_DIRECT_FAILED=true
            GW_DIRECT_EXITED=true
            GATEWAY_PID=""
            break
        fi
        if curl -sf ${CURL_EXTRA:+"$CURL_EXTRA"} "$HEALTH_URL" &>/dev/null; then
            ok "Gateway running on port $GATEWAY_PORT"
            GW_READY=true
            break
        fi
    done
    if [[ -n "${GATEWAY_PID:-}" ]] && ! $GW_READY; then
        GW_DIRECT_FAILED=true
    fi
fi

# With no systemd service to restart, a gateway that exited at start while
# something else holds its port (a gateway an earlier install started
# directly, still serving the old config) is never replaced: stop and say who
stop_if_port_held() {
    $GW_DIRECT_EXITED && command -v ss &>/dev/null || return 0
    local holder name="another process" pid="" re='\(\("([^"]+)",pid=([0-9]+)'
    holder=$(ss -Hltnp "sport = :$GATEWAY_PORT" 2>/dev/null || true)
    [[ -n "$holder" ]] || return 0
    if [[ "$holder" =~ $re ]]; then
        name="${BASH_REMATCH[1]}"; pid="${BASH_REMATCH[2]}"
    fi
    err "Port $GATEWAY_PORT is still held by $name${pid:+ (PID $pid)}, so the new gateway couldn't start."
    echo "  It is likely the gateway an earlier install started directly (no systemd), still serving its old config."
    if [[ -n "$pid" ]]; then
        echo "  Stop it (kill $pid), then run setup-sift.sh again."
    else
        echo "  Stop it (ss -ltnp 'sport = :$GATEWAY_PORT' shows it), then run setup-sift.sh again."
    fi
    exit 1
}

# Determine auto-start behavior
AUTOSTART=true
if $MANUAL_START; then
    AUTOSTART=false
elif [[ "$MODE" == "custom" ]] && ! $AUTO_YES; then
    echo ""
    echo "  1. Auto-start at boot (systemd service)"
    echo "  2. Manual start (use start-gateway.sh)"
    echo ""
    START_CHOICE=$(prompt "Choose" "1")
    [[ "$START_CHOICE" != "1" ]] && AUTOSTART=false
fi

GW_SERVICE_ENABLED=false  # the systemd user service was enabled: the summary says so only then
if $AUTOSTART; then
    if command -v systemctl &>/dev/null && systemctl --user status &>/dev/null 2>&1; then
        SYSTEMD_DIR="$HOME/.config/systemd/user"
        mkdir -p "$SYSTEMD_DIR"

        cat > "$SYSTEMD_DIR/vhir-gateway.service" << SERVICE
[Unit]
Description=Valhuntir Gateway
After=network.target

[Service]
ExecStart=$VENV_DIR/bin/python -I -m sift_gateway --config $GATEWAY_CONFIG
Environment=VHIR_EXAMINER=$EXAMINER_NAME
Environment=VHIR_CASES_DIR=$CASE_DIR
PassEnvironment=DBUS_SESSION_BUS_ADDRESS XDG_RUNTIME_DIR
MemoryMax=75%
MemorySwapMax=0
OOMPolicy=continue
KillMode=process
TimeoutStopSec=10
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
SERVICE

        # Stop test process — systemd will manage it now
        if [[ -n "${GATEWAY_PID:-}" ]]; then
            kill "$GATEWAY_PID" 2>/dev/null || true
            wait "$GATEWAY_PID" 2>/dev/null || true
        fi
        GW_DIRECT_PID=""  # systemd's gateway is the one serving now

        systemctl --user daemon-reload 2>/dev/null
        if systemctl --user enable vhir-gateway.service 2>/dev/null; then
            GW_SERVICE_ENABLED=true
            ok "Systemd service enabled (auto-start at login)"
        fi
        if systemctl --user is-active vhir-gateway.service &>/dev/null; then
            systemctl --user restart vhir-gateway.service 2>/dev/null && \
                ok "Gateway restarted via systemd" || \
                warn "Gateway restart failed. Check $GATEWAY_CONFIG"
        elif systemctl --user start vhir-gateway.service 2>/dev/null; then
            ok "Gateway started via systemd"
        else
            warn "Gateway failed to start. Check $GATEWAY_CONFIG"
            info "Manual start: $GATEWAY_START"
        fi

        # Enable lingering so service runs without active login session
        if command -v loginctl &>/dev/null; then
            loginctl enable-linger "$(whoami)" 2>/dev/null && \
                ok "Linger enabled (gateway runs without active login)" || true
        fi
    else
        warn "systemd user sessions not available (WSL or container?)"
        stop_if_port_held
        if $GW_DIRECT_FAILED; then
            info "Gateway not answering yet: waiting for it below. If it never answers, check $GATEWAY_CONFIG"
        fi
        ok "Use startup script: $GATEWAY_START"
        if [[ -n "${GATEWAY_PID:-}" ]] && ! $GW_DIRECT_FAILED; then
            info "Gateway is running now (PID $GATEWAY_PID). Will stop on logout."
        fi
    fi
else
    stop_if_port_held
    ok "Manual start: $GATEWAY_START"
    if systemctl --user is-enabled vhir-gateway.service &>/dev/null; then
        warn "Auto-start is still on from an earlier install: the gateway starts at boot. To turn it off: systemctl --user disable vhir-gateway"
    fi
    if [[ -n "${GATEWAY_PID:-}" ]]; then
        info "Gateway is running now (PID $GATEWAY_PID). Will stop on logout."
    fi
fi

# =============================================================================
# Phase 13b: Gateway Wait + Multi-Machine Setup (remote mode only)
# =============================================================================

# Wait for the gateway serving now (systemd's, or with no systemd or a manual
# start the process started above), with its own check, before the LLM client
# is configured, and on --remote before join codes are generated: it listens
# only once every backend has started, and a client configured before that
# gets one combined server instead of the per-backend ones. Only the gateway's
# own /health answer counts, once it says ok or degraded: while it says starting,
# its backends are still starting, and an answer that isn't the gateway's is
# something else on the port. /health can take up to 10s (its per-backend
# checks), so each check allows 15s.
# The bound covers the gateway's start ceiling: backends start in parallel with
# a 60s cap each, then the tool map lists them one at a time with a 15s cap
# each, 8 backends at most from this installer: 60 + 8 x 15 = 180s, plus process
# start and margin (also covering 2 joined backends on a re-install), and far
# over twice the 23-35s restarts measured. Bounded by elapsed time, not a count.
# --manual-start started no gateway: check once, no wait, unless it says its
# backends are still starting. With no systemd or a manual start, the wait ends
# at once if the started process has exited.
# What /health says, first word: ready (the gateway: ok or degraded), starting
# (the gateway, then the backends still starting), other (the gateway, then its
# status), foreign (an answer that isn't the gateway's) or none (no answer).
GW_HEALTH_READ='import json, sys
try:
    d = json.load(sys.stdin)
except ValueError:
    d = None
s = d.get("status") if isinstance(d, dict) else None
b = d.get("backends") if isinstance(d, dict) else None
if s in ("ok", "degraded"):
    print("ready")
elif not isinstance(b, dict) or not isinstance(s, str):
    print("foreign")
elif s == "starting":
    print("starting", *sorted(str(n) for n, v in b.items() if isinstance(v, dict) and v.get("status") == "starting"))
else:
    print("other", s)'
gw_health() {
    local body
    body=$(curl -s --connect-timeout 2 --max-time 15 ${CURL_EXTRA:+"$CURL_EXTRA"} "$HEALTH_URL" 2>/dev/null) || { echo none; return 0; }
    "$VENV_PYTHON" -I -c "$GW_HEALTH_READ" <<<"$body" 2>/dev/null || echo foreign
}
GW_WAIT_BOUND=240
GATEWAY_READY=false
GW_DIRECT_DEAD=false
GW_STATE=none
$MANUAL_START || info "Waiting up to ${GW_WAIT_BOUND}s for the gateway to respond..."
gw_wait_start=$SECONDS
while true; do
    GW_STATE=$(gw_health)
    if [[ "$GW_STATE" == ready ]]; then
        GATEWAY_READY=true
        ok "Gateway answering on port $GATEWAY_PORT"
        break
    fi
    if [[ -n "${GW_DIRECT_PID:-}" ]] && ! kill -0 "$GW_DIRECT_PID" 2>/dev/null; then
        GW_DIRECT_DEAD=true
        break
    fi
    if { $MANUAL_START && [[ "$GW_STATE" != starting* ]]; } || (( SECONDS - gw_wait_start >= GW_WAIT_BOUND )); then
        break
    fi
    sleep 1
done

if $REMOTE_MODE; then
    header "Multi-Machine Setup"

    # Detect host IP for join instructions: an address the gateway listens on, by the rule the
    # gateway's own URL and a fresh install's certificate use (sift_gateway.address). On one
    # address, that address; on all addresses of a family ("0.0.0.0" listens on IPv4 only, "::"
    # on IPv6 only), the static IP of that family, else this box's stable address of that
    # family on its route out.
    LISTED=$(hostname -I 2>/dev/null | awk '{$1 = $1; print}') || LISTED=""  # one space apart
    GW_BIND=${GW_HOST:-0.0.0.0}
    [[ "$GW_BIND" == - ]] && GW_BIND=0.0.0.0
    IP_FAMILY=""
    case "$GW_BIND" in
        ::) IP_FAMILY=IPv6 ;;
        0.0.0.0) IP_FAMILY=IPv4 ;;
    esac
    HOST_IP=$(gw_address "$GW_BIND")
    HOST_URL=$(gw_url_host "$HOST_IP")
    # ssh reaches the box by any address it has
    SSH_IP=${HOST_IP:-$(awk '{print $1}' <<<"$LISTED")}

    if [[ "$GW_TLS" != yes ]]; then
        # --remote not applied: join-code would open this gateway without TLS
        warn "--remote not applied: $GATEWAY_CONFIG has no TLS (or couldn't be read), so no join code was made and the gateway wasn't opened to the network."
        echo "  To apply --remote: run setup-sift.sh --uninstall, answer yes only to [6] \"Remove gateway config and credentials?\" (a new bearer token replaces the old one), then run setup-sift.sh --remote. See docs/librechat-setup.md."
        echo "  If OpenSearch is installed, copy ~/.vhir/opensearch.yaml aside before [6] and put it back before the reinstall: [6] removes it, and OpenSearch's kept data needs the password in it."
        echo "  On a box without systemd (WSL, a container), also stop the gateway the earlier install started directly, before the reinstall: log out, or kill the PID that holds port $GATEWAY_PORT (ss -ltnp 'sport = :$GATEWAY_PORT' shows it)."
    elif [[ -z "$HOST_IP" ]]; then
        # an address of the other family can't reach the gateway: no URL rather than one that fails
        warn "This box has no $IP_FAMILY address a remote client can reach, and the gateway listens on $GW_HOST ($IP_FAMILY only), so no join code was made."
        echo "  hostname -I lists: ${LISTED:-nothing}$([[ $IP_FAMILY == IPv6 ]] && echo ' (link-local fe80 and temporary addresses do not count)')"
        echo "  Give this box an $IP_FAMILY address, then generate a join code with:"
        echo "    vhir setup join-code"
    elif ! cert_covers "$HOST_IP"; then
        # a kept certificate made for another address: a client can't verify the gateway at this one
        cert_not_covering "$HOST_IP"
    elif $GATEWAY_READY; then
        # Generate join code for the remote LLM client machine. Network
        # Configuration already asked about the static IP: join-code doesn't ask again.
        # join-code's output is captured, so its own wait line ("Installing <pkg>:
        # waiting up to ...") isn't seen while it waits: the installer says it first
        JOIN_WAIT_LINE='/^Installing .*: waiting up to [0-9]* min/d'
        info "Making a join code: its file share's install waits up to $((APT_LOCK_WAIT / 60)) min if another package manager is running..."
        JOIN_OUTPUT=$(VHIR_ASSUME_DEFAULTS=$AUTO_YES VHIR_STATIC_IP_SETTLED=1 "$VENV_DIR/bin/vhir" setup join-code 2>&1) || true
        JOIN_CODE=$(echo "$JOIN_OUTPUT" | grep "Join code:" | awk '{print $3}') || true  # no code: grep fails, and set -e would stop the install

        if [[ -n "$JOIN_CODE" ]]; then
            GW_URL="https://$HOST_URL:$GATEWAY_PORT"
            echo ""
            echo -e "${BOLD}Remote client setup${NC} (run on the machine where your LLM client runs):"
            echo ""
            # Codex and Claude Code trust the gateway's self-signed CA only from a copy on the client
            echo "  First copy this SIFT's CA certificate there, so your LLM client trusts the gateway:"
            echo "    Linux, macOS: mkdir -p ~/.vhir/tls && scp $(sh_word "$(whoami)@$HOST_URL:.vhir/tls/ca-cert.pem") ~/.vhir/tls/"
            echo "    Windows:      scp $(whoami)@$HOST_URL:.vhir/tls/ca-cert.pem ."
            echo "                  (the installer then says how your LLM client uses it)"
            echo ""
            echo "  Linux (full support):"
            echo "    curl -fsSL https://raw.githubusercontent.com/AppliedIR/Valhuntir/main/setup-client-linux.sh \\"
            echo "      | bash -s -- $(sh_word "--sift=$GW_URL") --code=$JOIN_CODE"
            echo ""
            echo "  macOS:"
            echo "    curl -fsSL https://raw.githubusercontent.com/AppliedIR/Valhuntir/main/setup-client-macos.sh \\"
            echo "      | bash -s -- $(sh_word "--sift=$GW_URL") --code=$JOIN_CODE"
            echo ""
            echo "  Windows (PowerShell):"
            echo "    Invoke-WebRequest -Uri https://raw.githubusercontent.com/AppliedIR/Valhuntir/main/setup-client-windows.ps1 -OutFile setup-client-windows.ps1"
            echo "    .\\setup-client-windows.ps1 -Sift $GW_URL -Code $JOIN_CODE"
            echo ""
            echo "  Note: Your LLM client must run locally on your machine to reach the"
            echo "  SIFT gateway. Cloud-hosted LLM services cannot connect to internal"
            echo "  network addresses."

            # Offer to generate a second join code for Windows wintools
            if [[ "$HOST_IP" == *:* ]]; then
                echo ""
                echo "  Windows forensic workstations join a gateway reachable at an IPv4 address."
            elif prompt_yn "Will you connect a Windows forensic workstation?" "n"; then
                info "Making a join code: its file share's install waits up to $((APT_LOCK_WAIT / 60)) min if another package manager is running..."
                WIN_OUTPUT=$(VHIR_STATIC_IP_SETTLED=1 "$VENV_DIR/bin/vhir" setup join-code 2>&1) || true
                WIN_CODE=$(echo "$WIN_OUTPUT" | grep "Join code:" | awk '{print $3}') || true  # no code: grep fails, and set -e would stop the install
                if [[ -n "$WIN_CODE" ]]; then
                    echo ""
                    echo -e "${BOLD}Windows Workstation${NC}"
                    # join-code's own lines: the one that fetches the current installer
                    printf '%s\n' "$WIN_OUTPUT" | sed -n '/^Join code:/,$p'
                    echo ""
                else
                    # join-code's own wait line repeats the one above: show the rest
                    if [[ -n "$WIN_OUTPUT" ]]; then printf '%s\n' "$WIN_OUTPUT" | sed -e "$JOIN_WAIT_LINE" -e 's/^/    /'; fi
                    WIN_JOIN_FAILED=$(failure_reason "$WIN_OUTPUT" "vhir setup join-code gave no code")
                    warn "Could not generate the Windows join code. Generate one later with:"
                    echo "    vhir setup join-code"
                fi
            fi

            echo ""
            echo "  Join codes expire in 2 hours. Generate new codes with:"
            echo "    vhir setup join-code"
        else
            # join-code says why it stopped and what to fix: show it, all but its own
            # wait line, which repeats the one above
            if [[ -n "$JOIN_OUTPUT" ]]; then printf '%s\n' "$JOIN_OUTPUT" | sed -e "$JOIN_WAIT_LINE" -e 's/^/    /'; fi
            JOIN_FAILED=$(failure_reason "$JOIN_OUTPUT" "vhir setup join-code gave no code")
            warn "Could not generate join code. Generate one later with:"
            echo "    vhir setup join-code"
        fi
    fi
    # With no answer, LLM Client Configuration says so once, join codes included.

    echo ""
    echo -e "${BOLD}SSH Access${NC}"
    echo "  For CLI operations (approve, review, report), SSH into this machine:"
    echo "    ssh $(whoami)@${SSH_IP:-THIS_IP}"
fi

# =============================================================================
# Phase 14: LLM Client Configuration
# =============================================================================

header "LLM Client Configuration"

# The local client reaches the gateway on an address it listens on: on all IPv4 addresses (or an
# unread gateway.yaml) 127.0.0.1; on all IPv6 addresses, with TLS, this box's address by the one
# rule (the one its certificate names), else ::1; on one address, that address. With TLS, the
# certificate must name it, so a kept certificate made for another address configures nothing.
SIFT_URL=""
case "$GW_HOST" in
    0.0.0.0|-|"") SIFT_HOST=127.0.0.1 ;;
    ::) if [[ "$GW_TLS" == yes ]]; then SIFT_HOST=$(gw_address ::); else SIFT_HOST=::1; fi ;;
    *) SIFT_HOST=$GW_HOST ;;
esac
if [[ "$GW_TLS" == yes ]]; then
    if [[ -z "$SIFT_HOST" ]]; then
        warn "This box has no IPv6 address a client can reach, and the gateway listens on :: (IPv6 only), so the LLM client here wasn't configured."
        echo "  Give this box an IPv6 address, then run setup-sift.sh --remote again."
    elif [[ "$SIFT_HOST" != 127.0.0.1 ]] && ! cert_covers "$SIFT_HOST"; then
        cert_not_covering "$SIFT_HOST"
        echo "  The LLM client here wasn't configured."
    else
        SIFT_URL="https://$(gw_url_host "$SIFT_HOST"):$GATEWAY_PORT"
    fi
else
    SIFT_URL="http://$(gw_url_host "$SIFT_HOST"):$GATEWAY_PORT"
fi

# Prompt for client if not set via --client flag
if [[ -z "$CLIENT" ]] && ! $AUTO_YES; then
    echo ""
    echo "Which LLM client will connect to Valhuntir?"
    echo ""
    echo "  1. Claude Code      CLI agent (full forensic controls)"
    echo "  2. Codex            CLI agent (Valhuntir's Codex profile)"
    echo "  3. LibreChat        Web UI (MCP-only)"
    echo ""
    while [[ -z "$CLIENT" ]]; do  # an unknown answer is asked again
        CLIENT_CHOICE=$(prompt "Choose" "1")
        case "$CLIENT_CHOICE" in
            1) CLIENT="claude-code" ;;
            2) CLIENT="codex" ;;
            3) CLIENT="librechat" ;;
        esac
    done
elif [[ -z "$CLIENT" ]]; then
    # -y mode: default to claude-code
    CLIENT="claude-code"
fi
if [[ "$CLIENT" == "claude-desktop" ]]; then
    err "Claude Desktop is no longer supported: the commands it runs aren't audited."
    err "Use Claude Code (--client=claude-code) or Codex (--client=codex) on this SIFT workstation."
    exit 1
fi

# setup client lists the backends from the gateway: with no answer it configures
# one combined server (and --remote generated no join code), so say so once,
# and how to fix it.
if ! $GATEWAY_READY; then
    gw_also=""
    if $REMOTE_MODE && [[ "$GW_TLS" == yes ]]; then
        gw_also=", and no join code was generated"
    fi
    if $MANUAL_START; then
        warn "The installer didn't start the gateway (--manual-start): the AI client may be configured with a single combined server$gw_also."
        warn "The finding challenger needs the per-backend servers. After starting the gateway ($GATEWAY_START), run:"
    elif $GW_DIRECT_DEAD; then
        warn "The gateway process isn't running (it exited after it started): the AI client may be configured with a single combined server$gw_also."
        warn "The finding challenger needs the per-backend servers. Check $GATEWAY_CONFIG, start the gateway ($GATEWAY_START), then run:"
    elif [[ "$GW_STATE" == starting* ]]; then
        gw_starting=${GW_STATE#starting}
        gw_starting=${gw_starting# }
        warn "The gateway was still starting after ${GW_WAIT_BOUND}s (${gw_starting:-its backends} hadn't started): the AI client may be configured with a single combined server$gw_also."
        warn "The finding challenger needs the per-backend servers. Once they have started (vhir service status shows each one), run:"
    elif [[ "$GW_STATE" == other* ]]; then
        warn "The gateway's /health said \"${GW_STATE#other }\", not ok, within ${GW_WAIT_BOUND}s: the AI client may be configured with a single combined server$gw_also."
        warn "The finding challenger needs the per-backend servers. Check the gateway (systemctl --user status vhir-gateway), then run:"
    elif [[ "$GW_STATE" == foreign ]]; then
        warn "Something on port $GATEWAY_PORT answers /health, but not as the Valhuntir gateway: the AI client may be configured with a single combined server$gw_also."
        warn "The finding challenger needs the per-backend servers. Find what holds port $GATEWAY_PORT (ss -ltnp 'sport = :$GATEWAY_PORT'), stop it, start the gateway ($GATEWAY_START), then run:"
    else
        warn "The gateway didn't answer within ${GW_WAIT_BOUND}s: the AI client may be configured with a single combined server$gw_also."
        warn "The finding challenger needs the per-backend servers. Once the gateway answers, run:"
    fi
    if $REMOTE_MODE && [[ "$GW_TLS" == yes ]]; then
        echo "    vhir setup join-code"
    fi
    if [[ -n "$SIFT_URL" ]]; then
        echo "    vhir setup client --client=$CLIENT --sift=$SIFT_URL"
    fi
fi

# vhir setup client -y changes the user's own Claude files (after a backup,
# with an alert and undo commands). Run without -y, this installer has it ask
# instead (--ask-user-files), on the installer's terminal; with no terminal
# it changes nothing.
ASK_USER_FILES=""
CLIENT_IN=/dev/null
if ! $AUTO_YES; then
    ASK_USER_FILES="--ask-user-files"
    if { : < "$READ_FROM"; } 2>/dev/null; then
        CLIENT_IN="$READ_FROM"
    fi
fi
# Its output says whether the controls were applied (not when the user kept
# their own file).
CLIENT_LOG=$(mktemp)
if [[ -z "$SIFT_URL" ]]; then
    :  # no address the gateway's certificate names: said above
elif ! "$VENV_DIR/bin/vhir" setup client --client="$CLIENT" --sift="$SIFT_URL" -y $ASK_USER_FILES \
    < "$CLIENT_IN" | tee "$CLIENT_LOG"; then
    warn "Client configuration failed. Run manually: vhir setup client"
    info "Or add these lines to your shell's startup file (~/.bashrc, ~/.zshenv):"
    printf '    export %s\n' "PATH=$(printf %q "$VHIR_BIN"):\$PATH" \
        "VHIR_CASES_DIR=$(printf %q "$CASE_DIR")" "VHIR_EXAMINER=$(printf %q "$EXAMINER_NAME")"
fi

# vhir's undo block (stdout, after a -y change to the user's own files), kept
# to repeat as the installer's last output.
UNDO_BLOCK=$(awk '/^  vhir setup client -y changed these files/ { on = 1 }
    on && /^(  vhir setup client -y changed|  normal terminal|    cp -p |    # )/' \
    "$CLIENT_LOG" 2>/dev/null || true)
rm -f "$CLIENT_LOG"

# =============================================================================
# Summary
# =============================================================================

header "Installation Complete"

# gateway.yaml as it stands now, not as it was read before the gateway started
read -r GW_HOST GW_TLS < <("$VENV_PYTHON" -I -c "$GW_READ" "$GATEWAY_CONFIG" 2>/dev/null || echo "- no")
PROTOCOL="http"
BIND_ADDR="${GW_HOST:--}"
if [[ "${GW_TLS:-}" == yes ]]; then
    PROTOCOL="https"
fi

echo "Tier:        $TIER_DISPLAY"
echo "Examiner:    $EXAMINER_NAME"
echo "Case dir:    $CASE_DIR"
if [[ "$BIND_ADDR" == - ]]; then
    echo "Gateway:     couldn't read $GATEWAY_CONFIG (port $GATEWAY_PORT)"
else
    echo "Gateway:     $PROTOCOL://$BIND_ADDR:$GATEWAY_PORT"
fi
if $REMOTE_MODE && [[ "$BIND_ADDR" != - && "${GW_TLS:-}" != yes ]]; then
    echo "             --remote not applied: the existing gateway.yaml kept its host and TLS; see docs/librechat-setup.md"
fi
if $GW_SERVICE_ENABLED; then
    echo "Auto-start:  enabled (systemd)"
else
    echo "Start:       $GATEWAY_START"
fi

echo ""
# The token stays in the gateway config: the summary never prints it.
echo "Token:       stored in $GATEWAY_CONFIG"
if $REMOTE_MODE && [[ "${GW_TLS:-}" == yes ]]; then
    echo "  (Remote clients use join codes instead.)"
    echo ""
    echo -e "${BOLD}TLS CA certificate:${NC}"
    echo "  $HOME/.vhir/tls/ca-cert.pem"
fi

# The backend is registered either way and answers until a tool needs the cluster.
if [ -n "$OPENSEARCH_SETUP_FAILED" ]; then
    echo ""
    err "OpenSearch setup failed: evidence indexing won't work. Re-run: bash $OPENSEARCH_SETUP_FAILED"
    INSTALL_ERRORS=$((INSTALL_ERRORS + 1))
fi
if [ -n "$OPENSEARCH_SNAPSHOTS_FAILED" ]; then
    echo ""
    err "OpenSearch snapshots aren't set up: 'vhir backup --include-opensearch' can't save indices. Re-run: bash $OPENSEARCH_SNAPSHOTS_FAILED"
    INSTALL_ERRORS=$((INSTALL_ERRORS + 1))
fi
if [ -n "$OPENSEARCH_KEPT_DATA" ]; then
    echo ""
    err "OpenSearch setup stopped: put the old ~/.vhir/opensearch.yaml back, or reset its data (see its message above). Then re-run: bash $OPENSEARCH_KEPT_DATA"
    INSTALL_ERRORS=$((INSTALL_ERRORS + 1))
fi
if [[ -n "$COMPOSE_FAILED" ]]; then
    echo ""
    err "Docker Compose v2 didn't install, so OpenSearch isn't set up and evidence indexing won't work: $COMPOSE_FAILED. Install it with 'sudo apt install docker-compose-v2', then re-run setup-sift.sh."
    INSTALL_ERRORS=$((INSTALL_ERRORS + 1))
fi
if [[ -n "$EZ_FAILED" ]]; then
    echo ""
    err "Eric Zimmerman's tools not installed:$EZ_FAILED (the errors above say why), so sift-mcp can't run them. Re-run setup-sift.sh to install them."
    INSTALL_ERRORS=$((INSTALL_ERRORS + 1))
fi
# A package or a join code that didn't install: named, with apt's or the step's reason.
# On macOS, which this installer lets through with a warning, bubblewrap and socat
# stay the warnings their steps gave.
if [[ "$PLATFORM" == "Linux" && -n "$BWRAP_FAILED" ]]; then
    echo ""
    err "bubblewrap didn't install, so the kernel sandbox (L9) is off: $BWRAP_FAILED. Install it with 'sudo apt install bubblewrap', then re-run setup-sift.sh."
    INSTALL_ERRORS=$((INSTALL_ERRORS + 1))
fi
if [[ "$PLATFORM" == "Linux" && -n "$SOCAT_FAILED" ]]; then
    echo ""
    err "socat didn't install, so the sandbox's network proxy may not work: $SOCAT_FAILED. Install it with 'sudo apt install socat', then re-run setup-sift.sh."
    INSTALL_ERRORS=$((INSTALL_ERRORS + 1))
fi
if [[ -n "$JOIN_FAILED" ]]; then
    echo ""
    err "No join code was made for a remote LLM client: $JOIN_FAILED. When that is fixed, run: vhir setup join-code"
    INSTALL_ERRORS=$((INSTALL_ERRORS + 1))
fi
if [[ -n "$WIN_JOIN_FAILED" ]]; then
    echo ""
    err "No join code was made for the Windows workstation: $WIN_JOIN_FAILED. When that is fixed, run: vhir setup join-code"
    INSTALL_ERRORS=$((INSTALL_ERRORS + 1))
fi

# SIFT tools too old for Valhuntir (Volatility 3, Hayabusa): a warning, not an install error.
SIFT_TOOLS_WARNING=$(timeout 60 "$VENV_PYTHON" -m vhir_cli.sift_tools 2>/dev/null) || SIFT_TOOLS_WARNING=""
if [[ -n "$SIFT_TOOLS_WARNING" ]]; then
    echo ""
    warn "$SIFT_TOOLS_WARNING"
fi

# =============================================================================
# Data Maintenance
# =============================================================================

if $INSTALL_RAG || $INSTALL_TRIAGE; then
    echo ""
    echo "Checking installed data for updates..."
    echo ""
fi

if $INSTALL_RAG; then
    # One status run: its summary line is printed as given, and its state
    # decides the refresh offer
    RAG_FRESH=$(timeout 60 bash -c "\"$VENV_PYTHON\" -m rag_mcp.status --json 2>/dev/null" | \
        "$VENV_PYTHON" -c "
import sys, json
fresh = json.load(sys.stdin)['freshness']
print(fresh['state'], fresh['line'])
" 2>/dev/null) || RAG_FRESH=""
    RAG_STATE=${RAG_FRESH%% *}
    RAG_LINE=${RAG_FRESH#* }

    if [[ -z "$RAG_FRESH" ]]; then
        warn "Could not check RAG status. Check later with: $VENV_PYTHON -m rag_mcp.status"
    elif [[ "$RAG_STATE" == "absent" ]]; then
        warn "$RAG_LINE Download it with GITHUB_TOKEN set (GitHub can refuse unauthenticated downloads): $VENV_PYTHON -m rag_mcp.scripts.download_index, then restart the gateway (systemctl --user restart vhir-gateway, or however you start it)"
    elif [[ "$RAG_STATE" == "updates" ]]; then
        printf '  %s\n' "$RAG_LINE"
        echo "  Refresh now or later with: $VENV_PYTHON -m rag_mcp.refresh"
        echo "  Time: a few minutes to a couple of hours depending on changes and CPU."
        if ! $AUTO_YES; then
            if prompt_yn "  Refresh now?" "n"; then
                ANONYMIZED_TELEMETRY=False "$VENV_PYTHON" -m rag_mcp.refresh
            fi
        fi
    elif [[ "$RAG_STATE" == "current" ]]; then
        ok "$RAG_LINE"
    else
        warn "$RAG_LINE"
    fi
fi

if $INSTALL_TRIAGE; then
    # Each DB the release file list fetches by default, as in the setup above.
    # A download that failed this run is reported as failed, whatever is on disk.
    if ${TRIAGE_DL_FAILED:-false}; then
        warn "Triage databases: download FAILED; the installed databases were not changed. Retry: $VENV_PYTHON -m windows_triage.scripts.download_databases --dest $DB_DIR"
    elif triage_dbs_present; then
        ok "Triage databases: installed. Re-download when needed: $VENV_PYTHON -m windows_triage.scripts.download_databases --dest $DB_DIR"
    else
        warn "Triage databases: not installed; windows-triage won't start without them. Download: $VENV_PYTHON -m windows_triage.scripts.download_databases --dest $DB_DIR"
    fi
fi

if $INSTALL_RAG || $INSTALL_TRIAGE; then
    echo ""
fi

# =============================================================================
# Next Steps (always last)
# =============================================================================

echo ""
echo -e "${BOLD}Documentation:${NC} https://appliedir.github.io/Valhuntir/"

echo ""
echo -e "${BOLD}Next steps:${NC}"
echo "  Reload your shell profile (new terminals load it automatically):"
echo "    source ${SHELL_RC:-~/.bashrc}"
echo ""

case "$CLIENT" in
    claude-code)
        echo "  To start an investigation:"
        echo "    vhir case init <case-name>"
        echo "    cd ~/cases/<case-name>"
        echo "    claude"
        echo ""
        echo "  Type /welcome inside Claude Code for an introduction."
        ;;
    codex)
        echo "  To start an investigation:"
        echo "    vhir case init <case-name>"
        echo "    cd ~/cases/<case-name>"
        echo "    codex -p valhuntir"
        echo ""
        echo "  Ask Codex to run the vhir-welcome skill for an introduction."
        ;;
    librechat)
        echo "  To start an investigation:"
        echo "    vhir case init <case-name>"
        echo "  Then open LibreChat and ask the LLM to activate the case."
        ;;
    *)
        echo "  To start an investigation:"
        echo "    vhir case init <case-name>"
        echo "  Then connect your MCP client and ask the LLM to activate the case."
        ;;
esac
echo ""
echo "  To connect a Windows forensic workstation:"
echo "    Run setup-windows.ps1 on the Windows machine and follow the prompts."
echo "    Windows 10/11 refuses to run scripts by default: first run Set-ExecutionPolicy -Scope Process Bypass -Force, which allows them for that PowerShell window only."

if $REMOTE_MODE && [[ "${GW_TLS:-}" == yes ]]; then
    echo ""
    echo "Remote clients: run the setup commands shown above on each client machine."
fi
echo ""

# vhir's undo block, repeated as the last output so it isn't scrolled away.
if [[ -n "$UNDO_BLOCK" ]]; then
    echo -e "${BOLD}${RED}=== Your own Claude settings were changed (backups kept) ===${NC}"
    echo "$UNDO_BLOCK"
    echo ""
fi

# Exit with error if smoke tests failed
if (( INSTALL_ERRORS > 0 )); then
    exit 1
fi
