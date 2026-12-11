#!/usr/bin/env bash
# Regenerate deps/vhir.lock: the version and hash of every third-party package
# that setup-sift.sh, quickstart-lite.sh and `vhir update` install.
#
#   deps/regen-lock.sh [--sift REV] [--vhir REV] [--opensearch REV] [--exclude-newer DATE]
#                      [--exclude-newer-package NAME=DATE ...]
#   deps/regen-lock.sh --check
#
# The lock is compiled from the three repos exported at the named commits
# (default HEAD), from packages published before DATE (default: 7 days ago).
# --exclude-newer-package gives one package a later date of its own, to take
# a fixed release without moving anything else. The same commits, dates and
# uv version give the same file, byte for byte; the header records them and
# the command that reproduces it.
#
# --check compiles the current commits the way the lock was made (the cutoff
# dates in its header) and fails if any package they need, with its markers, is
# missing from the lock or pinned differently: a dependency change that
# needs the lock regenerated. Run it before pushing any of the three repos.
#
# The other repos are found beside this one, as the installer lays them out
# (~/.vhir/src/{sift-mcp,vhir,opensearch-mcp}); VHIR_REPO and OPENSEARCH_REPO
# override that.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SIFT_REPO=$(dirname "$HERE")
VHIR_REPO=${VHIR_REPO:-$SIFT_REPO/../vhir}
OPENSEARCH_REPO=${OPENSEARCH_REPO:-$SIFT_REPO/../opensearch-mcp}
LOCK="$HERE/vhir.lock"
LOCK_CPU="$HERE/vhir-cpu.lock"  # the same pins, torch from the PyTorch CPU index

SIFT_REV=HEAD VHIR_REV=HEAD OPENSEARCH_REV=HEAD
EXCLUDE_NEWER=$(date -u -d '7 days ago' +%Y-%m-%d)
PACKAGE_NEWER=()  # NAME=DATE, each a later cutoff for one package
CHECK=false
while [ $# -gt 0 ]; do
    case "$1" in
        --sift) SIFT_REV=$2; shift 2 ;;
        --vhir) VHIR_REV=$2; shift 2 ;;
        --opensearch) OPENSEARCH_REV=$2; shift 2 ;;
        --exclude-newer) EXCLUDE_NEWER=$2; shift 2 ;;
        --exclude-newer-package) PACKAGE_NEWER+=("$2"); shift 2 ;;
        --check) CHECK=true; shift ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done
package_date() { [[ $1 =~ ^[A-Za-z0-9._-]+=[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; }  # NAME=YYYY-MM-DD
if $CHECK && [ ${#PACKAGE_NEWER[@]} -gt 0 ]; then
    echo "--check takes the package dates from the lock's header, not from --exclude-newer-package" >&2
    exit 2
fi
for p in "${PACKAGE_NEWER[@]}"; do
    package_date "$p" || { echo "--exclude-newer-package takes NAME=YYYY-MM-DD, not: $p" >&2; exit 2; }
    if [[ ${p#*=} < ${EXCLUDE_NEWER:0:10} ]]; then
        echo "--exclude-newer-package $p is before --exclude-newer $EXCLUDE_NEWER: it would hold the package back" >&2
        exit 2
    fi
done

# The first-party packages: installed editable, so never pinned in the lock.
SIFT_PACKAGES=(forensic-knowledge sift-common forensic-mcp sift-mcp sift-gateway
    case-mcp report-mcp case-dashboard windows-triage forensic-rag opencti)
FIRST_PARTY=(forensic-knowledge sift-common forensic-mcp sift-mcp sift-gateway
    case-mcp report-mcp case-dashboard windows-triage-mcp rag-mcp vhir-cli
    opensearch-mcp opencti-mcp)
# botocore (pycti's, via boto3) needs <3 on boxes that removed pycti alone: lift only once update removes such orphans.
HOLDS=("python-dateutil<3")

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/src"/{sift-mcp,vhir,opensearch-mcp}

export_repo() {  # export_repo <repo> <rev> <dest>; prints the full commit
    local sha
    sha=$(git -C "$1" rev-parse --verify "$2^{commit}")
    git -C "$1" archive "$sha" | tar -x -C "$3"
    echo "$sha"
}
SIFT_SHA=$(export_repo "$SIFT_REPO" "$SIFT_REV" "$WORK/src/sift-mcp")
VHIR_SHA=$(export_repo "$VHIR_REPO" "$VHIR_REV" "$WORK/src/vhir")
OPENSEARCH_SHA=$(export_repo "$OPENSEARCH_REPO" "$OPENSEARCH_REV" "$WORK/src/opensearch-mcp")

{
    for p in "${SIFT_PACKAGES[@]}"; do echo "-e ./src/sift-mcp/packages/$p"; done
    echo "-e ./src/vhir"
    echo "-e ./src/opensearch-mcp"
} > "$WORK/lock.in"
printf '%s\n' "${HOLDS[@]}" > "$WORK/holds.txt"

NO_EMIT=()
for p in "${FIRST_PARTY[@]}"; do NO_EMIT+=(--no-emit-package "$p"); done
compile() {  # paths in the output are relative to $WORK, so they don't vary
    (cd "$WORK" && uv pip compile lock.in -c holds.txt "$@" \
        --universal --python-version 3.11 --no-header "${NO_EMIT[@]}" --quiet)
}

# Each pin with its markers, the hash continuation dropped.
pins() { grep -E '^[A-Za-z0-9._-]+==' "$1" | sed -E 's/[[:space:]]*\\$//' | sort -u; }
check_one() {  # check_one <lock> [compile flags…]
    local lock=$1 date missing p words newer=()
    shift
    [ -f "$lock" ] || { echo "No lock at $lock" >&2; exit 1; }
    date=$(sed -n 's/^# exclude-newer *\([^ ]*\).*/\1/p' "$lock")
    read -ra words <<< "$(sed -n 's/^# package-newer *\([^(]*\).*/\1/p' "$lock")"
    for p in "${words[@]}"; do
        package_date "$p" || { echo "Not NAME=YYYY-MM-DD in the package-newer line of $lock: $p" >&2; exit 1; }
        newer+=(--exclude-newer-package "$p")
    done
    # Not compiled against the lock (-c): that would fit the markers to it.
    if ! compile --exclude-newer "$date" "${newer[@]}" --no-annotate "$@" -o needed.txt 2> "$WORK/err"; then
        cat "$WORK/err" >&2
        echo "Can't resolve the current dependencies; see above." >&2
        exit 1
    fi
    missing=$(comm -23 <(pins "$WORK/needed.txt") <(pins "$lock"))
    if [ -n "$missing" ]; then
        echo "LOCK OUT OF DATE ($lock): needed but not in the lock:" >&2
        echo "$missing" | sed 's/^/  /' >&2
        echo "Run deps/regen-lock.sh" >&2
        exit 1
    fi
}

if $CHECK; then
    check_one "$LOCK"
    check_one "$LOCK_CPU" --torch-backend cpu
    echo "Lock OK: it covers every dependency of sift-mcp $SIFT_SHA, vhir $VHIR_SHA, opensearch-mcp $OPENSEARCH_SHA"
    exit 0
fi

NEWER=() REPRODUCE_NEWER=""
for p in "${PACKAGE_NEWER[@]}"; do
    NEWER+=(--exclude-newer-package "$p")
    REPRODUCE_NEWER+=" --exclude-newer-package $p"
done
write_lock() {  # write_lock <lock> <body> [header line]
{
    echo "# vhir dependency lock: generated by deps/regen-lock.sh; don't edit by hand."
    echo "# Installs and updates use it as a constraint (-c) and build constraint (-b)."
    [ -z "${3:-}" ] || echo "$3"
    echo "#"
    echo "# sift-mcp        $SIFT_SHA"
    echo "# vhir            $VHIR_SHA"
    echo "# opensearch-mcp  $OPENSEARCH_SHA"
    echo "# exclude-newer   $EXCLUDE_NEWER  (packages published before this date)"
    [ ${#PACKAGE_NEWER[@]} -eq 0 ] ||
        echo "# package-newer   ${PACKAGE_NEWER[*]}  (a later date for each of these packages)"
    echo "# uv              $(uv --version | awk '{print $2}')"
    [ ${#HOLDS[@]} -eq 0 ] || echo "# held            ${HOLDS[*]}"
    echo "# reproduce       deps/regen-lock.sh --sift $SIFT_SHA --vhir $VHIR_SHA --opensearch $OPENSEARCH_SHA --exclude-newer $EXCLUDE_NEWER$REPRODUCE_NEWER"
    echo "#"
    cat "$WORK/$2"
} > "$1"
echo "Wrote $1"
}
compile --generate-hashes --exclude-newer "$EXCLUDE_NEWER" "${NEWER[@]}" -o body.txt
compile --generate-hashes --exclude-newer "$EXCLUDE_NEWER" "${NEWER[@]}" --torch-backend cpu -o body-cpu.txt
write_lock "$LOCK" body.txt
write_lock "$LOCK_CPU" body-cpu.txt \
    "# variant         cpu: torch from the PyTorch CPU index; install with --torch-backend cpu"
