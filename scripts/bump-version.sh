#!/usr/bin/env bash
#
# bump-version.sh — Set one version in every package of every repo
#
# Usage:
#   ./scripts/bump-version.sh VERSION [REPO...]
#
#   VERSION  0.6.7 for a release, 0.6.8.dev0 for development after it, 0.7.0rc1
#   REPO     checkouts to update as well as this one: Valhuntir, wintools-mcp and
#            opensearch-mcp. Without any: ../vhir, ../wintools-mcp and
#            ../opensearch-mcp, where they exist.
#
# Updates the version in pyproject.toml and __init__.py. It commits nothing.
#
set -euo pipefail

if [[ $# -lt 1 ]]; then
    echo "Usage: $0 VERSION [REPO...]"
    echo "Example: $0 0.6.7 ../valhuntir ../wintools-mcp ../opensearch-mcp"
    exit 1
fi

VERSION="$1"
shift
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(\.dev[0-9]+|rc[0-9]+)?$ ]]; then
    echo "Error: Version must be X.Y.Z, X.Y.Z.devN or X.Y.ZrcN (got: $VERSION)"
    exit 1
fi

REPOS=("$REPO_ROOT")
if [[ $# -gt 0 ]]; then
    for repo in "$@"; do
        if [[ ! -f "$repo/pyproject.toml" ]]; then
            echo "Error: $repo has no pyproject.toml"
            exit 1
        fi
        REPOS+=("$repo")
    done
else
    for name in vhir wintools-mcp opensearch-mcp; do
        [[ -f "$REPO_ROOT/../$name/pyproject.toml" ]] && REPOS+=("$REPO_ROOT/../$name")
    done
fi

echo "Setting $VERSION"
echo ""

count=0
set_version() {  # FILE KEY
    grep -q "^$2 = \"" "$1" || return 0
    sed -i.bump "s/^$2 = \"[^\"]*\"/$2 = \"${VERSION}\"/" "$1"  # -i.bump: GNU and macOS sed
    rm -f "$1.bump"
    echo "  Updated: $1"
    count=$((count + 1))
}

for repo in "${REPOS[@]}"; do
    while IFS= read -r file; do
        set_version "$file" version
    done < <(git -C "$repo" ls-files --cached -- 'pyproject.toml' '*/pyproject.toml' | sed "s|^|$repo/|")
    while IFS= read -r file; do
        set_version "$file" __version__
    done < <(git -C "$repo" ls-files --cached -- '*__init__.py' | sed "s|^|$repo/|")
done

echo ""
echo "$count files set to $VERSION"
if [[ "$VERSION" =~ ^[0-9.]+$ ]]; then
    echo ""
    echo "A release also needs release.json in Valhuntir, written once the other repos'"
    echo "version commits are final: scripts/release_manifest.py there says how."
fi
