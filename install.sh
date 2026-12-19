#!/usr/bin/env bash
# Install artflow-server-tools globally on Linux.
#   sudo ./install.sh              install to /opt/artflow-server-tools, link af-tools + af-analyzer
#   sudo ./install.sh --uninstall  remove the global links (keeps the files)
#   AF_PREFIX=... AF_BIN_DIR=...   override locations (useful for testing)
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="${AF_PREFIX:-/opt/artflow-server-tools}"
BIN_DIR="${AF_BIN_DIR:-/usr/local/bin}"
LINKS=(af-tools af-analyzer)

if [[ "$(uname -s)" != "Linux" ]]; then
    echo "This installer supports Linux only." >&2; exit 1
fi

if [[ "${1:-}" == "--uninstall" ]]; then
    for l in "${LINKS[@]}"; do
        if [[ -L "$BIN_DIR/$l" ]] && [[ "$(readlink "$BIN_DIR/$l")" == "$PREFIX/af-tools" ]]; then
            rm -f "$BIN_DIR/$l" && echo "removed $BIN_DIR/$l"
        fi
    done
    echo "Files in $PREFIX were kept. Delete that directory to remove them completely."
    exit 0
fi

if [[ $EUID -ne 0 ]]; then
    echo "Run as root: sudo $0" >&2; exit 1
fi
for cmd in bash sed awk; do command -v "$cmd" >/dev/null || { echo "missing required command: $cmd" >&2; exit 1; }; done

mkdir -p "$PREFIX" "$BIN_DIR"
# Copy the project (skip VCS metadata and live reports, never ship data)
tar -C "$SRC" --exclude='./.git' --exclude='./reports' -cf - . | tar -C "$PREFIX" -xf -
chmod 0755 "$PREFIX/af-tools" "$PREFIX/af-test.sh" "$PREFIX"/commands/*.sh "$PREFIX"/executables/*.sh "$PREFIX/install.sh"
mkdir -p "$PREFIX/reports"

for l in "${LINKS[@]}"; do
    ln -sfn "$PREFIX/af-tools" "$BIN_DIR/$l"
done

echo "Installed to $PREFIX"
echo "Global commands: ${LINKS[*]} (in $BIN_DIR)"
"$BIN_DIR/af-tools" --version
echo "Try: sudo af-tools --list"
