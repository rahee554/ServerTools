#!/usr/bin/env bash
# Install `af-tools` (and the af-analyzer alias) onto PATH. Usage: sudo ./install.sh [--uninstall]
set -euo pipefail
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="${AF_PREFIX:-/opt/artflow-server-tools}"
BIN_DIR="${AF_BIN_DIR:-/usr/local/bin}"
if [[ "${1:-}" == "--uninstall" ]]; then
    rm -f "$BIN_DIR/af-tools" "$BIN_DIR/af-analyzer"
    echo "Removed $BIN_DIR/af-tools and af-analyzer (files in $PREFIX kept)."
    exit 0
fi
[[ $EUID -eq 0 ]] || { echo "Run as root: sudo $0" >&2; exit 1; }
mkdir -p "$PREFIX"
cp -r "$SRC/." "$PREFIX/"
rm -rf "$PREFIX/.git"
chmod +x "$PREFIX/af-tools" "$PREFIX/af-test.sh" "$PREFIX"/commands/*.sh "$PREFIX"/executables/*.sh
ln -sf "$PREFIX/af-tools" "$BIN_DIR/af-tools"
ln -sf "$PREFIX/af-tools" "$BIN_DIR/af-analyzer"
echo "Installed to $PREFIX. Run: sudo af-tools --help"
