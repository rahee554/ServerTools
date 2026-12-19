#!/usr/bin/env bash
# Backward-compatibility shim: the launcher is now `af-tools`.
exec "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/af-tools" "$@"
