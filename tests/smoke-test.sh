#!/usr/bin/env bash
# Smoke test: syntax of every script, module contract, CLI behaviour.
# Usage: tests/smoke-test.sh [--run-modules]    (exit 0 = all good)
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export AF_REPORTS_DIR; AF_REPORTS_DIR="$(mktemp -d)"; export NO_COLOR=1
pass=0; fail=0
ok()  { pass=$((pass+1)); echo "  ok   $*"; }
bad() { fail=$((fail+1)); echo "  FAIL $*"; }

echo "[1] bash -n on all scripts"
while IFS= read -r f; do bash -n "$f" 2>/dev/null && ok "$f" || bad "$f"; done \
  < <(find "$ROOT" -name '*.sh' -not -path '*/archive/*' -not -path '*/reports/*')

echo "[2] set -e hazards: bare ((x++)) / ((x+=n))"
if grep -rnE '^\s*\(\([a-zA-Z_]+(\+\+| *\+=)' "$ROOT/lib" "$ROOT/commands" "$ROOT/af-tools" >/dev/null; then
  bad "bare arithmetic statement found (use x=\$((x+1)))"; else ok "none"; fi

echo "[3] module contract (executable, strict mode, stores a result)"
for f in "$ROOT"/commands/[0-9][0-9]-*.sh; do
  [[ -x "$f" ]] || bad "$f not executable"
  grep -q '^# AF-TITLE:' "$f" && grep -q '^# AF-CATEGORY:' "$f" || bad "$f lacks AF-* metadata"
  grep -qE '^set -[eu]*o? ?pipefail|^set -[a-z]*u[a-z]* ?-?o? ?pipefail|^set -euo pipefail|^set -uo pipefail' "$f" || bad "$f lacks strict mode"
  grep -q 'store_result\|finish_module' "$f" || bad "$f never stores a result"
done; ok "checked"

echo "[3b] detection engine"
( source "$ROOT/lib/common.sh"; af_detect; af_has root systemd >/dev/null; af_applies "" && ! af_applies "no_such_fact_xyz" && af_applies "!no_such_fact_xyz" ) && ok "af_detect/af_applies" || bad "detection"
"$ROOT/af-tools" --detect >/dev/null 2>&1 && ok "--detect" || bad "--detect"
"$ROOT/af-tools" --category nosuchcat >/dev/null 2>&1; [[ $? -eq 3 ]] && ok "unknown category -> 3" || bad "unknown category"

echo "[4] CLI"
"$ROOT/af-tools" --version >/dev/null && ok "--version" || bad "--version"
out="$("$ROOT/af-tools" --list)"; grep -q 36-legacy-services <<<"$out" && ok "--list" || bad "--list"
"$ROOT/af-tools" --bogus >/dev/null 2>&1; [[ $? -eq 3 ]] && ok "bad option -> 3" || bad "bad option exit"
"$ROOT/af-tools" -m 999 >/dev/null 2>&1; [[ $? -eq 3 ]] && ok "bad module -> 3" || bad "bad module exit"
echo 0 | "$ROOT/af-tools" >/dev/null 2>&1 && ok "interactive exit" || bad "interactive exit"

echo "[5] library helpers"
lib_out=$( source "$ROOT/lib/common.sh"
  [[ "$(format_bytes 0)" == 0B ]] && [[ "$(format_bytes 2048)" == 2KB ]] && echo "  ok   format_bytes" || echo "  FAIL format_bytes"
  [[ "$(reverse_ipv4 1.2.3.4)" == 4.3.2.1 ]] && echo "  ok   reverse_ipv4" || echo "  FAIL reverse_ipv4"
  is_valid_ipv4 10.0.0.1 && ! is_valid_ipv4 300.1.1.1 && echo "  ok   is_valid_ipv4" || echo "  FAIL is_valid_ipv4"
  is_valid_domain example.com && ! is_valid_domain 'bad;domain' && echo "  ok   is_valid_domain" || echo "  FAIL is_valid_domain"
  store_result t-mod WARN 'msg with "quotes" $(whoami) `id`' $'multi\nline'
  f=$(latest_result_file t-mod); [[ "$(read_result_field "$f" MESSAGE)" == 'msg with "quotes" $(whoami) `id`' ]] \
    && echo "  ok   store_result round-trip (no injection)" || echo "  FAIL store_result round-trip" ) 2>&1
echo "$lib_out"
if [[ "$lib_out" == *FAIL* ]]; then bad lib; else ok lib; fi

if [[ "${1:-}" == "--run-modules" ]]; then
  echo "[6] run every module (exit must be 0/1/2)"
  for f in "$ROOT"/commands/[0-9][0-9]-*.sh; do
    timeout 280 "$f" >/dev/null 2>&1; rc=$?
    [[ $rc -le 2 ]] && ok "$(basename "$f") rc=$rc" || bad "$(basename "$f") rc=$rc"
  done
fi
rm -rf "$AF_REPORTS_DIR"
echo; echo "passed=$pass failed=$fail"; [[ $fail -eq 0 ]]
