# Developing

## Add a module or plugin in 30 seconds
Copy `plugins/90-example-hello.sh`, change the `# AF-*` header lines and body, `chmod +x`. It appears in `--list`, the menu,
`--detect`, and the right profiles (`AF-TAGS: security` joins `--security`) with no other change. Put shared helpers in
`lib/` only if two or more modules need them.

## New module skeleton
```bash
#!/usr/bin/env bash
set -euo pipefail
MODULE_NAME="18-example"
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/common.sh"
AF_MODULE="$MODULE_NAME"; STATUS=PASS; DETAILS=""
add() { ... }   # copy from commands/16-mail-credibility.sh
main() {
    print_section_header "Section 18: Example"
    check_something || true      # see rule 2
    finish_module "$MODULE_NAME" "$STATUS" "Example finished with $STATUS" "$DETAILS"
}
main "$@"
```
Then add it to `MODULES[...]` and `AVAILABLE_MODULES` in `af-tools` and to docs/MODULES.md.

## Rules that prevent the bugs we actually had
1. **Never** write `((x++))` or `((x+=n))` as a statement: it returns 1 when the result is 0 and `set -e` kills the script. Use `x=$((x+1))`.
2. A function ending in `cond && action` returns 1 when `cond` is false. Call check functions as `check_x || true`.
3. `$(grep -c ... || echo 0)` yields `0\n0`; use `|| true`.
4. A function whose output is captured with `$(...)` must not also print UI text; print results from `main`.
5. Never `source` or `eval` data you did not generate with `printf %q`. Validate domains/IPs (`is_valid_*`) before using them in commands.
6. Differentiate "inconclusive" from "clean": missing tools or DNS must yield INFO, not PASS.
7. Probes must be read-only. SMTP: never `DATA`.

## Testing
`tests/smoke-test.sh` (fast) and `tests/smoke-test.sh --run-modules` (runs every module; exit code must be 0-2).
If installed, also run `shellcheck -x lib/*.sh commands/*.sh af-tools`.
