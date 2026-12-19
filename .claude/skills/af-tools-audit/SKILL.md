---
name: af-tools-audit
description: Audit the artflow-server-tools repo itself - syntax, shellcheck, smoke tests, module contract - and fix findings. Use when asked to review, audit, or fix the af-tools code.
---

# Auditing the toolkit

1. `bash -n` every `.sh` file (excluding `archive/` and `legacy/`).
2. `shellcheck -S warning` on the same set. Fix real bugs first (SC2086 word splitting, unquoted expansions, `set -e` traps); style debt (SC2155, SC2034) can be batched.
3. `bash tests/smoke-test.sh` must pass with zero failures.
4. Check each module against the contract in AGENTS.md: header metadata present, one `store_result`, exit codes 0/1/2.
5. Verify changes by running the affected module, not just by reading the diff.
6. Commit only after 1-5 pass; never commit `reports/` or live-server output.
