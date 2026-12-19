# AGENTS.md - guide for AI agents working in this repo

**artflow-server-tools** is a Bash toolkit that audits a Linux mail/web server and reports findings
(PASS / WARN / FAIL / INFO / CRITICAL). Its command is **`af-tools`**. Read this file first.

## Golden rules
1. **Read-only by default.** Analysis modules (`commands/`) never change the system. Only `executables/`
   change things, and those need explicit human approval. Never run `executables/*` to "test" them.
2. **Run analysis as root** for complete results (`sudo af-tools --scan`); without root, modules degrade to INFO.
3. **Never commit `reports/`**, `af-studio.conf`, or any file containing a live hostname, IP, or credential.
   `.gitignore` covers the common cases; check `git status` before every commit.
4. **Validate before you claim success:** `bash tests/smoke-test.sh` must pass (currently 60 checks).
5. Keep changes small and verifiable. Lint with `shellcheck -S warning` on any file you touch.

## Commands
| Command | Purpose |
|---|---|
| `sudo af-tools --list` | List modules, category, and when they apply |
| `sudo af-tools --module 01-system-info` | Run one module |
| `sudo af-tools --security` | Run all security-tagged modules |
| `sudo af-tools --scan` | Run every applicable module |
| `sudo af-tools --all` | Run every module, ignoring applicability |
| `sudo af-tools --detect` | Show detected server facts (nginx, mail_server, docker, ...) |
| `sudo af-tools --report` | Show stored results |
| `sudo af-tools --json` | Emit machine-readable JSON of the last run |
| `af-tools --version` | Print the version (`af-test.sh` is a compatibility shim) |
| `bash tests/smoke-test.sh` | Run the test suite (no root needed) |

Exit codes: `0` PASS/INFO, `1` WARN, `2` FAIL, other = execution error. A timeout counts as an error.

## Layout
```
af-tools            launcher: menu, CLI, runs modules with timeout, aggregates status
install.sh          installs to /opt/artflow-server-tools and links af-tools into PATH
lib/common.sh       shared library: logging, result files, DNS/SMTP helpers, validation
lib/detect.sh       fact detection (af_has, af_fact, af_applies)
lib/report-generator.sh  markdown/HTML reports from stored results
commands/NN-*.sh    built-in analysis modules (read-only)
plugins/*.sh        your own modules, discovered automatically
executables/*.sh    interactive admin tools that CHANGE the system (ask first)
legacy/             old standalone scripts, not modules
tests/              smoke tests
docs/               human documentation (see docs/ARCHITECTURE.md, docs/DEVELOPING.md)
```

## Module contract (for adding or changing modules)
See [docs/DEVELOPING.md](docs/DEVELOPING.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). In short:
- Header lines `# AF-TITLE`, `# AF-DESC`, `# AF-CATEGORY`, `# AF-ICON`, `# AF-APPLIES`, `# AF-TAGS`.
- `set -euo pipefail`, `source lib/common.sh`, set `AF_MODULE`.
- Call `store_result` once (or `finish_module`) with `PASS|WARN|FAIL|INFO`.
- Module-level commands must not need a TTY; log to file, print findings to stdout.

## Skills and agent workflows
Project skills live in `.claude/skills/`:
- `af-tools-run` - how to run analysis safely and read the output.
- `af-tools-audit` - how to audit the repo (lint, tests, contract checks) and fix findings.
- `af-tools-add-module` - how to add a module or plugin correctly.

For large audits, use the orchestration pattern in [docs/AGENTS-ORCHESTRATION.md](docs/AGENTS-ORCHESTRATION.md):
one supervisor splits the work by area, subagents audit disjoint file sets in parallel, the supervisor merges.
