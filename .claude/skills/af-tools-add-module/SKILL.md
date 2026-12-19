---
name: af-tools-add-module
description: Add a new analysis module or plugin to artflow-server-tools. Use when asked to add a check, module or plugin to af-tools.
---

# Adding a module

1. Prefer a plugin: create `plugins/<NN>-name.sh` for site-specific checks, or `commands/<NN>-name.sh` for shared ones. Use a free two-digit prefix.
2. Add the header block (`# AF-TITLE`, `# AF-DESC`, `# AF-CATEGORY`, `# AF-ICON`, `# AF-APPLIES`, `# AF-TAGS`).
3. Source `lib/common.sh`, set `AF_MODULE`, and read facts with `af_has` rather than guessing.
4. Check with `command -v` or `dns_available` before using a tool; degrade to INFO when it is missing.
5. Finish with `finish_module` so the result is stored and the exit code is correct.
6. Run `./af-tools --module <id>`, then `./af-tools --list` (new module must appear), then `bash tests/smoke-test.sh`.
