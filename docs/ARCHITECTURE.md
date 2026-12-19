# Architecture

```
af-tools            launcher: menu, CLI, runs modules with timeout, aggregates status
lib/detect.sh         auto-detection engine: facts about the server (af_has, af_fact, af_applies)
lib/common.sh         shared library (logging, results, DNS/SMTP helpers, validation)
lib/report-generator.sh  markdown/HTML report builders over stored results
commands/NN-name.sh   built-in analysis modules (one concern each, self-describing via # AF-* headers)
plugins/*.sh          your own modules, auto-discovered the same way
legacy/               old standalone scripts (not modules)
executables/          interactive admin tools that CHANGE the system (user-manager, ssh-manager)
reports/{logs,summaries,recommendations}
tests/smoke-test.sh   syntax, contract, CLI and library tests
archive/              retired scripts + pre-upgrade backup tarball
```

## Module contract
1. `set -euo pipefail`; `source lib/common.sh`; set `AF_MODULE`.
2. Print human output to stdout. Logging goes to the log file (stderr with `AF_VERBOSE=1`) so stdout stays clean.
3. Call `store_result <module> <PASS|WARN|FAIL|INFO> <message> <details>` exactly once (`finish_module` does this and sets the exit code).
4. Exit 0 (PASS/INFO), 1 (WARN), 2 (FAIL). Any other code or a timeout is an execution error.
`af-tools` takes the worse of the exit code and the stored status, so legacy modules that always `return 0` still report correctly.

## Result files
`reports/summaries/<module>-<YYYYmmdd-HHMMSS>.result`, written atomically with `printf %q`:
```
STATUS=WARN
MESSAGE=Some\ text
DETAILS=$'line1\nline2'
TIMESTAMP=...
MODULE=...
```
Read with `read_result_field <file> STATUS` (sources in a subshell) and `latest_result_file <module>`.

## Library API (lib/common.sh)
`log_{debug,info,warn,error}`, `store_result`, `read_result_field`, `latest_result_file`, `worst_status`, `status_exit_code`,
`finish_module`, `dns_query <type> <name> [server]`, `dns_available`, `smtp_dialog <host> <port> <cmd>...`, `with_timeout`,
`require_cmds`, `is_valid_domain`, `is_valid_ipv4`, `reverse_ipv4`, `format_bytes`, `get_mail_domain`, `get_primary_ipv4`,
`service_active`, `command_exists`, `print_section_header`, `print_subsection_header`.

## Self-adapting behaviour
1. **Discovery** - `af-tools` scans `commands/NN-*.sh` and `plugins/*.sh` and reads `# AF-TITLE/DESC/CATEGORY/ICON/APPLIES/TAGS`.
   Adding a file is the only registration step; menu numbers are generated.
2. **Detection** - `af_detect` builds a facts table once per run (cached in `AF_FACTS_FILE`, ~2 s) from systemd units,
   processes, listening ports and installed commands. Examples: `nginx`, `mysql`, `docker`, `mail_server`, `web_server`,
   `database`, `firewall`, `wordpress`, `virtual`, `in_container`, `pkg_apt`/`pkg_dnf`, `os_ubuntu`.
3. **Applicability** - `AF-APPLIES: nginx apache` means "run if ANY fact is present"; `!in_container` excludes. Empty = always.
   Non-applicable modules are reported as *skipped*, never failed. `--all` overrides.
4. **Inside modules** - checks branch on facts (`af_has docker`), degrade to INFO when a tool/permission is missing, and
   pick the right package manager / log source / config path at run time.
