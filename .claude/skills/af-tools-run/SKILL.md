---
name: af-tools-run
description: Run artflow-server-tools (af-tools) safely to analyze a Linux mail/web server and read its results. Use when asked to check, scan, audit or diagnose a server with af-tools.
---

# Running af-tools

1. Confirm you are on the server you were asked to analyze (`hostname -f`).
2. Start with detection: `sudo af-tools --detect` shows which services exist.
3. Run the relevant scope:
   - `sudo af-tools --security` for security checks only
   - `sudo af-tools --scan` for everything applicable
   - `sudo af-tools --module <id>` for one module
4. Read results with `sudo af-tools --report` or `--json`. Status meaning:
   PASS/INFO fine, WARN needs attention, FAIL/CRITICAL act now.
5. Never run anything under `executables/` as part of an analysis. Those change the system.
6. Do not paste raw reports into public places: they contain hostnames, IPs and users.
