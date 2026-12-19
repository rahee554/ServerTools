# AF Studio Documentation

| Document | What it covers |
|----------|----------------|
| [USAGE.md](USAGE.md) | Installing, running, CLI flags, exit codes, scheduling |
| [MODULES.md](MODULES.md) | Every module: what it checks, how it decides PASS/WARN/FAIL |
| [MAIL-SECURITY.md](MAIL-SECURITY.md) | The mail credibility and spoofing/spam tests, and how to fix their findings |
| [CONFIGURATION.md](CONFIGURATION.md) | Environment variables and `af-studio.conf` |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Layout, the module contract, result files, library API |
| [DEVELOPING.md](DEVELOPING.md) | Writing a new module, testing, coding rules |
| [AUDIT-2026-11-19.md](AUDIT-2026-11-19.md) | What was found and changed in the v3.1 hardening pass |

Quick start: `sudo ./af-tools --security` (security check), `sudo ./af-tools --scan` (everything that applies), `sudo ./af-tools` (menu).
