# Usage

## Requirements
Linux (Ubuntu/Debian preferred), bash 4.4+, and `dnsutils` (dig), `openssl`, `iproute2` (ss).
Optional: `whois` (domain age), `fail2ban`, `ufw`. Run as root for full coverage; non-root runs warn and skip
privileged checks (shadow, firewall, logs).

## Running - which command for what
```bash
sudo ./af-tools --security     # SECURITY CHECK: every security-tagged module that applies to this server
sudo ./af-tools --scan         # everything that applies (adaptive full scan)
sudo ./af-tools --quick        # fast essentials (~15 s)
sudo ./af-tools                # interactive menu
sudo ./af-tools --category web          # one area: system security mail web database container network performance resilience
sudo ./af-tools --tag patching          # by tag: security mail tls logs patching forensics quick ...
sudo ./af-tools -m 18 -m database       # specific modules (number, id or unique name fragment)
./af-tools --detect            # what was auto-detected and which modules will run / be skipped
./af-tools --list              # all modules with category and applicability
sudo ./af-tools --security --json > result.json   # machine-readable
sudo ./af-tools --all          # force every module, even ones that do not apply
```
Use `sudo`/root: without it shadow, firewall, audit, logs and docker checks are limited (a warning is printed).
A single module can also run on its own: `sudo commands/29-network-exposure.sh`.

## Exit codes
| Code | Meaning |
|------|---------|
| 0 | All PASS/INFO |
| 1 | At least one WARN |
| 2 | At least one FAIL (critical finding) |
| 3 | Usage error (bad flag / unknown module) |
| 4 | A module could not run (crash / timeout) |
| 5 | Another run holds the lock |

Modules use the same 0/1/2 codes, so `af-tools -m 17 && echo clean` works in scripts.

## Scheduling
```cron
# Nightly full audit, mail on findings
0 3 * * * root /opt/af-studio/af-tools --auto --no-color > /var/log/af-studio-nightly.log 2>&1 || mail -s "AF Studio findings on $(hostname)" admin@example.com < /var/log/af-studio-nightly.log
```

## Output
`reports/logs/` session logs, `reports/summaries/<module>-<timestamp>.result` one per module run
(safe-quoted `KEY=value`, see ARCHITECTURE.md). If `reports/` is not writable a temp directory is used and a warning printed.

## Safety
All modules are read-only. SMTP probes use `EHLO/MAIL/RCPT/RSET/QUIT` only; `DATA` is never sent, so no mail is
delivered. `executables/user-manager.sh` and `ssh-manager.sh` DO modify the system; they are separate, interactive tools.
