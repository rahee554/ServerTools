# Security Policy

## Supported versions
Only the latest release on `main` receives fixes.

## Reporting a vulnerability
Please **do not** open a public issue. Use GitHub's private vulnerability reporting
(repository **Security** tab → **Report a vulnerability**). Include the affected file, the version
(`af-tools --version`), steps to reproduce, and the expected impact.

We aim to acknowledge within 7 days.

## Scope notes
- `commands/` and `plugins/` are read-only by design. A module that changes state is a bug.
- `executables/` change the system. Report unsafe defaults or missing confirmations as security issues.
- Reports in `reports/` can contain hostnames and IPs. Never attach them to public issues.
