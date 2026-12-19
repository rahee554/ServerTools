# Contributing to artflow-server-tools

Thanks for helping! This project is a Bash toolkit that audits Linux mail and web servers.

## Ground rules
- **Analysis modules are read-only.** Anything in `commands/` or `plugins/` must not change the system.
  Changes that modify the system belong in `executables/` and must support `--dry-run`.
- **Never commit live data.** No hostnames, IPs, credentials, or `reports/` output. Use `example.com` and `203.0.113.0/24`.
- **Small, focused pull requests.** One concern per PR, with a clear description of what and why.

## Set up a development checkout
```bash
git clone git@github.com:rahee554/ServerTools.git artflow-server-tools
cd artflow-server-tools
make check          # syntax + tests, no root needed
```
Optional tools: `shellcheck` (`sudo apt install shellcheck`), `shfmt`.

## Before you open a PR
```bash
make check          # bash -n on every script + smoke tests (must pass)
make lint           # shellcheck -S warning (no NEW warnings in files you touch)
```
- Add or update a test in `tests/smoke-test.sh` for behaviour you change.
- Run the module you changed: `sudo ./af-tools --module <id>`.
- Update docs (`README.md`, `docs/`) and `CHANGELOG.md` under "Unreleased".

## Adding a module
Follow [.claude/skills/af-tools-add-module/SKILL.md](.claude/skills/af-tools-add-module/SKILL.md) and
[docs/DEVELOPING.md](docs/DEVELOPING.md). Prefer `plugins/` for site-specific checks.

## Commit and PR conventions
- Commit messages: imperative subject under 72 characters, optional body explaining why.
- Sign your commits if you can (`git commit -S`).
- Fill in the PR template. CI-equivalent checks (`make check`) must pass.

## Reporting bugs and security issues
- Bugs and feature ideas: open an issue using the templates.
- **Security vulnerabilities: do not open a public issue.** See [SECURITY.md](SECURITY.md).

By contributing you agree your work is licensed under the MIT License (see [LICENSE](LICENSE)).
