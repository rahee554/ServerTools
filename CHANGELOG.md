# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/),
and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [3.2.0]
### Added
- Project renamed to **artflow-server-tools**; command is `af-tools` (`af-test.sh` kept as a shim).
- `install.sh` with `--uninstall`, global registration of `af-tools` and `af-analyzer`.
- `Makefile` (`make check`, `make lint`, `make install`, `make uninstall`).
- AI-agent docs (`AGENTS.md`, `CLAUDE.md`), skills in `.claude/skills/`, orchestration guide.
- Open-source files: LICENSE (MIT), CONTRIBUTING, CODE_OF_CONDUCT, SECURITY, issue/PR templates, CI workflow.

### Fixed
- Smoke test for `--list` failed under `pipefail` (SIGPIPE from `grep -q`).

## [3.1.0]
- Audit and hardening pass; real DNS/TLS/blacklist/vulnerability checks; modules 16-17.

## [3.0.0]
- Interactive edition, modules 01-15, auto-detection.
