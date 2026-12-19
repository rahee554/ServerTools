# Multi-agent orchestration for toolkit work

Use this when an audit or refactor spans many files (for example, all 36 modules).

1. **Supervisor** (one agent) reads AGENTS.md, runs the baseline (`bash -n`, shellcheck, smoke tests), and splits the
   files into disjoint groups (for example: `lib/`, `af-tools`, `commands/01-18`, `commands/19-36`, `executables/`).
2. **Subagents** each take one group. Give each the file list, the baseline output, and the rules from AGENTS.md.
   They may edit only their own files and must report: findings, changes made, and the commands they ran to verify.
3. **Supervisor** merges, reruns the full baseline, and resolves conflicts. Subagents never run `executables/*`.
4. Commit once, after the baseline passes.

Model guidance: deep analysis on a stronger model, cheap data collection and doc writing on a faster model.
