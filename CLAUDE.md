@AGENTS.md

## Claude Code notes
- Skills are in `.claude/skills/` (a synced copy of `.agents/skills/`). Edit `.agents/skills/` only, then run
  `python scripts/ai_selfcheck.py sync`.
- Prefer `python scripts/ai_selfcheck.py ...` over ad-hoc pytest invocations; it knows the baseline of known failures.
- Use plan mode before adding a new service. Ask before running anything that needs cloud credentials.
