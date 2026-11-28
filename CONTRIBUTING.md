# Contributing

Thanks for helping. This project is a read-only scanner: contributions must never create, change or delete cloud resources.

## Setup
```bash
python -m venv .venv && source .venv/bin/activate
pip install -e . pytest freezegun mock pytest-env pytest-xdist
python scripts/ai_selfcheck.py verify
```

## Adding or changing a check
1. Follow `.agents/skills/hwcc-add-check/SKILL.md` (humans can read it too, it is plain Markdown) and `.agents/skills/hwcc-write-tests/SKILL.md`.
2. Every check needs: the check class, a valid `*.metadata.json`, a unit test, fixtures in `local_test/` and expected results.
3. Unreadable data reports `MANUAL`, never a guessed PASS/FAIL.
4. Run `python scripts/ai_selfcheck.py verify`; it must show **no new failures**.

## Pull requests
- One topic per PR; describe what changed, why, and how you verified it.
- Never include real account IDs, keys, or scan output. Fixtures use the fake account `123456789012`.
- If you edit `.agents/skills/`, run `python scripts/ai_selfcheck.py sync` and commit the `.claude/skills/` copy.

## Using AI assistants
Allowed and encouraged (see `AGENTS.md`). You are responsible for what you submit: review AI-written code and tests.
