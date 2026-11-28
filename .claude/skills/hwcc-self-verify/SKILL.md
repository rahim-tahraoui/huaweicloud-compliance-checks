---
name: hwcc-self-verify
description: Verify the Huawei Cloud Compliance Checks repository by yourself, offline, with no credentials. Use before starting work to capture a baseline, after every change to prove nothing regressed, and whenever tests fail and you must tell new failures from pre-existing ones.
---

# Self-verify

The single entry point is `scripts/ai_selfcheck.py` (standard library only, no network).

| Goal | Command |
|---|---|
| Is the environment ready? | `python scripts/ai_selfcheck.py doctor` |
| Are all checks structurally correct? | `python scripts/ai_selfcheck.py lint [--service rds]` |
| Are the SKILL.md files valid? | `python scripts/ai_selfcheck.py skills` |
| Are `.claude/skills` and `.agents/skills` identical? | `python scripts/ai_selfcheck.py sync --check` (fix: without `--check`) |
| Tests of one service | `python scripts/ai_selfcheck.py test --service rds` |
| Full suite, regression-aware | `python scripts/ai_selfcheck.py test --all` |
| Everything | `python scripts/ai_selfcheck.py verify` |

## Procedure
1. Run `doctor`. If it fails, follow its "Fix:" text (create venv, `pip install -e . pytest freezegun mock`).
2. Run `verify` BEFORE editing to record the baseline.
3. Make the change. Run `lint --service <svc>` and `test --service <svc>` after each step (fast, ~seconds).
4. Run `verify` at the end.

## Reading results
- `[FAIL] test: NEW failure: ...` is caused by your change: fix it.
- `[WARN] test: known pre-existing failure` is listed in `scripts/ai_known_failures.txt` (3 tests as of 2026-11-28). Do not fix them
  unless asked; mention them in your report.
- `lint` warnings about missing `expected_*_results.json` entries are debt, not errors. New checks you add must not add warnings.
- If you fixed a known failure on purpose, delete its line from `ai_known_failures.txt` in the same change.

## Report format
State: commands run, pass/fail counts, new failures (none/which), known failures untouched, and anything you could not verify
(live cloud behaviour can never be verified offline: say so).
