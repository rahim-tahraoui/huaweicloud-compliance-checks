## What and why

## How I verified it
- [ ] `python scripts/ai_selfcheck.py verify` shows no new failures
- [ ] New/changed check has unit test + offline fixtures + expected results
- [ ] Unreadable data reports MANUAL (no guessed PASS/FAIL)
- [ ] No credentials, account IDs or scan output in the diff
- [ ] If `.agents/skills/` changed: ran `python scripts/ai_selfcheck.py sync`
