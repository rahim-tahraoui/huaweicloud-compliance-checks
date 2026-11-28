# AGENTS.md - Huawei Cloud Compliance Checks

Read by OpenAI Codex, Gemini CLI, Claude Code (via CLAUDE.md), Cursor and other agents. Keep this file short;
detailed procedures live in `.agents/skills/` (load the matching skill before you start a task).

## What this project is
A read-only security/compliance scanner for Huawei Cloud, derived from Prowler (Apache-2.0, see NOTICE).
It reads cloud configuration through Huawei SDKs and reports one finding per resource per check.
14 services, 121 checks (cbh, cbr, cfw, cts, ecs, elb, evs, iam, kms, obs, rds, smn, vpc, waf), 1 framework (CIS 1.0).
Python 3.10-3.13. Package: `huaweicloud_compliance`. CLI: `huaweicloud-compliance`.

## First 60 seconds (offline, no credentials)
```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e . pytest freezegun mock pytest-env pytest-xdist
python scripts/ai_selfcheck.py doctor      # is the environment ready?
python scripts/ai_selfcheck.py verify      # doctor + lint + skills + sync + full tests
```
Exit code 0 = good. Add `--json` before the sub-command for machine-readable output.

## Layout
- `huaweicloud_compliance/providers/huaweicloud/services/<svc>/` : `<svc>_service.py` (reads the API), `<svc>_client.py`
  (module-level singleton), one folder per check with `<check>.py`, `<check>.metadata.json`, `__init__.py`, optional `lib/` helpers.
- `huaweicloud_compliance/config/audit_config/<svc>.yaml` : tunable check inputs. `compliance/huaweicloud/*.json` : CIS mapping.
- `tests/providers/huaweicloud/services/<svc>/` : unit tests (mocked client). `local_test/` : offline fixtures, runners, expected results.
- `scripts/ai_selfcheck.py` : the self-run tool. `.agents/skills/` : the skills (source of truth). `.claude/skills/` : synced copy.

## Rules that are easy to get wrong
1. Status is `PASS`, `FAIL` or `MANUAL`. If data could not be read (permissions, API gap, unsupported region) report `MANUAL`.
   NEVER guess a PASS or FAIL. When a whole listing fails, add one MANUAL "gap" finding so a partial scan never looks clean.
2. Check id = folder name = file name = class name = `CheckID` in metadata, and starts with `<service>_`. No hyphens.
3. Metadata is strictly validated (`CheckMetadata`): `CheckType` must be `[]`, `RelatedUrl` must be `""`, title <=150 chars and must not
   start with "Ensure", Description and Risk <=400 chars, `Categories`/`ResourceGroup` from fixed lists. See skill `hwcc-add-check`.
4. Checks never call the API. They only read the service object (`<svc>_client`). All API calls live in `<svc>_service.py`.
5. Thresholds and allow-lists are inputs in `config/audit_config/<svc>.yaml` with identical built-in defaults in the service module.

## Safety (non-negotiable)
- The tool is READ-ONLY. Never add code that creates, modifies or deletes cloud resources.
- Never print, log, commit or paste access keys, secret keys, tokens or domain IDs. Check env var NAMES only.
- Default to offline mode (fixtures in `local_test/`). Run a live scan only when the human explicitly asks (skill `hwcc-run-live-scan`).
- Do not edit `LICENSE`, `NOTICE`, `uv.lock` (use `uv lock` if dependencies change) or fixtures' expected results without telling the human why.

## Known issues (pre-existing; do not fix unless asked)
- `tests/core/cli_smoke_test.py::test_all_check_metadata_loads` expects 72 checks; there are 121.
- `tests/config/service_audit_config_test.py` (2 CTS tests) expects `config/audit_config/cts.yaml` and `CTS_CONFIG_DEFAULTS`, which do not exist.
- Services ecs, evs, smn have no offline runner in `local_test/`; cts has a local cloud but no runner.
- `tests/providers/huaweicloud/services/` has no cbh or cfw folder (they are covered by `local_test/test_<svc>_checks_local_data.py`).
These three failing tests are listed in `scripts/ai_known_failures.txt`; `ai_selfcheck.py` reports them as warnings.

## Skills (load on demand)
| Skill | Use when |
|---|---|
| `hwcc-project-orientation` | first contact with the repo, finding where something lives |
| `hwcc-self-verify` | before and after any change; proving the work is correct |
| `hwcc-run-offline-scan` | seeing what checks report without credentials |
| `hwcc-run-live-scan` | the human asks for a real scan of a cloud account |
| `hwcc-add-check` | adding or changing a check |
| `hwcc-add-service` | adding support for a new Huawei Cloud service |
| `hwcc-write-tests` | writing unit tests and offline local tests |
| `hwcc-config-and-compliance` | audit_config yaml, CIS mapping, mutelist, output formats |

## Definition of done
`python scripts/ai_selfcheck.py verify` exits 0 (or only the 3 known failures remain), new behaviour has a test, and you state
what you changed, what you ran, and what you could not verify.
