---
name: hwcc-run-offline-scan
description: Run Huawei Cloud compliance checks against local fixture data, with no credentials and no network, to see PASS, FAIL and MANUAL findings per resource. Use to demonstrate a check, debug a check's logic, or confirm a new check behaves as intended.
---

# Offline scan

## Run
```bash
python scripts/ai_selfcheck.py scan rds
python scripts/ai_selfcheck.py scan cbr --status FAIL
python scripts/ai_selfcheck.py scan rds --check rds_mysql_ssl_enabled
```
Equivalent: `python -m local_test.run_<svc>_local_scan [--check ID] [--status PASS|FAIL|MANUAL] [--data file.json]`.

Runners exist for: cbh, cbr, cfw, elb, iam, kms, obs, rds, vpc, waf. For ecs, evs, smn, cts use
`python scripts/ai_selfcheck.py test --service <svc>` (mocked unit tests).

## How it works
`local_data/<svc>_local_data.json` -> converted to real SDK model objects (unknown fields are REJECTED) -> a fake client that
mimics API behaviour (paging limits, permission errors) -> the UNCHANGED service class -> the UNCHANGED check.
Expected outcome of every resource: `local_test/expected_<svc>_results.json`.

## Interpreting output
Columns: check, resource, status, detail. Last line: totals. MANUAL rows with "could not be listed" are intentional
injected-failure scenarios (permission denied) that prove partial scans never look clean.

## Do not
Do not point the runner at real exports containing secrets. Fixture data must be fake (account `123456789012`).
To explore a new scenario, copy the data file, edit it, and pass `--data`.
