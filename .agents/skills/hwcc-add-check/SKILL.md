---
name: hwcc-add-check
description: Add or modify a compliance check in an existing Huawei Cloud service of this repository, including the check class, strictly validated metadata.json, unit tests, offline fixtures and expected results. Use when asked to implement a new rule, change a PASS/FAIL condition, or add a baseline rule such as HC.RDS.012.
---

# Add a check

Templates to copy: `references/templates.md`. Read the service's existing checks first (e.g. `services/rds/rds_backup_enabled/`).

## Steps
1. **Baseline**: `python scripts/ai_selfcheck.py test --service <svc>`.
2. **Name**: `<svc>_<what_is_verified>`, lowercase, underscores only. Folder = file = class = CheckID.
3. **Data**: does `<svc>_service.py` already read what you need? If not, extend the SERVICE (model field + API read), never the check.
   A dataset that cannot be read must go into `self.unavailable` so the check can answer MANUAL.
4. **Create** `services/<svc>/<check_id>/` with `__init__.py` (empty), `<check_id>.py`, `<check_id>.metadata.json` (see templates).
5. **Logic**: one finding per resource. PASS / FAIL / MANUAL. Skip resources the rule does not apply to (e.g. other DB engines).
   Reuse the service's `lib/<svc>_helpers.py` if present (rds has `instance_report`, `set_result`, `gap_findings`).
6. **Tests**: unit test in `tests/providers/huaweicloud/services/<svc>/<check_id>/<check_id>_test.py` (PASS, FAIL, no resources, MANUAL if applicable)
   AND offline fixtures: add resources to `local_test/local_data/<svc>_local_data.json` and the expected statuses to
   `local_test/expected_<svc>_results.json`. Skill `hwcc-write-tests` has the patterns.
7. **Config input** (thresholds/allow-lists)? Add to `config/audit_config/<svc>.yaml` AND the `<SVC>_CONFIG_DEFAULTS` dict. Skill `hwcc-config-and-compliance`.
8. **CIS mapping** if the check implements a CIS requirement: add it to `Checks` in `compliance/huaweicloud/cis_1.0_huaweicloud.json`.
9. **Verify**: `lint --service <svc>`, `test --service <svc>`, `scan <svc> --check <check_id>`, then `verify`.

## Metadata rules (enforced by `CheckMetadata`; violations break loading of ALL checks)
- `Provider` = "huaweicloud"; `ServiceName` = the service folder; `CheckID` = folder name, no hyphens.
- `CheckType` MUST be `[]`. `RelatedUrl` MUST be `""`. `AdditionalURLs` unique, non-empty strings.
- `CheckTitle` <=150 chars, must NOT start with "Ensure" (state the secure condition: "RDS instances have automated backup enabled").
- `Description` <=400 chars, `Risk` <=400 chars. `Severity`: critical|high|medium|low|informational.
- `ResourceType` non-empty (use "NotDefined" if unsure). `Remediation.Code.CLI` must not be a URL.
- `Categories` subset of: encryption, internet-exposed, logging, secrets, resilience, threat-detection, trust-boundaries, vulnerabilities,
  cluster-security, container-security, node-security, gen-ai, ci-cd, identity-access, email-security, forensics-ready, software-supply-chain
  (the authoritative list is `VALID_CATEGORIES` in `lib/check/models.py`).
- `ResourceGroup` one of: compute, container, serverless, database, storage, network, IAM, messaging, security, monitoring, api_gateway,
  ai_ml, governance, collaboration, devops, analytics, or "".
- Put the baseline rule in `Notes`: "Huawei baseline rule HC.<SVC>.<NNN>. <interpretation>. A setting that cannot be read reports MANUAL."

## Never
Call the cloud API from a check; return PASS when data is missing; read module-level state other than `<svc>_client`; edit another service's folder.
