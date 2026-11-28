---
name: hwcc-config-and-compliance
description: Configure and extend the non-code parts of the Huawei Cloud Compliance Checks scanner - per-service audit_config YAML inputs, config.yaml, mutelist (suppress findings), checks file, custom check metadata, the CIS 1.0 compliance mapping JSON, and output formats (csv, json-ocsf, html, sarif). Use for tuning thresholds, muting findings, mapping checks to a framework, or choosing outputs.
---

# Config, mutelist, compliance, outputs

## Audit config (check inputs)
- Files: `huaweicloud_compliance/config/audit_config/<svc>.yaml` (cbh, cbr, cfw, elb, iam, kms, rds, vpc, waf). Format: top key `huaweicloud:` then keys.
- Loaded by the service via `load_service_audit_config("huaweicloud", "<svc>")`; the user's `--config-file` (same format) WINS over the shipped file.
- Every value must also exist as a built-in default in the service module (`<SVC>_CONFIG_DEFAULTS`), so deleting the file changes nothing.
- Examples: `cbr_backup_max_interval_hours: 24`, `cbr_min_retention_days: 35`, `rds_postgresql_authentication_timeout_max_seconds: 60`,
  `cbh_admin_2fa_confirmed_instances: [...]`, `cfw_required_tag_keys: [...]`, `rds_required_tag_keys: [...]`.
- Tests that guard this: `tests/config/service_audit_config_test.py` (file keys == defaults).

## Mutelist (suppress known/accepted findings)
`--mutelist-file path.yaml`, format as in `config/huaweicloud_mutelist_example.yaml`:
```yaml
Mutelist:
  Accounts:
    "*":
      Checks:
        "iam_user_mfa_enabled":
          Regions: ["*"]
          Resources: ["break-glass-user"]
```
Muted findings get status MUTED (filter with `--status MUTED`). Always record WHY something is muted in the PR/commit message.

## Select what runs
`--check`, `--service`, `--severity`, `--category`, `--resource-group`, `--excluded-check`, `--excluded-service`,
`--checks-file config/checklist_example.json` (format `{"huaweicloud": ["check_id", ...]}`), `--checks-folder` (custom checks),
`--custom-checks-metadata-file` (override severity etc. without editing metadata; see `config/custom_checks_metadata_example.yaml`).

## CIS mapping
`compliance/huaweicloud/cis_1.0_huaweicloud.json`: `Requirements[]` each with `Id`, `Description`, `Checks[]` (check ids) and `Attributes[]`
(Section, Profile, AssessmentStatus, RationaleStatement, RemediationProcedure, AuditProcedure, References...). To map a check, add its id to the
right requirement's `Checks`. `python scripts/ai_selfcheck.py lint` fails if a listed check id does not exist.
View: `huaweicloud-compliance --list-compliance-requirements cis_1.0_huaweicloud`.

## Outputs
`--output-formats csv json-ocsf html sarif`, `--output-directory`, `--output-filename`. SARIF suits GitHub code-scanning style viewers; HTML is for people.
Outputs contain account ids: never commit them (`/output` is git-ignored).
