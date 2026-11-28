# CBH, CBR and CFW checks

Services added: **Cloud Bastion Host (CBH)**, **Cloud Backup and Recovery (CBR)** and
**Cloud Firewall (CFW)**. They are regional like RDS: every enabled region is read with its own
client and a dataset that cannot be read makes the check report **MANUAL**, never a guessed
PASS or FAIL. A region whose resources cannot be listed adds one MANUAL finding so a partial scan
never looks clean.

Install the new SDKs (already in `pyproject.toml` / `uv.lock`; `huaweicloudsdkcore` moved to 3.1.223,
which the new SDKs require):

```powershell
uv sync        # or: pip install -e .
```

Run:

```powershell
huaweicloud-compliance --service cbh      # or cbr, cfw
python -m local_test.run_cbr_local_scan --status FAIL   # offline, no credentials
pytest local_test/test_cbh_checks_local_data.py local_test/test_cbr_checks_local_data.py local_test/test_cfw_checks_local_data.py
```

## Checks, API calls and inputs

| Rule | Check | Read with | Input (`config/audit_config/*.yaml`) |
|---|---|---|---|
| HC.CBH.001 | `cbh_admin_2fa_enabled` | CBH `ListInstances` | `cbh_admin_2fa_confirmed_instances` |
| HC.CBH.002 | `cbh_cloud_eye_enabled` | CBH `ListInstances`, CES `ListAlarmRules` (namespace `SYS.CBH`), `ListAlarmRuleResources` | - |
| HC.CBR.001 | `cbr_vault_disks_encrypted` | CBR `ListVault`, EVS `ShowVolume` | - |
| HC.CBR.002 | `cbr_backup_deletion_double_confirmation_enabled` | IAM `ShowDomainProtectPolicy` (critical operation protection) | - |
| HC.CBR.003 | `cbr_cross_region_replication_enabled` | CBR `ListVault`, `ListPolicies` (replication policies) | - |
| HC.CBR.004 | `cbr_vault_backup_locking_enabled` | CBR `ListVault` (`locked`) | - |
| HC.CBR.005 | `cbr_vault_multi_az_enabled` | CBR `ListVault` (`billing.is_multi_az`) | - |
| HC.CBR.006 | `cbr_vault_backup_policy_enabled` | CBR `ListVault`, `ListPolicies` | - |
| HC.CBR.007 | `cbr_backup_policy_frequency_sufficient` | CBR `ListPolicies` (schedule rules) | `cbr_backup_max_interval_hours` (24) |
| HC.CBR.008 | `cbr_backup_retention_sufficient` | CBR `ListPolicies` | `cbr_min_retention_days` (35) |
| HC.CFW.001 | `cfw_log_management_enabled` | CFW `ListFirewallDetail`, `ListLogConfig` | - |
| HC.CFW.002 | `cfw_protection_enabled` | CFW `ListFirewallDetail`, `ListEipCount`, `ListProtectedVpcs` | - |
| HC.CFW.003 | `cfw_alarm_notification_enabled` | CFW `ShowAlarmConfig` | - |
| HC.CFW.004 | `cfw_protection_policies_configured` | CFW `ListFirewallDetail`, `ListAclRules` | - |
| HC.CFW.005 | `cfw_tags_configured` | CFW `ListResourceTags` | `cfw_required_tag_keys` |

## Things to know

- **HC.CBH.001 cannot be read from the cloud.** Administrator two-factor authentication is a setting
  inside the bastion host and Huawei Cloud does not expose it through its API. The check reports
  MANUAL for every instance, and PASS for instances you list in `cbh_admin_2fa_confirmed_instances`
  after checking them in the CBH console. It never reports FAIL.
- **HC.CBR.002** ("double confirmation") is the account-level IAM *critical operation protection*,
  which makes Huawei Cloud ask for a second confirmation before deleting backups. One finding per account.
- **HC.CBR.007 / 008** thresholds are inputs. The defaults (one backup per day, 35 days of retention)
  are the usual baseline values; change them in `cbr.yaml`. Disabled policies are skipped (the vault level
  check `cbr_vault_backup_policy_enabled` reports them). A retention given as a number of backups is
  converted with the longest interval of the schedule.
- **Replication target vaults** (`protect_type: replication`) are skipped by the replication and backup
  policy checks.
- **HC.CFW.002** passes for a running firewall that protects at least one EIP or VPC. When no firewall exists
  in the audited regions, one FAIL finding is returned for the account. Deleted firewalls are ignored.
- Regions that do not offer a service have no endpoint, so the client cannot be created there and the
  region is skipped (the same behaviour as the other services).
