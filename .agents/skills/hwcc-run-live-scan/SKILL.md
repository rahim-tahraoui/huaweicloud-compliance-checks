---
name: hwcc-run-live-scan
description: Run a real, read-only compliance scan of a Huawei Cloud account with huaweicloud-compliance. Use ONLY when the human explicitly asks for a live scan and has provided credentials through environment variables; covers credentials, region selection, output formats, exit codes and safe handling of results.
---

# Live scan (needs explicit human approval)

Stop and ask the human before running anything here. Never request, print, store or commit secrets.

## Credentials (environment variables only; check names, never values)
`HUAWEICLOUD_ACCESS_KEY_ID`, `HUAWEICLOUD_SECRET_ACCESS_KEY`, `HUAWEICLOUD_DOMAIN_ID` (aliases `HW_ACCESS_KEY`, `HW_SECRET_KEY`, `HW_DOMAIN_ID`).
Cross-account: `HUAWEICLOUD_ASSUME_DOMAIN_ID` or `HUAWEICLOUD_ASSUME_DOMAIN_NAME` (+ `HUAWEICLOUD_AGENCY_NAME`).
Use an IAM user/agency with read-only permissions. The tool never writes to the cloud.

## Commands
```bash
huaweicloud-compliance --list-services
huaweicloud-compliance --list-checks
huaweicloud-compliance --service rds --region ap-southeast-1 --no-banner
huaweicloud-compliance --check rds_backup_enabled obs_bucket_logging_enabled --status FAIL
huaweicloud-compliance --compliance cis_1.0_huaweicloud
huaweicloud-compliance --service iam --output-formats csv html --output-directory ./output
```
Region precedence: `--region` > `HUAWEICLOUD_REGION` (or `HW_REGION`) > `--cloud international|europe|china` > default.
Useful flags: `--severity`, `--category`, `--excluded-check`, `--mutelist-file`, `--config-file`, `--log-level DEBUG`.
Default outputs: csv and json-ocsf (`--output-formats` adds html, sarif).

## Exit codes
`3` = at least one FAIL finding (normal for a scan that finds problems; `-z` disables it). Anything else non-zero = tool error.

## Handling results
Output files contain account ids and resource names: keep them out of git (`output/` is the default folder; do not commit it) and
do not paste them into chats unredacted. Summarise by service and severity instead.

## Limits
MANUAL means the tool could not read the data (permissions, region without the service, API gap). Report MANUAL honestly; never convert to PASS.
